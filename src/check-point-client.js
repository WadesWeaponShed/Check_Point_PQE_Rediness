import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

const DEFAULT_TIMEOUT_MS = 45_000;

export class CheckPointApiError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "CheckPointApiError";
    Object.assign(this, details);
  }
}

export function normalizeApiBasePath(pathname, smart1Cloud = false) {
  let path = String(pathname || "").trim();
  if (!path || path === "/") return smart1Cloud ? "/web_api" : "";
  path = path.replace(/\/+/g, "/").replace(/\/$/, "").replace(/\/web-api$/i, "/web_api");
  if (smart1Cloud && !/\/web_api$/i.test(path)) path = `${path}/web_api`;
  return path;
}

export function normalizeBaseUrl(host, port, { smart1Cloud = false } = {}) {
  const value = String(host || "").trim();
  if (!value) throw new Error("Management server host is required.");
  const url = new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("Use an HTTPS management host without credentials, query parameters or fragments.");
  }
  if (!smart1Cloud && url.pathname !== "/" && !/^\/web[_-]api\/?$/i.test(url.pathname)) {
    throw new Error("Only Smart-1 Cloud accepts tenant paths.");
  }
  if (port) url.port = String(port);
  url.pathname = normalizeApiBasePath(url.pathname, smart1Cloud);
  url.search = "";
  url.hash = "";
  return url.toString().replace(/\/$/, "");
}

export function apiUrl(connection, command, apiVersion = "") {
  if (apiVersion && !/^v\d+(?:\.\d+){0,2}$/.test(apiVersion)) throw new Error("Invalid API version.");
  const url = new URL(connection.baseUrl);
  const basePath = normalizeApiBasePath(url.pathname, connection.smart1Cloud);
  url.pathname = `${basePath || "/web_api"}/${apiVersion ? `${apiVersion}/` : ""}${String(command).replace(/^\/+/, "")}`.replace(/\/+/g, "/");
  url.search = "";
  url.hash = "";
  return url;
}

// Relevant ApiValidationErrorReply tokens from the v2.2 schema. A server can
// return arbitrary text even in a code field, so require an exact match.
const codesByKind = {
  denied: ["generic_err_no_permissions", "err_forbidden", "err_infinity_unauthorized"],
  missing_object: ["generic_err_object_not_found"],
  object_type: ["generic_err_object_type_wrong", "generic_err_object_field_not_unique"],
  domain: ["err_not_a_system_domain_session", "err_inappropriate_domain_type"],
  session: ["generic_err_missing_session_id", "generic_err_wrong_session_id", "generic_err_session_expired", "generic_err_session_in_use"],
  unavailable_command: ["generic_err_command_not_found", "generic_err_command_version_not_found",
    "err_unknown_api_version", "not_implemented", "err_bad_url"],
  invalid_request: ["generic_err_invalid_syntax", "generic_err_invalid_parameter_name", "generic_err_invalid_parameter",
    "generic_err_invalid_api_type", "generic_err_invalid_api_object_feature", "generic_err_missing_required_parameters",
    "generic_err_missing_required_header", "generic_err_invalid_header", "generic_err_normalize",
    "err_normalization_failed", "err_validation_failed"],
  service_error: ["generic_internal_error", "generic_server_error", "generic_server_initializing"],
  throttled: ["err_too_many_requests"]
};
const apiCodes = new Map(Object.entries(codesByKind).flatMap(([kind, codes]) => codes.map(code => [code, kind])));
export const apiErrorKind = code => apiCodes.get(code);

export class CheckPointClient {
  constructor({
    baseUrl,
    sid = "",
    smart1Cloud = false,
    rejectUnauthorized = true,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    logger = null
  }) {
    this.baseUrl = baseUrl;
    this.sid = sid;
    this.smart1Cloud = smart1Cloud;
    this.rejectUnauthorized = rejectUnauthorized;
    this.timeoutMs = timeoutMs;
    this.logger = logger;
  }

  withSid(sid) {
    return new CheckPointClient({ ...this, sid });
  }

  async command(command, body = {}, apiVersion = "") {
    const url = apiUrl(this, command, apiVersion);
    // Never pass a request body, URL, headers or response content to a logger.
    // Keep the serialized login in a mutable buffer only until the write ends.
    const payload = command === "login" ? Buffer.from(JSON.stringify(body)) : JSON.stringify(body);
    const startedAt = Date.now();
    this.logger?.({ event: "request", command });

    return new Promise((resolve, reject) => {
      const transport = url.protocol === "http:" ? httpRequest : httpsRequest;
      const headers = {
        accept: "application/json",
        "content-type": "application/json",
        "content-length": Buffer.byteLength(payload)
      };
      if (this.sid) headers["X-chkp-sid"] = this.sid;
      const options = { method: "POST", headers };
      if (url.protocol === "https:") options.rejectUnauthorized = this.rejectUnauthorized;

      const req = transport(url, options, (res) => {
        let raw = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => { raw += chunk; });
        res.on("end", () => {
          let parsed = {};
          try {
            parsed = raw ? JSON.parse(raw) : {};
          } catch {
            reject(new CheckPointApiError(`${command} returned a non-JSON response.`, {
              command, phase: "response-parse", statusCode: res.statusCode
            }));
            return;
          } finally {
            raw = "";
          }
          if (res.statusCode < 200 || res.statusCode >= 300) {
            const code = parsed?.code ?? parsed?.errors?.[0]?.code;
            reject(new CheckPointApiError(
              `${command} failed with HTTP ${res.statusCode}.`,
              { command, phase: "api-response", statusCode: res.statusCode, ...(apiErrorKind(code) ? {code} : {}) }
            ));
            return;
          }
          this.logger?.({ event: "response", command, statusCode: res.statusCode, durationMs: Date.now() - startedAt });
          resolve(command === "login" ? { sid: parsed?.sid, "read-only": parsed?.["read-only"] === true } : parsed);
        });
      });
      req.setTimeout(this.timeoutMs, () => req.destroy(new CheckPointApiError(`${command} timed out.`, {
        command, phase: "timeout"
      })));
      req.on("error", (error) => reject(
        error instanceof CheckPointApiError
          ? error
          : new CheckPointApiError(`${command} connection failed.`, { command, phase: "socket" })
      ));
      if (Buffer.isBuffer(payload)) {
        const clear = () => payload.fill(0);
        req.once("finish", clear);
        req.once("close", clear);
      }
      req.end(payload);
    });
  }

  async list(command, body = {}, { pageSize = 500, apiVersion = "", beforePage } = {}) {
    const key = command === "show-packages" ? "packages" : "objects";
    const seen = new Set();
    const items = [];
    let offset = 0;
    let total;
    do {
      beforePage?.(offset);
      const page = await this.command(command, {
        "details-level": "full",
        ...body,
        limit: pageSize,
        offset
      }, apiVersion);
      const pageItems = page?.[key];
      if (!Array.isArray(pageItems) || !Number.isSafeInteger(page.total) || page.total < 0 ||
          (total !== undefined && total !== page.total)) {
        throw new CheckPointApiError(`Incomplete or changing ${command} inventory.`, { phase: "pagination", code: "inventory_changed" });
      }
      total = page.total;
      const next = offset + pageItems.length;
      if (next > total || (page.to != null && page.to !== next) || (!pageItems.length && next < total)) {
        throw new CheckPointApiError(`Inconsistent ${command} pagination.`, { phase: "pagination", code: "page_progress" });
      }
      for (const item of pageItems) {
        if (!item?.uid || seen.has(item.uid)) throw new CheckPointApiError(`Missing or duplicate UID in ${command}.`, { phase: "pagination", code: "page_uid" });
        seen.add(item.uid);
      }
      items.push(...pageItems);
      offset = next;
    } while (offset < total);
    return items;
  }
}
