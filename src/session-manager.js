import { randomUUID } from "node:crypto";
import { CheckPointApiError, CheckPointClient, normalizeBaseUrl } from "./check-point-client.js";

const CONTEXTS = new Set(["primary", "mds", "global", "system-data"]);

function enabled(value) {
  return value === true || value === "true" || value === "on";
}

function loginBody(payload, domain, readOnly = true) {
  const authMode = payload.authMode === "api-key" ? "api-key" : "password";
  const body = { "read-only": readOnly };
  if (authMode === "api-key") {
    if (!payload.apiKey) throw new Error("API key is required.");
    body["api-key"] = String(payload.apiKey);
  } else {
    if (!payload.username) throw new Error("Username is required.");
    if (!payload.password) throw new Error("Password is required.");
    body.user = String(payload.username);
    body.password = String(payload.password);
  }
  if (domain) body.domain = String(domain);
  return body;
}

async function loginContext(client, payload, domain, readOnly = true) {
  const request = loginBody(payload, domain, readOnly);
  try {
    const result = await client.command("login", request);
    if (typeof result?.sid !== "string" || !result.sid) throw new Error();
    return { sid: result.sid, readOnly: result["read-only"] === true };
  } catch (error) {
    // A transport may return the submitted credentials in an error description.
    const statusCode = Number.isInteger(error?.statusCode) ? error.statusCode : undefined;
    throw new CheckPointApiError("Management login failed.", {statusCode});
  } finally {
    delete request.password;
    delete request["api-key"];
  }
}

function taskList(result) {
  if (Array.isArray(result?.tasks)) return result.tasks;
  return result?.["task-id"] || result?.taskId ? [result] : [];
}

function taskId(task) {
  const id = typeof task === "string" ? task : task?.["task-id"] || task?.taskId || task?.uid;
  return typeof id === "string" ? id.trim() : "";
}

function decodeResponseMessage(value, strict) {
  if (!value) return "";
  try {
    const decoded = Buffer.from(String(value), "base64");
    if (strict) {
      // Node's decoder ignores invalid characters. Reject damaged diagnostic evidence.
      const encoded = typeof value === "string" ? value.replace(/\s/g, "") : "";
      const canonical = decoded.toString("base64");
      if (encoded !== canonical && encoded !== canonical.replace(/=+$/, "")) return "";
    }
    return decoded.toString("utf8").trim();
  } catch { return ""; }
}

function taskSummary(result, strict) {
  return taskList(result).map((task) => {
    const details = task?.["task-details"] || task?.taskDetails || [];
    if (!Array.isArray(details)) throw new CheckPointApiError("Malformed script task details.", { phase: "task", code: "task_details" });
    const executions = details.map((detail) => {
      const targetUid = detail?.gatewayUid ?? detail?.["gateway-uid"] ?? detail?.gatewayId ??
        detail?.["gateway-id"] ?? detail?.targetUid ?? detail?.["target-uid"];
      return {
        target: detail?.gatewayName || detail?.["gateway-name"] || "",
        ...(targetUid == null ? {} : { targetUid }),
        status: detail?.status ?? detail?.statusCode ?? detail?.["status-code"] ?? "",
        message: String(detail?.statusDescription || detail?.["status-description"] || ""),
        output: decodeResponseMessage(detail?.responseMessage || detail?.["response-message"], strict),
        error: String(detail?.responseError || detail?.["response-error"] || "")
      };
    });
    const output = executions
      .map((execution) => execution.output)
      .filter(Boolean)
      .join("\n");
    return {
      id: taskId(task),
      name: task?.["task-name"] || task?.taskName || task?.name || "run-script",
      status: task?.status ?? "unknown",
      progress: task?.["progress-percentage"] ?? task?.progressPercentage ?? null,
      startedAt: task?.["start-time"] || task?.startTime || "",
      lastUpdatedAt: task?.["last-update-time"] || task?.lastUpdateTime || "",
      targets: executions.map((execution) => execution.target).filter(Boolean),
      output,
      statusDescription: executions
        .map((execution) => execution.message)
        .filter(Boolean)
        .join("\n"),
      errors: executions
        .map((execution) => execution.error)
        .filter(Boolean),
      executions
    };
  });
}

function scriptResult(result, strict) {
  const tasks = taskSummary(result, strict);
  const messages = tasks.map((task) => task.output).filter(Boolean);
  const output = messages.length ? messages.join("\n") : tasks.map((task) => task.statusDescription).filter(Boolean).join("\n");
  return { result, output, taskSummary: tasks };
}

function completedTask(task, strict, initial = false) {
  const status = String(task.status).toLowerCase().trim().replace(/[_-]/g, " ");
  if (["failed", "aborted", "cancelled", "canceled", "timed out", "verification failed",
    "succeeded with warnings", "partially succeeded"].includes(status)) return true;
  if (["succeeded", "success", "successful", "succeed", "completed", "0"].includes(status)) {
    // A job can already be complete while the initial response contains only its ID.
    return !strict || !initial || !task.id || !!task.output || task.errors.length > 0;
  }
  if (["in progress", "running", "pending", "queued"].includes(status) ||
      (task.progress != null && Number(task.progress) < 100)) return false;
  // Legacy callers can use status descriptions. Diagnostics require a final task status.
  return !strict && (!!task.output || task.errors.length > 0 || !!task.statusDescription);
}

function createLimiter(limit) {
  let active = 0;
  const queue = [];
  const next = () => {
    if (active >= limit || queue.length === 0) return;
    const { work, resolve, reject } = queue.shift();
    active += 1;
    Promise.resolve().then(work).then(resolve, reject).finally(() => {
      active -= 1;
      next();
    });
  };
  return (work) => new Promise((resolve, reject) => {
    queue.push({ work, resolve, reject });
    next();
  });
}

export class SessionManager {
  constructor({
    logger = null,
    runScriptConcurrency = 8,
    largeEnvironmentRunScriptConcurrency = 3,
    largeEnvironmentApiConcurrency = 10,
    taskPollAttempts = 20,
    taskPollIntervalMs = 1000,
    largeEnvironmentTaskPollIntervalMs = 1250,
    clientFactory = (options) => new CheckPointClient(options)
  } = {}) {
    this.sessions = new Map();
    this.logger = logger;
    this.taskPollAttempts = taskPollAttempts;
    this.taskPollIntervalMs = taskPollIntervalMs;
    this.largeEnvironmentTaskPollIntervalMs = largeEnvironmentTaskPollIntervalMs;
    this.clientFactory = clientFactory;
    this.runQueued = createLimiter(runScriptConcurrency);
    this.largeEnvironmentRunQueued = createLimiter(largeEnvironmentRunScriptConcurrency);
    this.largeEnvironmentApiQueued = createLimiter(largeEnvironmentApiConcurrency);
  }

  async login(payload) {
    const smart1Cloud = enabled(payload.smart1Cloud);
    const mdsMode = enabled(payload.mdsMode) || enabled(payload.mdsScan);
    const largeEnvironmentMode = enabled(payload.largeEnvironmentMode);
    const baseUrl = normalizeBaseUrl(payload.host, payload.port, { smart1Cloud });
    const baseClient = this.clientFactory({
      baseUrl,
      smart1Cloud,
      rejectUnauthorized: payload.ignoreTls === undefined ? false : !enabled(payload.ignoreTls),
      logger: this.logger
    });
    // Only an explicit single-domain diagnostic login can use the account's assigned permissions.
    const readOnly = !(payload.primaryOnly === true && payload.gatewayCheck === true);
    const primaryLogin = await loginContext(baseClient, payload, payload.domain, readOnly);

    const sids = { primary: primaryLogin.sid, mds: "", global: "", "system-data": "" };
    const contextErrors = {};
    const optionalLogin = async (context, domain) => {
      try {
        const result = await loginContext(baseClient, payload, domain);
        sids[context] = result.sid;
      } catch {
        contextErrors[context] = "Management login failed.";
      }
    };

    // The VPN assessment reads only the selected management domain.
    if (!payload.primaryOnly) {
      if (mdsMode) {
        if (payload.domain) await optionalLogin("mds", "");
        else sids.mds = primaryLogin.sid;
        await optionalLogin("global", "Global");
      }
      await optionalLogin("system-data", "System Data");
    }

    const id = randomUUID();
    const session = {
      id,
      baseClient,
      sids,
      contextErrors,
      readOnly: readOnly || primaryLogin.readOnly,
      smart1Cloud,
      mdsMode,
      largeEnvironmentMode,
      domain: String(payload.domain || ""),
      managementObjectName: String(payload.managementObjectName || ""),
      user: payload.authMode === "api-key" ? "API Key" : String(payload.username),
      createdAt: new Date().toISOString()
    };
    this.sessions.set(id, session);
    return this.describe(session);
  }

  get(id) {
    const session = this.sessions.get(id);
    if (!session) throw new Error("Session not found. Log in again.");
    return session;
  }

  async capabilities(id, context = "primary") {
    const session = this.get(id);
    session.capabilities ||= {};
    if (session.capabilities[context]) return session.capabilities[context];
    try {
      const result = await this.command(id, "show-api-versions", {}, context);
      const normalize = (value) => {
        const version = `v${String(value).replace(/^v/, "")}`;
        return /^v\d+(?:\.\d+){0,2}$/.test(version) ? version : "";
      };
      const supported = (Array.isArray(result["supported-versions"]) ? result["supported-versions"] : []).map(normalize).filter(Boolean);
      if (!supported.length) throw new Error("Server did not advertise supported API versions.");
      return session.capabilities[context] = { supported, current: normalize(result["current-version"]), error: "" };
    } catch { return { supported: [], current: "", error: "Unavailable API version information." }; }
  }

  async validateVersion(id, context, version) {
    if (!version) return;
    const capability = await this.capabilities(id, context);
    if (!capability.supported.includes(version)) throw new Error(`API ${version} is not verified as supported in this context.`);
  }

  client(id, context = "primary") {
    if (!CONTEXTS.has(context)) throw new Error(`Unknown session context: ${context}.`);
    const session = this.get(id);
    const sid = session.sids[context];
    if (!sid) throw new Error(session.contextErrors[context] || `${context} session is not available.`);
    return session.baseClient.withSid(sid);
  }

  describe(sessionOrId) {
    const session = typeof sessionOrId === "string" ? this.get(sessionOrId) : sessionOrId;
    return {
      sessionId: session.id,
      user: session.user,
      readOnly: session.readOnly,
      baseUrl: session.baseClient.baseUrl,
      smart1Cloud: session.smart1Cloud,
      mdsMode: session.mdsMode,
      largeEnvironmentMode: session.largeEnvironmentMode,
      domain: session.domain,
      managementObjectName: session.managementObjectName,
      contexts: Object.fromEntries(Object.entries(session.sids).map(([name, sid]) => [name, {
        available: Boolean(sid),
        error: session.contextErrors[name] || ""
      }]))
    };
  }

  command(id, command, body = {}, context = "primary", apiVersion = "") {
    if (!command || !/^[a-z0-9][a-z0-9-]*$/i.test(command)) throw new Error("A valid API command is required.");
    const session = this.get(id);
    const work = () => this.client(id, context).command(command, body, apiVersion);
    const dispatch = () => session.largeEnvironmentMode ? this.largeEnvironmentApiQueued(work) : work();
    return apiVersion ? this.validateVersion(id, context, apiVersion).then(dispatch) : dispatch();
  }

  list(id, command, body = {}, context = "primary", apiVersion = "", { beforePage } = {}) {
    const session = this.get(id);
    const work = () => this.client(id, context).list(command, body, {apiVersion, beforePage});
    const dispatch = () => session.largeEnvironmentMode ? this.largeEnvironmentApiQueued(work) : work();
    return apiVersion ? this.validateVersion(id, context, apiVersion).then(dispatch) : dispatch();
  }

  runScript(id, body, context = "primary", apiVersion = "", { beforeCommand } = {}) {
    const session = this.get(id);
    const queue = session.largeEnvironmentMode ? this.largeEnvironmentRunQueued : this.runQueued;
    return queue(async () => {
      await this.validateVersion(id, context, apiVersion);
      const client = this.client(id, context);
      const strict = !!beforeCommand && Array.isArray(body.targets) && body.targets.length === 1;
      const dispatch = async (name, request) => {
        // Check cancellation inside the queue, immediately before every actual request.
        beforeCommand?.(name);
        const reply = scriptResult(await client.command(name, request, apiVersion), strict);
        if (strict && reply.taskSummary.length > 1) throw new CheckPointApiError("Unexpected number of script tasks.", { phase: "task", code: "task_count" });
        if (name === "show-task" && reply.taskSummary.some(task => task.id && task.id !== request["task-id"])) {
          throw new CheckPointApiError("Script task ID mismatch.", { phase: "task", code: "task_mismatch" });
        }
        return reply;
      };
      const initial = await dispatch("run-script", body);
      const ids = [...new Set(initial.taskSummary.map(task => task.id).filter(Boolean))];
      if (initial.taskSummary.some(task => completedTask(task, strict, true))) return initial;
      if (!ids.length) {
        if (strict) throw new CheckPointApiError("Missing script task ID.", { phase: "task", code: "task_id_missing" });
        return initial;
      }

      let lastResult = initial;
      for (let attempt = 0; attempt < this.taskPollAttempts; attempt += 1) {
        const results = await Promise.all(ids.map((taskId) => dispatch("show-task", {
          "task-id": taskId,
          "details-level": "full"
        })));
        lastResult = results[0] || lastResult;
        const finished = results.find(reply => reply.taskSummary.some(task => completedTask(task, strict)));
        if (finished) return finished;
        if (attempt < this.taskPollAttempts - 1) {
          const interval = session.largeEnvironmentMode
            ? this.largeEnvironmentTaskPollIntervalMs
            : this.taskPollIntervalMs;
          await new Promise((resolve) => setTimeout(resolve, interval));
        }
      }
      if (strict) throw new CheckPointApiError("Script task did not finish within the polling limit.", { phase: "task", code: "poll_limit" });
      return lastResult;
    });
  }

  async logout(id) {
    const session = this.get(id);
    const uniqueSids = [...new Set(Object.values(session.sids).filter(Boolean))];
    this.sessions.delete(id);
    for (const context of Object.keys(session.sids)) session.sids[context] = "";
    const results = await Promise.allSettled(uniqueSids.map(async (sid) => session.baseClient.withSid(sid).command("logout")));
    return { ok: true, closedContexts: uniqueSids.length, failures: results.filter((item) => item.status === "rejected").length };
  }
}
