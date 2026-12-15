import { apiErrorKind } from "../../check-point-client.js";

// The report is an export boundary. Only known codes and local descriptions
// may cross it, never response bodies, exception messages or task identifiers.
const descriptions = {
  denied: ["Management denied this operation.", "Check the role and object permissions in this domain."],
  invalid_request: ["Management rejected the request.", "Compare the command parameters with the selected API version."],
  unavailable_command: ["The command or endpoint was unavailable.", "Check command support on this server and API version."],
  domain: ["The active domain does not support this request.", "Check the selected management domain and the command's supported domains."],
  session: ["Management could not use the active session.", "Reconnect to this domain and repeat the assessment."],
  object_type: ["Management rejected the object's type or identity.", "Compare the inventory type and UID with the detail command."],
  missing_object: ["The referenced object was not found.", "Refresh discovery and check the object's domain and read permissions."],
  throttled: ["Management rate-limited the request.", "Retry later in large environment mode."],
  service_error: ["The management service returned a server error.", "Check service health and the management logs at the time of this run."],
  timeout: ["Management did not reply within the request timeout.", "Check service latency and network connectivity."],
  socket: ["The connection failed before a complete reply.", "Check connectivity, the server certificate and any intervening proxy."],
  response_parse: ["The response was not valid JSON.", "Verify the management API endpoint and any proxy or gateway errors."],
  request_failed: ["The request failed without a recognized error code.", "Review the management logs for this command and target."],
  inventory_changed: ["The page lacked objects or a stable inventory total.", "Retry after inventory changes finish and check the list response fields."],
  page_progress: ["The page count or ending position was inconsistent.", "Check offset, total and to for this list page."],
  page_uid: ["A list item had a missing or duplicate UID.", "Check the UID fields and page ordering, then refresh the inventory."],
  identity_mismatch: ["Returned identity did not match the requested object.", "Check the returned UID, name and type against the inventory."],
  invalid_community_list: ["A community lacked a name or UID.", "Check the community list fields and read permissions."],
  no_gateway_inventory: ["No security gateways or clusters were listed.", "Check the selected management domain and inventory permissions."],
  missing_member_uid: ["No trusted member UID was available. Script skipped.", "Check cluster member UIDs and names in the full cluster details."],
  unsupported_gateway_type: ["No verified diagnostic path for this gateway type.", "Check whether the API exposes a supported managed gateway or cluster."],
  sic_unconfirmed: ["SIC communication was not confirmed. Script skipped.", "Check the member's SIC status and management connectivity."],
  task_count: ["Expected a single script task.", "Check the single-target task list returned by management."],
  task_mismatch: ["The reply identified a different task.", "Compare the submitted and polled task identities in the management logs."],
  task_id_missing: ["Management did not return a usable script task ID.", "Check the run-script response structure and account permissions."],
  poll_limit: ["Polling ended before a final task status was verified.", "Check the original task status in management before retrying."],
  task_failed: ["The task did not report successful completion.", "Review this gateway's task status in management."],
  task_details: ["A single execution could not be identified.", "Check task-details on the completed task for this member."],
  execution_failed: ["The gateway execution reported a failure.", "Inspect the task in management for script permissions and member errors."],
  target_mismatch: ["The task identified a different gateway.", "Compare the task's gateway name and UID with this member."],
  missing_output: ["No usable command output was returned.", "Check the task's command output and Base64 encoding in management."],
  getter_failed: ["The ML-KEM getter failed.", "Check support for use_mlkem_over_kyber on the installed release and take."],
  cpinfo_failed: ["cpinfo did not complete successfully.", "Check availability of cpinfo -y all in the script environment."],
  cpshared_missing: ["No CPshared section was returned.", "Check for a [CPshared] header in the gateway package listing."],
  cpshared_ambiguous: ["Several CPshared sections were returned.", "Verify the active release and take directly on this member."],
  hotfix_unknown: ["No recognized Jumbo Hotfix record followed CPshared.", "Verify the release and take. An absent record does not establish that no hotfix is installed."],
  unexpected_records: ["The combined diagnostic returned unexpected records.", "Check the target and the management task output for additional messages."],
  release_mismatch: ["Configured and installed releases differ.", "Compare the gateway or member identity and configured release with its CPshared package."],
  unexpected_output: ["The output did not match the expected 0 or 1 assignment.", "Verify the getter output and release or hotfix support on this member."]
};

function errorInfo(error) {
  const http = error?.statusCode;
  const status = Number.isInteger(http) && http >= 100 && http <= 599 ? http : null;
  const token = error?.code ?? error?.response?.code ?? error?.response?.errors?.[0]?.code;
  const recognized = apiErrorKind(token);
  if (recognized) return { status, code: token, kind: recognized };
  let kind = "request_failed";
  if (error?.phase === "timeout" || status === 408) kind = "timeout";
  else if (error?.phase === "socket") kind = "socket";
  else if (error?.phase === "response-parse") kind = "response_parse";
  else if (status === 403 || status === 401) kind = "denied";
  else if (status === 404 || status === 405) kind = "unavailable_command";
  else if (status === 429) kind = "throttled";
  else if (status >= 500) kind = "service_error";
  else if (status >= 400) kind = "invalid_request";
  return { status, code: kind, kind };
}

// Count the actual requests separately from report.reads, which records each
// list once. A valid response that fails a local check is an evidence issue,
// so it must not inflate the number of failed API requests.
export function tracePhase(phase) {
  const requests = new Map(), issues = [];
  function request(name) {
    if (!requests.has(name)) requests.set(name, { phase, name, count: 0, failed: 0 });
    requests.get(name).count++;
  }
  function issue(name, target, code, status = null, kind = code) {
    if (typeof code !== "string" || !Object.hasOwn(descriptions, kind)) return;
    const [reason, advice] = descriptions[kind];
    const next = kind === "denied" && name === "run-script"
      ? "Verify one-time script permissions for this gateway and session."
      : advice;
    const label = typeof target === "string" ? target.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 160) : "";
    issues.push({ phase, name, target: label, status, code, reason, next });
  }
  function failure(name, target, error) {
    if (error?.phase === "pagination" || error?.phase === "task") {
      issue(name, target, error.code);
      return;
    }
    const request = requests.get(name);
    if (request) request.failed++;
    const { status, code, kind } = errorInfo(error);
    issue(name, target, code, status, kind);
  }
  function snapshot() { return { requests: [...requests.values()], issues }; }
  return { request, issue, failure, snapshot };
}
