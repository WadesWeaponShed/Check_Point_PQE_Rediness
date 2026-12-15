// These diagnostics are never general command or script endpoints. The selector
// comes from a verified managed gateway / member, never from a browser field.
export const overrideCommand = "fw ctl get int use_mlkem_over_kyber";

// Keep both probes in the same single-target job. Test each exit status before
// filtering its stdout, then send only two bounded records back to management.
// Never place an object's name, UID, or input from a web request in this script.
export const combinedCommand = String.raw`if pqe_kernel=$(fw ctl get int use_mlkem_over_kyber 2>&1); then
  printf '%s\n' "$pqe_kernel" | awk '
    /^[[:space:]]*use_mlkem_over_kyber[[:space:]]*=[[:space:]]*[01][[:space:]]*$/ { value=$0 }
    END { if (NR == 1 && value != "") print value; else print "PQE_GET_INVALID" }'
else
  printf '%s\n' PQE_GET_FAILED
fi
if pqe_info=$(cpinfo -y all 2>&1); then
  printf '%s\n' "$pqe_info" | awk '
    /^[[:space:]]*\[CPshared\][[:space:]]*$/ { headers++; line=NR+1; next }
    NR == line {
      gsub(/^[ \t]+|[[:space:]]+$/, "")
      if (length($0) < 96 && /^HOTFIX_R[0-9][0-9](_[0-9][0-9]?)?_JUMBO_HF_MAIN[ \t]+Take:[ \t]*[0-9]+$/) packageLine=$0
    }
    END {
      if (!headers) print "PQE_CPSHARED_MISSING"
      else if (headers != 1) print "PQE_CPSHARED_AMBIGUOUS"
      else if (!packageLine) print "PQE_HOTFIX_UNKNOWN"
      else print packageLine
    }'
else
  printf '%s\n' PQE_CPINFO_FAILED
fi`;

const sicStates = new Set(["communicating", "not communicating", "uninitialized", "initialized",
  "unknown", "failed", "waiting_for_first_connection"]);

const normalized = value => typeof value === "string" ? value.trim().toLowerCase() : "";
const successful = status => status === 0 || ["succeeded","success","succeed","successful","0"].includes(normalized(status));

// Only a single, successful execution with an exact kernel response can be used.
// The framework's generic output may contain status descriptions, so don't parse it.
function verifiedOutput(result, target, onIssue) {
  function reject(code) { onIssue(code); return null; }
  const tasks = result?.taskSummary;
  if (!Array.isArray(tasks) || tasks.length !== 1) return reject("task_count");
  const [task] = tasks;
  if (!successful(task?.status)) return reject("task_failed");
  if (!Array.isArray(task.executions) || task.executions.length !== 1 || !task.executions[0]) return reject("task_details");
  const [run] = task.executions;
  if (run.error || (run.status && !successful(run.status))) return reject("execution_failed");
  if (run.targetUid && run.targetUid !== target.uid) return reject("target_mismatch");
  if (run.target && run.target !== target.name && run.target !== target.uid) return reject("target_mismatch");
  if (typeof run.output !== "string" || !run.output.trim()) return reject("missing_output");
  return run.output.trim();
}

function kernelValue(output,onIssue) {
  const match = /^use_mlkem_over_kyber[ \t]*=[ \t]*([01])$/.exec(output.trim());
  if (match) return Number(match[1]);
  onIssue(output==="PQE_GET_FAILED" ? "getter_failed" : "unexpected_output");
  return null;
}

export function overrideValue(result, target, onIssue = () => {}) {
  const output=verifiedOutput(result,target,onIssue);
  return output===null ? null : kernelValue(output,onIssue);
}

// Parse the package line only. Preserve minor release digits (R82_10 -> R82.10).
export function hotfixValue(line) {
  if (typeof line!=="string") return null;
  const match=/^HOTFIX_R([0-9]{2})(?:_([0-9]{1,2}))?_JUMBO_HF_MAIN[ \t]+Take:[ \t]*([1-9][0-9]{0,3})$/.exec(line.trim());
  if (!match) return null;
  return {release:"R"+match[1]+(match[2]?"."+match[2]:""),take:Number(match[3])};
}

const versionErrors=new Map([
  ["PQE_CPINFO_FAILED",["cpinfo_failed","cpinfo did not complete successfully."]],
  ["PQE_CPSHARED_MISSING",["cpshared_missing","No CPshared section found."]],
  ["PQE_CPSHARED_AMBIGUOUS",["cpshared_ambiguous","Multiple CPshared sections found."]]
]);

function readBoth(row,result,target,onIssue) {
  const output=verifiedOutput(result,target,onIssue);
  if (output===null) return;
  const lines=output.split(/\r?\n/);
  if (lines.length>2) {
    onIssue("unexpected_records");
    row.versionReason="Unexpected extra output. Check the script response.";
    return;
  }
  row.value=kernelValue(lines[0],onIssue);
  const hotfix=hotfixValue(lines[1]);
  if (hotfix) Object.assign(row,hotfix,{versionReason:""});
  else {
    const [code,reason]=versionErrors.get(lines[1])||["hotfix_unknown","No verified CPshared Jumbo Hotfix release and take."];
    row.versionReason=reason;
    onIssue(code);
  }
}

export async function checkGateway(sessions, id, version, target, beforeCommand, fail, issue = () => {}, versionCheck = false) {
  const {uid, name} = target;
  const row = { name, sic: "unavailable", value: null, reason: "" };
  if (versionCheck) Object.assign(row,{release:"",take:null,versionReason:"Version check skipped."});
  if (!uid) return { ...row, sic: "skipped", reason: "Member UID unavailable. Script skipped." };
  let current;
  const count = command => { current = beforeCommand(command); };
  try {
    count("test-sic-status");
    const response = await sessions.command(id, "test-sic-status", {uid}, "primary", version);
    const state = normalized(response?.["sic-status"]);
    row.sic = sicStates.has(state) ? state : "unknown";
    if (row.sic !== "communicating") {
      issue(current, "sic_unconfirmed");
      return { ...row, reason: "SIC communication was not confirmed. Script skipped." };
    }
    if (versionCheck) row.versionReason="Version evidence unavailable. See API Collection.";
    const result = await sessions.runScript(id, {
      "script-name": versionCheck ? "PQE ML-KEM and JHF" : "PQE ML-KEM override",
      script: versionCheck ? combinedCommand : overrideCommand, targets: [uid], timeout: 30
    }, "primary", version, {beforeCommand: count});
    const reportIssue=code=>issue(current, code);
    if (versionCheck) readBoth(row,result,target,reportIssue);
    else row.value = overrideValue(result, target, reportIssue);
    if (row.value === null) row.reason = "No verified kernel value. Check the task, release and hotfix support.";
  } catch (error) {
    fail(current, error);
    row.reason = row.sic === "communicating"
      ? "Gateway command unavailable. Check one-time script permissions and task status."
      : "SIC test unavailable. Check connectivity and permissions. Script skipped.";
  }
  return row;
}
