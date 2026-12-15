// Read-only interpretation of Management API data. Results describe configuration,
// never the algorithms negotiated by a running tunnel.
const array = value => Array.isArray(value) ? value : [];
const text = value => typeof value === "string" ? value.trim() : "";
const label = ref => text(ref?.name) || text(ref?.uid) || text(ref);
const token = value => text(value).toLowerCase().replace(/[ _-]/g, "");
const isBool = value => typeof value === "boolean";
const group = /^group(1|2|5|1[4-9]|20|21|24)$/;
const minDh = 19;
export const q4Criteria = `aes-gcm-dh${minDh}-v2`;
const mlkem = /^mlkem(512|768|1024)$/;
const kyber = /^kyber(512|768|1024)$/;
const additionalMethod = method => method === "none" || mlkem.test(method) || kyber.test(method) || group.test(method);
const ikeMethods = new Map([
  ["ikev2only", "IKEv2 only"], ["preferikev2butsupportikev1", "Prefer IKEv2, allow IKEv1"],
  ["ikev1foripv4andikev2foripv6only", "IKEv1 for IPv4, IKEv2 for IPv6"], ["ikev1only", "IKEv1 only"]
]);

const suites = new Map([["custom","Custom"],["vpna","VPN A"],["vpnb","VPN B"],
  ["suitebgcm128","Suite-B-GCM-128"],["suitebgcm256","Suite-B-GCM-256"]]);
const approvedPresets = new Map([
  ["Suite-B-GCM-128", "AES-GCM-128, SHA-256, EC DH group 19"],
  ["Suite-B-GCM-256", "AES-GCM-256, SHA-384, EC DH group 20"]
]);
function suiteName(value) {
  if (value == null || value === "") return "Missing";
  return suites.get(token(value)) || "Unrecognized";
}

// Suite-B defines the cipher suite. Its phase switches still select the exchange.
export function proposalSuite(community) {
  const suite = suiteName(community["encryption-suite"]);
  return suite === "Custom" || approvedPresets.has(suite) ? suite : null;
}

export function usesMke(phase, second) {
  return phase?.["use-multiple-key-exchanges"] === true && (!second || phase["ike-p2-use-pfs"] === true);
}

// The community's DH settings and the base group of a multiple exchange
// profile are independent. Phase 2 only has its own group with PFS on.
function tunnelDh(phase, second) {
  if (second && phase?.["ike-p2-use-pfs"] !== true) return null;
  const field = second ? "ike-p2-pfs-dh-grp" : "diffie-hellman-group";
  const match = group.exec(token(phase?.[field]));
  return match ? Number(match[1]) : null;
}

function tunnelCipher(phase) {
  const algorithm = token(phase?.["encryption-algorithm"]);
  const aes = /^aes(gcm)?(128|192|256)$/.exec(algorithm);
  if (aes) return (aes[1] ? "AES-GCM-" : "AES-") + aes[2];
  if (/^(3?des|des40cp|cast|cast40|null)$/.test(algorithm)) return algorithm.toUpperCase();
  return algorithm ? "Other cipher" : "Cipher unverified";
}

// Only field presence, enumerated names, booleans and list sizes cross this boundary.
// A missing array must remain distinguishable from a returned empty array.
export function communityEvidence(community) {
  const length = field => {
    const count = community.membership?.[field];
    if (Number.isSafeInteger(count) && count >= 0) return count;
    return Array.isArray(community[field]) ? community[field].length : null;
  };
  const phase = field => {
    const value = community[field];
    if (value==null) return "missing";
    if (typeof value!=="object" || Array.isArray(value)) return "invalid";
    return Object.keys(value).length ? "present" : "empty";
  };
  const star=community.type==="vpn-community-star";
  const flag = value => isBool(value) ? value : null;
  const {enabled, members, traffic, routing, excluded} = accessSettings(community, star);
  const suite = suiteName(community["encryption-suite"]);
  const proposalFlags = phase => {
    const {methods: inactiveMethods} = inactivePqe(phase);
    return {
      multiple:flag(phase?.["use-multiple-key-exchanges"]),
      standard:flag(phase?.["use-standard-proposal"]),
      ...(inactiveMethods.length ? {inactiveMethods} : {})
    };
  };
  return {
    command:star?"show-vpn-community-star":"show-vpn-community-meshed",
    suite,
    ...(suite==="Custom" ? {tunnel:[community["ike-phase-1"],community["ike-phase-2"]].map((phase,i)=>({
      cipher:tunnelCipher(phase), dh:tunnelDh(phase,i===1)
    }))} : {}),
    access:{implied:flag(enabled),scope:enabled===true ? members || "" : "",traffic:flag(traffic),routing:flag(routing),
      excluded:Array.isArray(excluded) ? excluded.length : null},
    method:ikeMethods.get(token(community["encryption-method"])) || "Unknown",
    ...(isBool(community.supportIkeV2) ? {supportIkeV2:community.supportIkeV2} : {}),
    phase1Flags:proposalFlags(community["ike-phase-1"]),
    phase2Flags:{...proposalFlags(community["ike-phase-2"]),pfs:flag(community["ike-phase-2"]?.["ike-p2-use-pfs"])},
    phase1:phase("ike-phase-1"),phase2:phase("ike-phase-2"),
    overrides:Number.isSafeInteger(community.overrideCount) && community.overrideCount >= 0
      ? community.overrideCount : length("granular-encryptions"),
    ...(star ? {centers:length("center-gateways"),satellites:length("satellite-gateways"),
      centerMesh:isBool(community["mesh-center-gateways"])?community["mesh-center-gateways"]:null}
      : {members:length("gateways")})
  };
}

function suiteGap({suite, phase1, phase2, phase1Flags, phase2Flags}) {
  const state = value => value === true ? "on" : value === false ? "off" : "unreported";
  const flags = data => `multiple exchanges ${state(data.multiple)}, standard proposal ${state(data.standard)}`;
  const fields = `ike-phase-1 ${phase1} (${flags(phase1Flags)}). ike-phase-2 ${phase2} (${flags(phase2Flags)}, PFS ${state(phase2Flags.pfs)}).`;
  if (suite==="Missing" || suite==="Unrecognized") return {
    cause:"Community encryption suite "+suite.toLowerCase(),
    evidence:"Community encryption-suite is "+suite.toLowerCase()+". "+fields,
    next:"Check encryption-suite in the full community response. Confirm the API version and field access."
  };
  return {cause:"Community preset "+suite,
    evidence:`Community uses the ${suite} preset. The returned proposal fields may be inactive for a preset. ${fields}`,
    next:"Verify the effective multiple key exchange and standard proposal options for both phases in SmartConsole."};
}

function index(items) {
  const uids = new Map(), names = new Map();
  for (const item of array(items)) {
    if (text(item?.uid)) uids.set(item.uid, item);
    if (!text(item?.name)) continue;
    const prior = names.get(item.name);
    names.set(item.name, prior === null || (prior && prior.uid !== item.uid) ? null : item);
  }
  return ref => {
    const match = ref?.uid ? uids.get(ref.uid) : uids.get(ref) || names.get(label(ref));
    return typeof ref === "object" && ref ? { ...ref, ...match } : match || { uid: text(ref) };
  };
}

function row(scope, check, status, severity, title, evidence, recommendation, validation, rollback, owner = "VPN administrator") {
  return { check, status, severity: status === "finding" || status === "unknown" ? severity : "info",
    title, ...scope, evidence, recommendation, validation, rollback, owner };
}

function incomplete(scope, check, reason) {
  return row(scope, check, "unknown", "medium", "More VPN evidence needed", reason,
    "Confirm the missing details in SmartConsole before changing the VPN.",
    "Repeat the assessment with complete, current object details.", "Keep the current configuration.");
}

// Management can return a release with a suffix. A diagnostic must supply one
// exact release and a valid Jumbo Hotfix Take before it can fill a gap.
export function versionEvidence(version, release, take) {
  const configured = /^R?\d{2}(?:\.\d{1,2})?\b/i.exec(text(version))?.[0] || "";
  const installed = typeof release === "string" && /^R\d{2}(?:\.\d{1,2})?$/.test(release) &&
    Number.isInteger(take) && take >= 1 && take <= 9999 ? release : "";
  const normalize = value => value.replace(/^R/i, "").replace(/\.00?$/, "");
  const mismatch = !!(configured && installed && normalize(configured) !== normalize(installed));
  return { configured, installed, mismatch };
}

// Only evidence on the community itself can establish the configured method.
function communityIke(scope, community) {
  const method = token(community["encryption-method"]);
  const name = ikeMethods.get(method);
  const support = community.supportIkeV2;
  const evidence = [
    name ? `Community encryption-method is ${name}.` : "Community encryption-method is missing or unrecognized.",
    isBool(support) ? `Community supportIkeV2 = ${support}.` : ""
  ].filter(Boolean).join(" ");
  const recommendation = "PQE requires all VPN communities be set to IKEv2 Only.";
  const verify = "Confirm the community’s encryption method in SmartConsole. Verify gateway compatibility and Traditional Mode separately.";
  const rollback = "Retain the previous community settings until testing is complete.";
  if (support === false || (name && method !== "ikev2only" && method !== "preferikev2butsupportikev1")) {
    return row(scope, "Q1", "finding", "medium",
      support === false ? "Community reports IKEv2 support disabled" : "Community permits IKEv1", evidence,
      recommendation, verify, rollback);
  }
  if (!name) {
    const issue = incomplete(scope, "Q1", evidence);
    issue.title = issue.cause = "Community IKE method unverified";
    issue.recommendation = recommendation;
    return issue;
  }
  const finding = method === "ikev2only"
    ? row(scope, "Q1", "met", "info", "VPN Community Requires IKEv2 Only",
      "This VPN community is configured to use IKEv2 Only. All VPN members must support IKEv2 to establish a VPN tunnel. Connections using IKEv1 are not permitted.\n\n" +
      "IKEv2 is required for Quantum Safe Key Exchange. This community meets that requirement, although enabling IKEv2 alone does not guarantee post-quantum protection.",
      "Keep IKEv2 Only enabled. Review the Phase 1 and Phase 2 Quantum Safe Key Exchange settings to confirm that ML-KEM is required and standard fallback is disabled.",
      verify, rollback)
    : row(scope, "Q1", "finding", "medium", "VPN Community Allows IKEv1 Fallback",
      "This VPN community is configured to Prefer IKEv2, allow IKEv1. When a VPN peer does not support IKEv2, the Security Gateway can establish a VPN tunnel using IKEv1.\n\n" +
      "IKEv1 does not support Quantum Safe Key Exchange. Any VPN tunnel established using IKEv1 will therefore lack post-quantum protection.",
      "Post-quantum encryption requires IKEv2. Configure this VPN community to use IKEv2 Only after confirming that all VPN members support IKEv2.\n\n" +
      "In SmartConsole, open VPN Communities → Select Community → Encryption → Encryption Method and select IKEv2 Only.",
      verify, rollback);
  finding.technicalDetails = "encryption-method = " + text(community["encryption-method"]) +
    (support === true ? ". supportIkeV2 = true" : "");
  return finding;
}

// RFC 9370 forbids selecting an algorithm twice. Match each mandatory slot to
// a distinct method. NONE makes a slot optional and may be selected repeatedly.
function feasible(slots, accept) {
  const assigned = new Map();
  function assign(slot, seen) {
    if (slot.includes("none")) return true;
    for (const method of slot) {
      if (seen.has(method) || !accept(method)) continue;
      seen.add(method);
      if (!assigned.has(method) || assign(assigned.get(method), seen)) {
        assigned.set(method, slot);
        return true;
      }
    }
    return false;
  }
  return slots.every(slot => assign(slot, new Set()));
}

// Q2 uses the profile's base exchange and additional method slots.
function mkeSettings(p) {
  const base = array(p["key-exchange-methods"]).map(token);
  const additional = [];
  for (let i = 1; i <= 7; i++) {
    const raw = p[`additional-key-exchange-${i}-methods`];
    if (raw == null || (Array.isArray(raw) && !raw.length)) continue;
    additional.push({ i, raw, methods: Array.isArray(raw) ? raw.map(token) : null });
  }
  return { name: label(p) || "MKE", base, additional };
}

// Only describe recognized algorithms supplied inline. Never fetch an inactive
// reference or infer an enabled method from a profile name or comment.
function inactivePqe(phase) {
  const ref = phase?.["multiple-key-exchanges"];
  const algorithms = new Set(), fields = [];
  if (phase?.["use-multiple-key-exchanges"] !== false || !ref) return {methods: [], fields};
  for (const {i, methods} of mkeSettings(ref).additional) {
    const values = new Set();
    for (const method of methods || []) {
      if (!mlkem.test(method) && !kyber.test(method)) continue;
      const value = method.replace(mlkem, "ML-KEM-$1").replace(kyber, "Kyber-$1");
      values.add(value.toLowerCase());
      algorithms.add(kyber.test(method) ? value + " (legacy)" : value);
    }
    if (values.size) fields.push(`additional-key-exchange-${i}-methods = ${[...values].join(", ")}`);
  }
  return {methods: [...algorithms], fields};
}

// Describe the saved proposal. Runtime overrides stay in gateway inventory.
function proposal(phase, mke, second) {
  const enabled = phase?.["use-multiple-key-exchanges"], standard = phase?.["use-standard-proposal"];
  const disabled = enabled === false;
  const pfs = phase?.["ike-p2-use-pfs"];
  if (second && pfs !== true) {
    if (pfs === false) return { state: "na", enabled, saved: inactivePqe(phase) };
    return { detail: "Phase 2 needs a boolean ike-p2-use-pfs value.", pfsBlocked: true, disabled,
      saved: inactivePqe(phase) };
  }
  if (disabled) {
    const detail = standard === false ? "use-standard-proposal = false. Both proposal switches are off."
      : "The use-standard-proposal flag is missing or invalid.";
    return { disabled, saved: inactivePqe(phase), ...(standard === true ? { state: "off" } : { detail }) };
  }
  if (enabled !== true || !isBool(standard)) return { detail: "Check use-multiple-key-exchanges and use-standard-proposal. Both must be reported as booleans." };

  const { name, base, additional } = mke;
  const details = [];
  const slots = [base];
  if (!base.length || base.some(m => !group.test(m))) return { detail: "The referenced MKE profile or its base DH group is unavailable." };
  for (const {i, raw, methods: slot} of additional) {
    if (!slot) return { detail: `MKE slot ${i} has an unrecognized format.` };
    if (!slot.every(additionalMethod)) {
      return { detail: `MKE slot ${i} contains an unrecognized method.` };
    }
    slots.push(slot);
    details.push(`slot ${i} (${raw.join(", ")})`);
  }
  if (slots.length === 1) return { detail: "The referenced MKE profile has no visible additional methods." };
  if (!feasible(slots, () => true)) return { detail: "No valid combination of distinct key exchanges was found." };
  const methods = slots.flat();
  const legacy = methods.some(m => kyber.test(m));
  // Evaluate the profile even when a separate standard proposal is enabled.
  // Removing that proposal cannot require ML-KEM if the profile can skip it.
  const alternateFallback = feasible(slots, m => !mlkem.test(m));
  const fallback = standard || alternateFallback;
  const classical = standard || feasible(slots, m => !mlkem.test(m) && !kyber.test(m));
  const mlKemMethods = [...new Set(methods.filter(m => mlkem.test(m)).map(m => m.replace(mlkem, "ML-KEM-$1")))];
  const state = mlKemMethods.length ? fallback ? "optional" : "required" : legacy ? "legacy" : "off";
  // Keep the default MKE base in the proposal calculation without calling it out in the report.
  const baseText = base.length === 1 && base[0] === "group15" ? "" : base.map(m => "DH " + m.slice(5)).join(", ") + " and ";
  const detail = `use-multiple-key-exchanges = true. ${name} uses ${baseText}${details.join(", ")}. Standard proposal ${standard ? "enabled" : "disabled"}.`;
  return { state, legacy, standard, alternateFallback, classical, detail, mlKemMethods };
}

const standardFallback = "Standard fallback allowed";
const mlKemRequired = "ML-KEM required";

function explainMlKem(finding, methods, settings) {
  const algorithms = new Intl.ListFormat("en").format(methods);
  finding.technicalDetails = finding.evidence;
  if (finding.exchange === mlKemRequired) {
    const required = methods.length === 1 ? algorithms : "ML-KEM";
    finding.title = "ML-KEM required: Standard Fallback Disabled";
    finding.evidence = `Quantum Safe Key Exchange is enabled. This VPN community requires ${required} for ${finding.phase}. ` +
      (methods.length > 1 ? `The configured methods are ${algorithms}. ` : "") +
      "Standard fallback is disabled, so the exchange stops if the gateways cannot agree on ML-KEM.";
    finding.recommendation = `Keep these settings. Confirm that all VPN members support ${required}, then check a live tunnel to see which method the gateways used.`;
    return;
  }
  finding.evidence = `Quantum Safe Key Exchange is enabled using ${algorithms}. However, this VPN community still allows connections without post-quantum protection as fallback. ` +
    "A Security Gateway with Quantum Safe Key Exchange and standard exchange enabled starts an IKE negotiation by sending a PQC proposal and a standard proposal. " +
    "If the VPN peer gateway does not agree to use PQC, the peer gateway continues the negotiation using the standard proposal.";
  finding.recommendation = "To require post-quantum protection, disable standard fallback after confirming all VPN members support ML-KEM.";
  if (token(settings["encryption-method"]) !== "ikev2only") {
    finding.recommendation += " Also check that the community requires IKEv2 only.";
  }
}

// Report configuration paths independently of rollout goals and observed IKE state.
function exchangeLabel(result, settings) {
  if (result.state === "na") return "N/A";
  if (!result.state) return "Unknown";
  if (result.state === "off") return "Standard only";
  if (settings.supportIkeV2 === false) return "Unknown";
  const method = token(settings?.["encryption-method"]);
  if (method === "ikev1only") return "Standard only";
  if (result.classical || (ikeMethods.has(method) && method !== "ikev2only")) return standardFallback;
  if (method !== "ikev2only") return "Unknown";
  if (result.state === "required") return mlKemRequired;
  return "PQC required";
}

const enableQuantum = "In SmartConsole, open VPN Communities, select this community, go to Encryption and enable “Quantum Safe Key Exchange”.";
const encryptionPage = "In SmartConsole, open VPN Communities → Select Community → Encryption";

function dependentExchange(scope, {enabled, saved}) {
  const evidence = "Perfect Forward Secrecy (PFS) is disabled for this VPN community. As a result, Phase 2 relies on key material established during Phase 1 instead of performing an independent key exchange.\n\n" +
    "VPN traffic remains encrypted. However, without PFS, there is no separate Phase 2 key exchange to evaluate for post-quantum protection.";
  const recommendation = enabled === false
    ? "Enable Perfect Forward Secrecy and Quantum Safe Key Exchange to provide independent post-quantum key exchanges during Phase 2. Confirm compatibility with all VPN members before making changes.\n\n" +
      encryptionPage + " and enable both of the following options.\n- Use Perfect Forward Secrecy\n- Quantum Safe Key Exchange"
    : "Confirm compatibility with all VPN members before enabling Perfect Forward Secrecy for an independent Phase 2 key exchange.\n\n" +
      encryptionPage + " and select Use Perfect Forward Secrecy. " + (enabled === true
        ? "Quantum Safe Key Exchange is already selected. Review the Phase 2 methods and fallback settings."
        : "Check whether Quantum Safe Key Exchange is enabled for Phase 2.");
  const finding = row(scope, "Q2", "na", "info", "Phase 2 Key Exchange Depends on Phase 1", evidence,
    recommendation, "Confirm the Phase 2 settings.", "Keep the current settings.");
  finding.technicalDetails = ["ike-p2-use-pfs = false",
    "use-multiple-key-exchanges = " + (isBool(enabled) ? enabled : "unverified"), ...saved.fields].join("\n");
  return finding;
}

function disabledExchange(scope, result, strict) {
  const {methods, fields} = result.saved;
  const verify = `Run the assessment again and confirm use-multiple-key-exchanges = true for ${scope.phase}. Check the selected profile and fallback settings.`;
  const rollback = "Retain the previous community proposals until testing succeeds.";
  if (result.state === "off") {
    const configured = methods.length
      ? `This VPN community has ${new Intl.ListFormat("en").format(methods)} configured. However, Quantum Safe Key Exchange is disabled, preventing the community from using its configured post-quantum encryption methods.`
      : "Quantum Safe Key Exchange is disabled for this VPN community. The community settings do not identify a saved post-quantum method.";
    const evidence = configured + `\n\nCurrently, only standard key exchange is enabled for ${scope.phase}, leaving VPN communications without post-quantum protection during this phase.`;
    const recommendation = (methods.length
      ? "Enable Quantum Safe Key Exchange after confirming that all VPN members support the configured post-quantum encryption method" + (methods.length > 1 ? "s." : ".")
      : "Choose a post-quantum method that all VPN members support before enabling Quantum Safe Key Exchange.") +
      "\n\n" + encryptionPage + " and select Quantum Safe Key Exchange.\n\n" +
      "Review the standard fallback settings to determine whether post-quantum protection should be optional or mandatory.";
    const finding = row(scope, "Q2", "finding", strict ? "high" : "medium", "Quantum Safe Key Exchange Disabled",
      evidence, recommendation, verify, rollback);
    finding.technicalDetails = ["use-multiple-key-exchanges = false", "use-standard-proposal = true", ...fields].join("\n");
    return finding;
  }
  // A missing PFS flag or an unconfirmed standard proposal cannot establish a standard-only exchange.
  const saved = methods.length
    ? `${methods.join(", ")} ${methods.length === 1 ? "is" : "are"} configured but inactive.`
    : "The reply does not identify any saved PQE methods.";
  const detail = `${saved} Quantum Safe Key Exchange is disabled (use-multiple-key-exchanges = false), so this community does not use multiple key exchanges in ${scope.phase}. ${result.detail}`;
  const recommendation = enableQuantum + (result.pfsBlocked ? " Also review Phase 2 PFS in Q5." : "");
  const title = result.pfsBlocked ? "Phase 2 PFS unverified"
    : methods.length ? "PQE methods configured but inactive" : "Quantum Safe Key Exchange disabled";
  return row(scope, "Q2", result.pfsBlocked ? "unknown" : "finding", "medium", title, detail, recommendation, verify, rollback);
}

// One result per phase covers the proposal and any paths that bypass it.
function exchange(scope, result, strict, settings) {
  if (result.disabled) return disabledExchange(scope, result, strict);
  const { state, detail, legacy, standard } = result;
  if (!state) return incomplete(scope, "Q2", detail);
  if (state === "na") return dependentExchange(scope, result);
  const titles = { off: "No post-quantum proposal", legacy: "Legacy Kyber profile", optional: "ML-KEM optional", required: "ML-KEM required by proposal" };
  const supported = state === "optional" || state === "required";
  const outcome = (status, severity, recommendation, context = "") => row(scope, "Q2", status, severity,
    titles[state], [detail, context].filter(Boolean).join(" "), recommendation,
    "Confirm the negotiated method at both ends during establishment and rekey.",
    "Retain the previous community proposals until testing succeeds.");
  const method = token(settings["encryption-method"]);
  if (supported && settings.supportIkeV2 === false) {
    return outcome("finding", "high", "Confirm the community’s IKE method and IKEv2 support before relying on its proposals.",
      "Community supportIkeV2 = false.");
  }
  if (strict && (state !== "required" || (ikeMethods.has(method) && method !== "ikev2only"))) {
    return outcome("finding", "high", "Test a mandatory profile in a lab before removing fallback.",
      "At least one path does not require ML-KEM.");
  }
  if (standard === false && legacy) {
    return outcome("finding", "high",
      "Verify gateway compatibility with the configured Kyber proposal before relying on it without standard fallback.");
  }
  if (!supported) return outcome("finding", "medium", "Check gateway support before piloting an ML-KEM profile for the community.");
  if (!ikeMethods.has(method)) {
    return outcome("unknown", "medium", "Confirm the IKE method and fallback settings in SmartConsole.",
      "The community IKE method is unavailable.");
  }
  if (method !== "ikev2only") {
    return outcome("finding", "medium", "Review the community IKE method in Q1 before relying on the configured proposals.",
      "The community permits IKEv1.");
  }
  return outcome("met", "info", "Verify the negotiated exchange separately.");
}

const tunnelPass = "Tunnel cryptography meets baseline";
const tunnelOptions = [
  ...Array.from(approvedPresets, ([suite, algorithms]) => `${suite} — ${algorithms}.`),
  "Custom encryption — Choose AES-GCM-128 or AES-GCM-256 independently for Phase 1 and Phase 2.",
  `Custom DH groups — Use DH group ${minDh} (256-bit ECP), 20 (384-bit ECP) or 21 (521-bit ECP) for Phase 1 and, when PFS is enabled, Phase 2.`
].join("\n");

function presetHardening(scope, suite) {
  return row(scope, "Q4", "met", "info", tunnelPass,
    `Community encryption-suite is ${suite}. Preset algorithms include ${approvedPresets.get(suite)}.`,
    `Keep the ${suite} preset.\n${tunnelOptions}`,
    "Confirm the selected suite on the VPN community’s Encryption page in SmartConsole.",
    "Retain the current encryption suite.");
}

function tunnelImprovement(scope, badCiphers, weakDh, details, notes) {
  const sameCipher = badCiphers.length === 2 && badCiphers[0].cipher === badCiphers[1].cipher;
  const sameAes = sameCipher && /^AES-(128|256)$/.test(badCiphers[0].cipher);
  const ciphers = sameCipher
    ? [`${badCiphers[0].cipher}${sameAes ? " encryption" : ""} for both Phase 1 and Phase 2`]
    : badCiphers.map(({cipher, name}) => `${cipher} for ${name}`);
  const list = new Intl.ListFormat("en");
  const settings = [list.format(ciphers), list.format(weakDh)].filter(Boolean).join(", along with ");
  const evidence = `This VPN community is configured to use ${settings}.\n\n` +
    (sameAes ? "Although these settings provide encryption, they" : "These settings") +
    " fall below the recommended cryptographic baseline established for this PQE assessment.\n\n" +
    "AES-GCM provides both encryption and data integrity, while the recommended Diffie-Hellman groups provide stronger key exchange options for this baseline.";
  const custom = [];
  if (badCiphers.length) {
    const affected = badCiphers.length === 2 ? "both phases" : badCiphers[0].name;
    custom.push(`configure AES-GCM-128 or AES-GCM-256 for ${affected}`);
  }
  if (weakDh.length) custom.push(`select Diffie-Hellman Group ${minDh} or higher for each applicable key exchange`);
  const recommendation = [
    "Update the VPN community’s encryption settings after confirming compatibility with all VPN members.",
    "For simplified configuration, select either of the following encryption suites.\n- Suite-B-GCM-128\n- Suite-B-GCM-256",
    `If using a custom encryption suite, ${custom.join(" and ")}.`,
    ...notes, encryptionPage + " to review these settings."
  ].join("\n\n");
  const finding = row(scope, "Q4", "finding", "medium", "Tunnel Cryptography Requires Improvement",
    evidence, recommendation + "\n" + tunnelOptions,
    "Confirm compatibility before changing the suite. Verify both phases during rekey.", "Revert to the previously agreed tunnel suite.");
  finding.technicalDetails = details.join("\n");
  return finding;
}

function hardening(scope, phases) {
  const weakDh = [], badCiphers = [], missing = [], evidence = [], details = [];
  let hasGroup24 = false;
  phases.forEach((phase, i) => {
    const name = `Phase ${i + 1}`;
    const cipher = text(phase?.["encryption-algorithm"]), hash = text(phase?.["data-integrity"]);
    // For both GCM sizes, keep the displayed integrity value as context only.
    if (!cipher) missing.push(`${name} cipher`);
    else if (!/^aesgcm(128|256)$/.test(token(cipher))) badCiphers.push({name, cipher: cipher.toUpperCase()});

    // Q4 reads the community's custom fields independently of the Q2 proposal switches.
    // Q5 checks the PFS flag itself. Only an explicit true activates the Phase 2 group.
    const dh = tunnelDh(phase, i === 1);
    if (i === 0 || phase?.["ike-p2-use-pfs"] === true) {
      if (dh) {
        if (dh === 24) hasGroup24 = true;
        if (dh < minDh) weakDh.push(`Diffie-Hellman Group ${dh} for ${name}`);
      } else {
        missing.push(`${name} DH group`);
      }
    }
    const key = `ike-p${i + 1}-rekey-time`;
    const interval = phase?.[key];
    const rekey = Number.isSafeInteger(interval) && interval > 0 ? `(${key} = ${interval})` : "";
    evidence.push([name, cipher.toUpperCase(), hash.toUpperCase(), dh && `DH ${dh}`, rekey].filter(Boolean).join(" "));
    const values = [cipher.toUpperCase(), hash.toUpperCase().replace(/^SHA(\d+)$/, "SHA-$1"),
      dh && `DH Group ${dh}`, rekey].filter(Boolean);
    details.push(name + " — " + (values.join(", ") || "Unverified"));
  });
  const fixes = [];
  if (missing.length) {
    const fields = `Unverified fields include ${missing.join(", ")}`;
    evidence.push(fields);
    details.push(fields);
    fixes.push("Verify the missing fields in SmartConsole.");
  }
  if (hasGroup24) fixes.push(`DH group 24 meets the app’s minimum of ${minDh}. Confirm that both gateways support group 24.`);
  if (weakDh.length || badCiphers.length) {
    const pfs = phases[1]?.["ike-p2-use-pfs"];
    details.push("Perfect Forward Secrecy — " + (isBool(pfs) ? pfs ? "Enabled" : "Disabled" : "Unverified"));
    return tunnelImprovement(scope, badCiphers, weakDh, details, fixes);
  }
  const action = fixes.join(" ") || "Keep the current custom suite.";
  return row(scope, "Q4", missing.length ? "unknown" : "met", "medium",
    missing.length ? "Tunnel settings incomplete" : tunnelPass, evidence.join(". "), `${action}\n${tunnelOptions}`,
    "Confirm compatibility before changing the suite. Verify both phases during rekey.", "Revert to the previously agreed tunnel suite.");
}

function phase2Pfs(scope, phase) {
  const enabled = phase?.["ike-p2-use-pfs"];
  const field = "ike-phase-2.ike-p2-use-pfs";
  const verify = "In SmartConsole, open the VPN community’s Encryption page and check Use Perfect Forward Secrecy under Phase 2.";
  if (!isBool(enabled)) {
    return row(scope, "Q5", "unknown", "medium", "Phase 2 PFS needs manual verification",
      `${field} is ${enabled == null ? "missing" : "not a boolean"}. The suite alone cannot establish PFS.`,
      verify, "Check the full community response for a true or false value.", "Keep the current settings.");
  }
  const evidence = enabled
    ? "Perfect Forward Secrecy (PFS) is enabled for this VPN community. Each time the VPN gateways renew their encryption keys, they perform a fresh, independent key exchange. This helps protect previously recorded VPN traffic from being decrypted if a key is compromised in the future."
    : "Perfect Forward Secrecy (PFS) is disabled for this VPN community. VPN traffic is still encrypted, but Phase 2 encryption keys depend on the original Phase 1 key exchange. If the underlying key material is compromised, previously recorded VPN traffic could be at risk.";
  const recommendation = enabled
    ? "Keep Perfect Forward Secrecy enabled. Review the Phase 2 Quantum Safe Key Exchange settings to ensure post-quantum protection is also required."
    : "Enable Perfect Forward Secrecy to provide additional protection for VPN traffic. Confirm that all VPN members support the selected Diffie-Hellman group before enabling this feature.\n" +
      "In SmartConsole, open VPN Communities → Select Community → Encryption → Phase 2 and select Use Perfect Forward Secrecy.";
  const finding = row(scope, "Q5", enabled ? "met" : "finding", "medium",
    "Phase 2 Perfect Forward Secrecy " + (enabled ? "Enabled" : "Disabled"),
    evidence, recommendation, verify, "Retain the previous Phase 2 settings until rekey testing succeeds.");
  finding.technicalDetails = `${field} = ${enabled}`;
  return finding;
}

const starScopes = new Map([
  ["satellitegatewaysonly", "satellite gateways only"],
  ["bothcenterandsatellitegateways", "both center and satellite gateways"]
]);

function impliedAccess(members) {
  const scope = members ? " for " + members + "." : ".";
  const explanation = "Accept all encrypted traffic is enabled" + scope + "\n\n" +
    "This setting creates an implied Access Control rule that automatically permits all encrypted VPN traffic within the selected scope, regardless of service, without requiring explicit Access Control rules.";
  if (!members) return explanation;
  if (members === "satellite gateways only") {
    return explanation + "\n\nFor example, a branch that only needs access to a corporate web server could also be permitted to reach file servers and databases through the satellite gateway. The center gateway still applies its own policy.";
  }
  return explanation + "\n\nFor example, a remote office that only requires access to a corporate web server could also be permitted to access file servers, databases, and other internal resources through the VPN.";
}

function accessSettings(community, star) {
  const accept = community["encrypted-traffic"], excluded = community["excluded-services"], wire = community["wire-mode"];
  const enabled = accept?.enabled;
  const members = star ? starScopes.get(token(accept?.["community-members"])) : "all gateways in this mesh community";
  const traffic = wire?.["allow-uninspected-encrypted-traffic"], routing = wire?.["allow-uninspected-encrypted-routing"];
  return {enabled, members, traffic, routing, excluded};
}

// A community setting cannot establish which rules or trusted interfaces are in use.
function access(scope, community, star) {
  const {enabled, members, traffic, routing, excluded} = accessSettings(community, star);
  const wireOff = traffic === false && routing === false;
  const wireOn = traffic === true || routing === true;
  const hasExclusions = Array.isArray(excluded) && excluded.length > 0;
  const flag = value => isBool(value) ? value : "unverified";
  const evidence = [], actions = [], missing = [];
  const details = ["encrypted-traffic.enabled = " + flag(enabled)];

  if (enabled === true) {
    if (star) details.push("encrypted-traffic.community-members = " + (members || "unverified"));
    if (!members) missing.push("gateway scope");
    evidence.push(impliedAccess(members));
    actions.push("Disable Accept all encrypted traffic and replace the implied access with explicit Access Control rules that permit only the required communications between VPN members.",
      "Before disabling this setting, identify the required traffic and ensure the appropriate Access Control rules are in place to prevent unintended service interruptions.",
      "In SmartConsole, open VPN Communities → Select Community → Encrypted Traffic and clear Accept all encrypted traffic.");
  } else if (enabled === false) {
    const applies = wireOff ? "This means VPN traffic must be explicitly permitted through the Access Control Policy."
      : "VPN traffic subject to firewall inspection requires explicit Access Control rules.";
    evidence.push("Accept all encrypted traffic is disabled for this " + (star ? "star" : "mesh") + " VPN community. " +
      applies + " Administrators can restrict communications based on source, destination, and service.");
    actions.push(wireOff ? "Keep both Accept all encrypted traffic and Wire Mode disabled." : "Keep Accept all encrypted traffic disabled.",
      "Follow the principle of least privilege by creating explicit Access Control rules that permit only the traffic required for business operations between VPN members.");
  } else missing.push("Accept all encrypted traffic");

  if (wireOff) {
    evidence.push("Wire Mode is disabled, keeping VPN traffic subject to stateful firewall inspection. " +
      (enabled === true ? "However, the implied rule still permits broad access within the configured scope."
        : "Enabling Wire Mode could allow traffic between trusted interfaces to bypass firewall inspection and enforcement."));
    if (enabled !== false) actions.push("Keep Wire Mode disabled to maintain firewall inspection and enforcement.");
  } else {
    if (traffic === true) evidence.push("Wire Mode is enabled. Encrypted traffic between trusted interfaces can bypass stateful firewall inspection.");
    if (routing === true) evidence.push("Wire Mode routing is enabled. Gateways can forward encrypted VPN traffic without inspecting it.");
    if (wireOn) {
      const options = [traffic === true && "Wire Mode", routing === true && "Wire Mode routing"].filter(Boolean);
      actions.push("Review the trusted interfaces and required VPN routes before disabling " + options.join(" and ") + " to restore firewall inspection.");
    }
    if (!isBool(traffic)) missing.push("Wire Mode traffic");
    if (!isBool(routing)) missing.push("Wire Mode routing");
  }
  details.push("wire-mode.allow-uninspected-encrypted-traffic = " + flag(traffic),
    "wire-mode.allow-uninspected-encrypted-routing = " + flag(routing));

  let services = "unverified";
  if (!Array.isArray(excluded)) missing.push("service exclusions");
  else if (hasExclusions) {
    services = excluded.slice(0, 8).map(ref => label(ref) || "unknown service").join(", ");
    if (excluded.length > 8) services += " and " + (excluded.length - 8) + " more";
    evidence.push("Services excluded from VPN encryption include " + services + ".");
    actions.push("Review each excluded service and keep only approved exceptions to VPN encryption.");
  } else {
    services = "[]";
    evidence.push("No services are excluded from VPN encryption.");
  }
  details.push("excluded-services = " + services);
  if (missing.length) {
    const fields = new Intl.ListFormat("en").format(missing);
    evidence.push("Unverified settings include " + fields + ".");
    actions.unshift("Confirm " + fields + " in SmartConsole before making changes.");
  }

  const high = enabled === true || wireOn;
  const status = high || hasExclusions ? "finding" : missing.length ? "unknown" : "met";
  const title = enabled === true ? "VPN Community Allows Implied Access"
    : wireOn ? "VPN Community Allows Uninspected Traffic"
    : hasExclusions ? "VPN Community Excludes Services From Encryption"
    : missing.length ? "Community Access Settings Unverified" : "VPN Community Requires Explicit Access Control Rules";
  const finding = row(scope, "X1", status, high ? "high" : "medium", title,
    evidence.join("\n\n"), actions.join("\n\n"),
    "Verify required and prohibited flows on the affected members, including failover.",
    "Preserve the previous VPN community settings.", "VPN and application owners");
  finding.technicalDetails = details.join("\n");
  return finding;
}

export function assessQuantum(snapshot) {
  const rows = [], profile = index(snapshot.profiles);
  const strict = snapshot.options?.goal === "required";
  for (const community of array(snapshot.communities)) {
    if (!community) continue;
    const scope = { subject: label(community) || "Unnamed community", communityUid: text(community.uid), phase: "" };
    if (community.complete === false) {
      for (const check of ["Q1", "Q2", "Q4", "Q5", "X1"]) {
        const issue = incomplete(scope, check, "Community details could not be read.");
        issue.cause = "Community details unavailable";
        issue.recommendation = "See API Collection for the community detail request and check the permission or response issue.";
        rows.push(issue);
      }
      continue;
    }

    const star = community.type === "vpn-community-star" || Array.isArray(community["center-gateways"]);
    rows.push(communityIke(scope, community), access(scope, community, star), phase2Pfs(scope, community["ike-phase-2"]));
    const suite = proposalSuite(community);
    if (!suite) {
      const gap = suiteGap(communityEvidence(community));
      for (const check of ["Q2", "Q4"]) {
        const issue = incomplete(scope, check, gap.evidence);
        issue.title = issue.cause = gap.cause;
        issue.recommendation = check === "Q4" ? `${gap.next}\n${tunnelOptions}` : gap.next;
        rows.push(issue);
      }
      continue;
    }

    const phases = [community["ike-phase-1"], community["ike-phase-2"]];
    phases.forEach((phase, i) => {
      const mke = usesMke(phase, i === 1) ? mkeSettings(profile(phase["multiple-key-exchanges"])) : null;
      const result = proposal(phase, mke, i === 1);
      const phaseScope = { ...scope, phase: `Phase ${i + 1}` };
      const q2 = exchange(phaseScope, result, strict, community);
      if (approvedPresets.has(suite)) {
        if (q2.technicalDetails) q2.technicalDetails = suite + "\n" + q2.technicalDetails;
        else q2.evidence = `${suite}. ${q2.evidence}`;
        if (!result.state && !result.disabled) {
          q2.title = q2.cause = `${phaseScope.phase} exchange details incomplete`;
          q2.recommendation = result.detail + " Check the full community reply and the corresponding settings in SmartConsole.";
        }
      }
      q2.exchange = exchangeLabel(result, community);
      if (result.mlKemMethods) q2.exchangeMethods = [...result.mlKemMethods, ...(result.legacy ? ["Kyber"] : [])].join(", ");
      if (result.mlKemMethods?.length) q2.alternateFallback = result.alternateFallback;
      // Keep compatibility warnings and alternate IKE paths visible.
      if (q2.exchange === mlKemRequired && q2.status === "met") {
        explainMlKem(q2, result.mlKemMethods, community);
      } else if (result.state === "optional" && q2.exchange === standardFallback) {
        q2.title += ": Standard Fallback Allowed";
        // An alternate slot or IKEv1 path alone does not imply two proposals.
        if (result.standard && q2.status !== "unknown") {
          explainMlKem(q2, result.mlKemMethods, community);
          if (result.alternateFallback) {
            q2.recommendation = "The exchange profile also allows a connection without ML-KEM. Review the profile with all members before removing the standard proposal.";
          }
        }
      }
      rows.push(q2);
    });
    rows.push(approvedPresets.has(suite) ? presetHardening(scope, suite) : hardening(scope, phases));
  }
  return rows;
}
