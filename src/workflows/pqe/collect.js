import { proposalSuite, usesMke, versionEvidence } from "./quantum.js";
import { simple, cluster, memberType, isGateway, external, skipDiagnostics, gatewayAddress } from "./gateway-types.js";

// SessionManager owns transport, version checks, throttling and inventory paging.
// Keep only VPN evidence, including nested references. Full replies may contain
// shared secrets, trust information and certificates that must stay out of snapshots.
const FULL = { "details-level": "full" };
const membershipFields = ["gateways", "center-gateways", "satellite-gateways"];
const array = value => Array.isArray(value) ? value : [];
const text = value => typeof value === "string" ? value.trim() : "";
const fields = new Set(`
  uid name type mesh-center-gateways
  encrypted-traffic enabled community-members wire-mode allow-uninspected-encrypted-traffic
  allow-uninspected-encrypted-routing excluded-services
  encryption-method encryption-suite ike-phase-1 ike-phase-2 encryption-algorithm
  data-integrity diffie-hellman-group use-standard-proposal use-multiple-key-exchanges
  multiple-key-exchanges key-exchange-methods ike-p2-use-pfs ike-p2-pfs-dh-grp ike-p1-rekey-time ike-p2-rekey-time
`.trim().split(/\s+/));
const additionalMethod = /^additional-key-exchange-[1-7]-methods$/;

function evidence(value) {
  if (Array.isArray(value)) return value.map(evidence);
  if (!value || typeof value !== "object") return value;
  const result = {};
  for (const [key, data] of Object.entries(value)) {
    if (fields.has(key) || additionalMethod.test(key)) result[key] = evidence(data);
  }
  return result;
}

async function bounded(items, read) {
  const queue = items.entries(), results = [];
  async function worker() {
    for (const [index, item] of queue) results[index] = await read(item);
  }
  // Keep the scan busy until all workers have honored a cancellation/expiry.
  const settled = await Promise.allSettled(Array.from({ length: Math.min(4, items.length) }, worker));
  const failure = settled.find(result => result.status === "rejected");
  if (failure) throw failure.reason;
  return results;
}

export async function discover(sessions, id, version) {
  const warnings = [];
  async function inventory(command, type, label) {
    try {
      const rows = await sessions.list(id, command, { "details-level": "standard" }, "primary", version);
      return rows.map(row => {
        const { uid, name } = row || {};
        if (!text(uid) || !text(name)) {
          sessions.issue?.(command, text(uid) || text(name), "invalid_community_list");
          throw new Error();
        }
        return { uid, name, type };
      });
    } catch {
      warnings.push(`Could not list ${label} VPN communities. Check read permissions and reconnect.`);
      return [];
    }
  }
  const [stars, meshes] = await Promise.all([
    inventory("show-vpn-communities-star", "vpn-community-star", "star"),
    inventory("show-vpn-communities-meshed", "vpn-community-meshed", "meshed")
  ]);
  return { communities: [...stars, ...meshes], warnings };
}

async function proposals(api, communities) {
  const profiles = new Map(), lookups = new Map();
  for (const community of communities) {
    if (!proposalSuite(community)) continue;
    for (const [i, phase] of [community["ike-phase-1"], community["ike-phase-2"]].entries()) {
      if (!usesMke(phase, i === 1)) continue;
      const ref = phase["multiple-key-exchanges"];
      const key = text(ref?.uid) || text(ref?.name) || text(ref);
      if (!key) continue;
      if (array(ref["key-exchange-methods"]).length && Object.keys(ref).some(k => additionalMethod.test(k))) {
        profiles.set(key, ref);
      } else {
        const byUid = text(ref.uid) || (typeof ref === "string" && /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(key));
        lookups.set(key, byUid ? { uid: key } : { name: key });
      }
    }
  }
  await bounded([...lookups], async ([key, selector]) => {
    if (profiles.has(key)) return;
    try {
      const profile = await api.command("show-multiple-key-exchanges", { ...selector, ...FULL });
      if (selector.uid ? profile?.uid !== key : profile?.name !== key) {
        api.issue("show-multiple-key-exchanges", key, "identity_mismatch");
        throw new Error();
      }
      profiles.set(key, evidence(profile));
    } catch {
      api.warn("A referenced multiple key exchange profile could not be resolved.");
    }
  });
  return [...profiles.values()];
}

// Only the managed inventory can authorize a diagnostic. Other sources supply
// display information for external gateways, never executable targets.
function identity(row) {
  const entry = { uid:text(row?.uid) };
  for (const key of ["name","type","version"]) if (text(row?.[key])) entry[key] = text(row[key]);
  if (external(row)) {
    entry["externally-managed"] = true;
    entry.ipAddress = gatewayAddress(row);
  } else if (skipDiagnostics(row)) entry["externally-managed"] = null;
  return entry;
}

// The community may only carry a name, UID and type. Resolve all interoperable
// devices in a single paged read, including devices outside selected communities.
async function addExternalGateways(api, gateways, references) {
  const byUid = new Map(gateways.map(g => [g.uid, g]));
  let devices = [];
  try {
    devices = await api.list("show-interoperable-devices", FULL);
  } catch {
    api.warn("External gateway inventory is incomplete. Check permissions for show-interoperable-devices in API Collection.");
  }
  function merge(peer, authoritative) {
    if (!peer.uid) {
      api.warn("An external gateway is missing its UID and could not be matched.");
      return;
    }
    const existing = byUid.get(peer.uid);
    if (!existing) {
      gateways.push(peer);
      byUid.set(peer.uid, peer);
      return;
    }
    if (!external(existing)) {
      api.warn("Conflicting management information for " + (existing.name || existing.uid) + ". Confirm ownership before enabling PQE. Diagnostics were skipped.");
      existing["externally-managed"] = true;
      delete existing.targets;
    }
    if (!existing.name || (authoritative && peer.name)) existing.name = peer.name;
    if (!existing.ipAddress || (authoritative && peer.ipAddress)) existing.ipAddress = peer.ipAddress;
  }
  for (const item of devices) {
    const peer = identity({...item, type:text(item?.type) || "interoperable-device"});
    if (external(peer)) merge(peer, true);
  }
  for (const peer of references) merge(peer, false);
}

async function gatewayDetails(api) {
  const inventory = "show-gateways-and-servers";
  let rows;
  try {
    rows = await api.list(inventory, FULL);
  } catch {
    api.warn("Gateway inventory is incomplete. Check gateway read permissions in this domain.");
    return [];
  }
  const byUid = new Map(), byName = new Map(), domain = [], memberNames = new Map();
  for (const row of rows) {
    const gw = identity(row);
    if (!gw.uid) {
      api.warn("A gateway inventory entry is missing its UID.");
      continue;
    }
    if (gw.name) byName.set(gw.name, byName.has(gw.name) ? null : gw);
    if (byUid.has(gw.uid)) {
      byUid.set(gw.uid,null);
      continue;
    }
    byUid.set(gw.uid,gw);
    if (!isGateway(row)) continue;
    domain.push(gw);
    if (cluster(gw.type)) memberNames.set(gw.uid,array(row["cluster-member-names"]).map(text).filter(Boolean));
  }
  if (!domain.length) {
    api.issue(inventory, "", "no_gateway_inventory");
    api.warn("No security gateways or clusters were listed. Check the management domain and gateway read permissions.");
  }
  if (!api.gatewayCheck) return domain;

  const clustered = new Set();
  // A directory name alone never authorizes a script. Only the full, matching
  // cluster response can supply member UIDs. Do not fall back to the parent.
  for (const names of memberNames.values()) {
    for (const name of names) {
      const record = byName.get(name);
      if (simple(record?.type)) clustered.add(record.uid);
    }
  }
  await bounded(domain, async gw => {
    if (skipDiagnostics(gw) || !(simple(gw.type) || cluster(gw.type))) return;
    if (!gw.name || byUid.get(gw.uid) !== gw || byName.get(gw.name) !== gw) {
      api.issue(inventory, gw.name || gw.uid, "identity_mismatch");
      return;
    }
    if (simple(gw.type)) {
      gw.targets = [{ uid:gw.uid, name:gw.name }];
      return;
    }
    const command = "show-simple-cluster";
    let detail;
    try {
      detail = await api.command(command, { uid:gw.uid, ...FULL });
    } catch {
      api.warn(`Cluster members are unavailable for ${gw.name}. Check cluster read permissions.`);
      return;
    }
    if (detail?.uid !== gw.uid || (detail.type && !cluster(detail.type)) ||
        (detail.name && detail.name !== gw.name) || skipDiagnostics(detail)) {
      api.issue(command, gw.name, "identity_mismatch");
      return;
    }
    const names = new Set([...memberNames.get(gw.uid), ...array(detail["cluster-member-names"]).map(text).filter(Boolean)]);
    const members = array(detail["cluster-members"]);
    const conflicting = new Set(), seen = new Map(), memberByName = new Map();
    for (const member of members) {
      const uid = text(member?.uid);
      const record = byUid.get(uid);
      const name = text(member?.name) || text(member) || record?.name;
      if (simple(record?.type)) clustered.add(uid);
      const named = byName.get(name);
      if (simple(named?.type)) clustered.add(named.uid);
      const unsafe = !name || uid === gw.uid || record === null || skipDiagnostics(member) || skipDiagnostics(record) ||
        (byName.has(name) && named?.uid !== uid) || (record?.name && record.name !== name) ||
        [record,member].some(item => item?.type && !memberType(item.type) && !simple(item.type));
      // A member absent from inventory must still have one consistent
      // name/UID mapping throughout the cluster reply, regardless of order.
      if (uid && name && !byName.has(name)) {
        const prior = memberByName.get(name);
        if (prior && prior !== uid) {
          conflicting.add(prior);
          conflicting.add(uid);
        }
        memberByName.set(name,uid);
      }
      if (uid && (unsafe || (seen.has(uid) && seen.get(uid) !== name))) conflicting.add(uid);
      if (uid) seen.set(uid,name);
      if (name) names.delete(name);
    }
    gw["cluster-members"] = members.map(member => {
      const uid = text(member?.uid), record = byUid.get(uid);
      const name = text(member?.name) || text(member) || record?.name || uid || "Unknown member";
      if (!uid || conflicting.has(uid)) return {name};
      const version = record?.version || text(member.version);
      return {uid,name,...(version ? {version} : {})};
    });
    gw.targets = gw["cluster-members"].map(({uid,name})=>({uid:uid || "",name}));
    for (const name of names) gw.targets.push({uid:"",name});
  });
  return domain.filter(gw => !clustered.has(gw.uid));
}

// Use the verified target UID, not the display name or the member's array
// position. The configured version stays separate from installed evidence.
function bindVersion(gw, target, row, api) {
  if ((row.uid && row.uid !== target.uid) || (row.name && row.name !== target.name)) {
    api.issue("run-script", target.name, "identity_mismatch");
    return { name:target.name, sic:"unavailable", value:null, reason:"Gateway identity mismatch.",
      release:"", take:null, versionReason:"Gateway identity mismatch." };
  }
  const valid = row.sic === "communicating" && !row.versionReason && versionEvidence("", row.release, row.take).installed;
  if (!valid) {
    return { ...row, release:"", take:null, versionReason:row.versionReason ||
      (row.sic === "communicating" ? "No verified installed release and Jumbo Hotfix Take." : "SIC communication was not confirmed.") };
  }
  const subjects = gw.uid === target.uid && simple(gw.type)
    ? [gw] : array(gw["cluster-members"]).filter(m => m.uid === target.uid && (!m.name || m.name === target.name));
  for (const subject of subjects) {
    subject.installedRelease = row.release;
    subject.jumboTake = row.take;
    const {configured,mismatch} = versionEvidence(subject.version, row.release, row.take);
    if (mismatch) {
      api.issue("run-script", target.name, "release_mismatch");
      api.warn(`Verify the release on ${target.name}. Management lists ${configured} and cpinfo reports ${row.release}.`);
    }
  }
  return row;
}

async function verifyGateways(gateways, api, sessions) {
  const checks = new Map();
  const externalUids = new Set(gateways.filter(external).map(g => g.uid));
  await bounded(gateways, async gw => {
    const name = gw.name || gw.uid;
    if (external(gw)) {
      gw.diagnostics = [{ name, sic:"skipped", value:null, reason:"Externally managed gateway. Confirm PQE support with its administrator." }];
    } else if (!gw.targets?.length) {
      const supported = simple(gw.type) || cluster(gw.type);
      const reason = supported ? "No verified gateway or cluster member target." : "Gateway type unavailable or unsupported for diagnostics.";
      if (!supported) api.issue("show-gateways-and-servers", name, "unsupported_gateway_type");
      else if (cluster(gw.type) && gw.targets) api.issue("show-simple-cluster", name, "missing_member_uid");
      gw.diagnostics = [{ name, sic:"skipped", value:null, reason }];
      api.warn("No verified diagnostic target for " + name + ".");
    } else {
      gw.diagnostics = [];
      const seen = new Set();
      for (const target of gw.targets) {
        if (target.uid && seen.has(target.uid)) continue;
        seen.add(target.uid);
        if (externalUids.has(target.uid)) {
          api.issue("show-simple-cluster", target.name, "identity_mismatch");
          gw.diagnostics.push({name:target.name,sic:"skipped",value:null,reason:"Member UID also identifies an externally managed gateway."});
          continue;
        }
        if (!target.uid) {
          api.issue("show-simple-cluster", target.name, "missing_member_uid");
          gw.diagnostics.push({name:target.name,sic:"skipped",value:null,reason:"Member UID unavailable or inconsistent."});
          continue;
        }
        if (!checks.has(target.uid)) checks.set(target.uid, sessions.checkGateway(target));
        const row = await checks.get(target.uid);
        gw.diagnostics.push(api.versionCheck ? bindVersion(gw, target, row, api) : row);
      }
      if (gw.diagnostics.some(d => d.value == null)) api.warn("Gateway override unverified for " + name + ". See Gateway PQE Support Status.");
      if (api.versionCheck && gw.diagnostics.some(d => d.sic === "communicating" && !d.release)) {
        api.warn("Installed release or Jumbo Hotfix Take unverified for " + name + ". See Gateway PQE Support Status.");
      }
      if (new Set(gw.diagnostics.map(d => d.value).filter(value => value != null)).size > 1) {
        api.warn("Cluster members have different ML-KEM override values on " + name + ".");
      }
    }
    delete gw.targets;
  });
}

export async function collect(sessions, id, version, options, progress = () => {}, inventory) {
  const { communityUids, goal } = options;
  if (!Array.isArray(communityUids)) throw new Error("Provide a list of VPN community UIDs.");
  const scope = inventory ?? await discover(sessions, id, version);
  const lookup = new Map(scope.communities.map(c => [c.uid, c]));
  const selected = [...new Set(communityUids)];
  const chosen = selected.map(uid => lookup.get(uid));
  if (chosen.some(c => !c)) throw new Error("The selected community is unavailable. Reconnect to refresh the inventory.");
  const warnings = new Set(scope.warnings);
  const api = {
    gatewayCheck: options.gatewayCheck === true,
    versionCheck: options.gatewayCheck === true && options.versionCheck === true,
    warn: message => warnings.add(message),
    issue: (command, target, code) => sessions.issue?.(command, target, code),
    command: (cmd, body) => sessions.command(id, cmd, body, "primary", version),
    list: (cmd, body) => sessions.list(id, cmd, body, "primary", version)
  };
  if (chosen.length) progress("Reading selected VPN communities");
  const externalReferences = [];
  const communities = await bounded(chosen, async ref => {
    const command = ref.type === "vpn-community-star" ? "show-vpn-community-star" : "show-vpn-community-meshed";
    try {
      const detail = await api.command(command, { uid: ref.uid, ...FULL });
      if (detail?.uid !== ref.uid || (detail.type && detail.type !== ref.type)) {
        api.issue(command, ref.name || ref.uid, "identity_mismatch");
        throw new Error();
      }
      const community = { ...ref, ...evidence(detail), complete: true };
      if (typeof detail.supportIkeV2 === "boolean") community.supportIkeV2 = detail.supportIkeV2;
      // Keep external member identities separately from managed diagnostic targets.
      community.membership = {};
      for (const key of membershipFields) {
        if (!Array.isArray(detail[key])) continue;
        community.membership[key] = detail[key].length;
        for (const member of detail[key]) {
          if (external(member)) externalReferences.push(identity(member));
        }
        // Bare UID references can resolve to external peers even with diagnostics off.
        community[key] = detail[key].map(g => text(g?.uid) || text(g));
      }
      // Only community defaults are assessed. Never collect override contents,
      // gateway selectors or profiles referenced exclusively by an exception.
      const overrides = detail["granular-encryptions"];
      if (Array.isArray(overrides)) community.overrideCount = overrides.length;
      if (overrides != null && (!Array.isArray(overrides) || overrides.length)) {
        api.warn(`${ref.name} has granular encryption settings. Only community defaults were assessed. Review exceptions in SmartConsole.`);
      }
      return community;
    } catch {
      api.warn(`Community details are unavailable for ${ref.name}.`);
      return { ...ref, complete: false };
    }
  });
  if (version === "v2" && chosen.length) api.warn("API v2 lacks encrypted traffic acceptance, service exclusions and Wire Mode details.");
  if (chosen.length) progress("Resolving key exchange profiles");
  const profiles = await proposals(api, communities);
  progress("Reading all gateways and clusters in the management domain");
  const gateways = await gatewayDetails(api);
  progress("Matching externally managed gateways by UID");
  await addExternalGateways(api, gateways, externalReferences);
  // Only keep references needed for this assessment. Preserve missing matches
  // as gaps so they cannot look like a verified zero in the override check.
  const known = new Set(gateways.filter(g => api.gatewayCheck || external(g)).map(g => g.uid));
  for (const community of communities) {
    for (const key of membershipFields) {
      if (community[key]) community[key] = community[key].map(uid => known.has(uid) ? uid : null);
    }
  }
  const scopeOptions = { communityUids: selected, goal };
  if (api.gatewayCheck) {
    progress(api.versionCheck ? "Testing SIC and reading ML-KEM overrides, releases and Jumbo Hotfix Takes" :
      "Testing SIC and reading ML-KEM overrides on communicating gateways");
    await verifyGateways(gateways, api, sessions);
    scopeOptions.gatewayCheck = true;
    if (api.versionCheck) scopeOptions.versionCheck = true;
  }
  return { communities, gateways, profiles, options: scopeOptions, warnings: [...warnings] };
}
