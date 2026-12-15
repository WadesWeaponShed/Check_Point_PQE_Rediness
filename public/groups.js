import {installedEvidence,recommendationAction,versionEnabled} from "./insights.js";

export const categories = Object.freeze({
  Q1: "Community IKE method", Q2: "Post-quantum proposals",
  Q4: "Tunnel cryptography", Q5: "Phase 2 PFS", X1: "Community access"
});

export const gatewayStatusTitle = "Gateway PQE Support Status";
export const externalGatewayTitle = "Externally Managed Gateways";

export function externalGatewaysByCommunity(report, {query = "", status = "", severity = ""} = {}) {
  const tables = new Map();
  if (status || severity) return tables;
  const needle = query.trim().toLowerCase();
  const byUid = new Map((report.inventory?.gateways || []).filter(g => g.uid && g.externallyManaged)
    .map(g => [g.uid, g]));
  for (const community of report.inventory?.communities || []) {
    if (!community.read || !community.externalGatewayUids?.length) continue;
    const name = community.name || community.uid;
    const members = community.externalGatewayUids.map(uid => byUid.get(uid)).filter(Boolean);
    const all = externalGatewayTitle.toLowerCase().includes(needle) || name.toLowerCase().includes(needle);
    const rows = all ? members : members.filter(g =>
      [g.name,g.ipAddress,g.type,g.uid].join(" ").toLowerCase().includes(needle));
    if (!rows.length) continue;
    rows.sort((a,b)=>(a.name||a.uid).localeCompare(b.name||b.uid));
    tables.set(community.uid, {name, rows, total:members.length});
  }
  return tables;
}

// Gateway reports have no check severity or score, so finding filters exclude them.
export function gatewayMatches(report, {query = "", status = "", severity = ""} = {}) {
  if (status || severity) return false;
  return !query.trim() || gatewayStatusTitle.toLowerCase().includes(query.trim().toLowerCase()) ||
    matchingGateways(report, query).length > 0;
}

// External peers belong in their community tables, outside the diagnostic scope.
// When a member matches, keep its cluster together so discrepancies are visible.
export function matchingGateways(report, query = "") {
  const all = (report.inventory?.gateways || []).filter(g => !g.externallyManaged);
  const needle = query.trim().toLowerCase();
  if (!needle || gatewayStatusTitle.toLowerCase().includes(needle)) return all;
  const versions=versionEnabled(report.scope);
  return all.filter(gateway =>
    [gateway.name, gateway.uid, gateway.type, gateway.version].join(" ").toLowerCase().includes(needle) ||
    (gateway.diagnostics || []).some(member => {
      const fields=[member.name,member.sic];
      if (versions) {
        const {release,take,pqeSupport,recommendation}=installedEvidence(member);
        if (release) fields.push(release,"Take "+take);
        fields.push(pqeSupport,recommendation);
      }
      return fields.join(" ").toLowerCase().includes(needle);
    })
  );
}

function bucket(key, title, icon) {
  return { key, title, icon, branches: new Map() };
}

function section(title, objects) {
  return {
    title,
    objects: objects.filter(obj => obj.branches.size || obj.externalGateways).map(obj => ({
      ...obj,
      branches: [...obj.branches.keys()].sort().map(check => obj.branches.get(check))
    }))
  };
}

export function groupFindings(report, { query = "", status = "", severity = "" } = {}) {
  const needle = query.trim().toLowerCase();
  const communities = new Map();
  const external = externalGatewaysByCommunity(report, {query,status,severity});
  for (const item of report.inventory?.communities || []) {
    if (!item.uid) continue;
    const icon = item.type === "vpn-community-meshed" ? "cluster" : "gateway";
    const group = bucket("community:" + item.uid, item.name || item.uid, icon);
    if (external.has(item.uid)) group.externalGateways = external.get(item.uid);
    communities.set(item.uid, group);
  }

  for (const row of report.findings) {
    if (!Object.hasOwn(categories, row.check)) continue;
    if ((status && status !== row.status) || (severity && severity !== row.severity)) continue;
    const uid = row.communityUid;
    if (!communities.has(uid)) {
      communities.set(uid, bucket("community:" + uid, row.subject || uid || "Unknown community", "gateway"));
    }
    const object = communities.get(uid);
    const title = row.check + " · " + categories[row.check];
    if (needle && ![title,object.title,row.subject,row.phase,row.title,row.status,row.severity,row.exchange,row.evidence,row.technicalDetails,recommendationAction(row)]
      .join(" ").toLowerCase().includes(needle)) continue;
    if (!object.branches.has(row.check)) {
      object.branches.set(row.check, { key: "branch:" + object.key + ":" + row.check, title, rows: [] });
    }
    // Findings arrive in severity order. Keep the two phases in IKE order.
    const branch = object.branches.get(row.check);
    if (row.phase === "Phase 1") branch.rows.unshift(row);
    else branch.rows.push(row);
  }

  const vpn = section("VPN Communities", [...communities.values()]);
  return vpn.objects.length ? [vpn] : [];
}
