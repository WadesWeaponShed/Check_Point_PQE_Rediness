import test from "node:test";
import assert from "node:assert/strict";
import { categories, gatewayMatches, gatewayStatusTitle, groupFindings } from "../public/groups.js";

function fixture() {
  return {
    inventory: {
      communities: [
        { uid: "mesh", name: "Branches", type: "vpn-community-meshed" },
        { uid: "empty", name: "Empty", type: "vpn-community-star" },
        { uid: "star", name: "Partner", type: "vpn-community-star" }
      ],
      gateways: []
    },
    findings: [
      { id: "a", check: "X1", communityUid: "star", status: "finding", severity: "high" },
      { id: "b", check: "Q2", communityUid: "mesh", status: "unknown", severity: "medium", phase: "Phase 1", exchange: "Unknown" },
      { id: "c", check: "Q2", communityUid: "star", status: "finding", severity: "medium", phase: "Phase 1", exchange: "Standard fallback allowed" },
      { id: "d", check: "Q4", communityUid: "mesh", status: "met", severity: "info", evidence: "Suite-B-GCM-128" },
      { id: "i", check: "Q5", communityUid: "mesh", status: "met", severity: "info", evidence: "ike-p2-use-pfs = true" },
      { id: "f", check: "Q1", communityUid: "mesh", status: "met", severity: "info", evidence:"Community requires IKEv2 only." },
      { id: "g", check: "Q2", communityUid: "mesh", status: "na", severity: "info", phase: "Phase 2", exchange: "N/A" },
      { id: "h", check: "Q2", communityUid: "star", status: "met", severity: "info", phase: "Phase 2", exchange: "ML-KEM required" }
    ],
    reviews: { a: { assignee: "Ellis" } }
  };
}

const objects = view => view.flatMap(s => s.objects);
const branches = view => objects(view).flatMap(o => o.branches);
const rows = view => branches(view).flatMap(b => b.rows);
const ids = view => rows(view).map(r => r.id);

test("navigation preserves inventory order, omits empty communities and lists every VPN check once", () => {
  const report = fixture();
  const before = structuredClone(report);
  const view = groupFindings(report);
  assert.deepEqual(view.map(s => s.title), ["VPN Communities"]);
  assert.deepEqual(objects(view).map(o => [o.title, o.icon]), [
    ["Branches", "cluster"], ["Partner", "gateway"]
  ]);
  assert.deepEqual(ids(view), ["f", "b", "g", "d", "i", "c", "h", "a"]);
  assert.equal(rows(view).at(-1), report.findings[0]);
  assert.deepEqual(report, before);
});

test("filtered checks stay under their own VPN communities in navigation order", () => {
  const report = fixture();
  for (const [filters,expected] of [
    [{}, ["f","b","g","d","i","c","h","a"]],
    [{ status: "met" }, ["f","d","i","h"]],
    [{ status: "finding" }, ["c","a"]],
    [{ query: "Community IKE method" }, ["f"]],
    [{ query: "Post-quantum proposals" }, ["b","g","c","h"]],
    [{ query: "Tunnel cryptography" }, ["d"]],
    [{ query: "Suite-B", severity: "info" }, ["d"]],
    [{ query: "Phase 1" }, ["b","c"]],
    [{ query: "Phase 2" }, ["g","i","h"]],
    [{ query: "Phase 2 PFS" }, ["i"]],
    [{ query: "Community access", severity: "high" }, ["a"]],
    [{ query: "Standard fallback" }, ["c"]]
  ]) {
    const communities = groupFindings(report, filters);
    assert.deepEqual(ids(communities), expected);
    for (const community of objects(communities)) {
      for (const row of community.branches.flatMap(branch => branch.rows)) {
        assert.equal(community.key, "community:" + row.communityUid);
      }
    }
  }
});

test("unread communities retain a direct result for every check in order", () => {
  const report = fixture();
  report.findings = ["X1","Q5","Q4","Q2","Q1"].map(check => ({
    id:check, communityUid:"mesh", check, title:"More VPN evidence needed", status:"unknown", phase:"",
    cause:"Community details unavailable"
  }));
  const view = groupFindings(report, {status:"unknown"});
  assert.deepEqual(ids(view), ["Q1","Q2","Q4","Q5","X1"]);
  assert.deepEqual(objects(view).map(o => o.title), ["Branches"]);
  assert.deepEqual(rows(view).map(row => categories[row.check]), [
    "Community IKE method", "Post-quantum proposals", "Tunnel cryptography", "Phase 2 PFS", "Community access"
  ]);
});

test("the direct phase buttons stay in IKE order when the report lists Phase 2 first", () => {
  const report = fixture();
  report.findings = report.findings.filter(row => row.check === "Q2").reverse();
  assert.deepEqual(ids(groupFindings(report)), ["b", "g", "c", "h"]);
});

test("a legacy category selection cannot switch away from VPN communities", () => {
  const report = fixture();
  assert.deepEqual(groupFindings(report, { group: "category" }), groupFindings(report));
});

test("search uses inventory, row content and check names but ignores legacy reviewers", () => {
  const report = fixture();
  const select = options => ids(groupFindings(report, options));
  assert.deepEqual(select({ query: "  BRANches  " }), ["f", "b", "g", "d", "i"]);
  assert.deepEqual(select({ query: "partner" }), ["c", "h", "a"]);
  assert.deepEqual(select({ query: "fallback allowed" }), ["c"]);
  assert.deepEqual(select({ query: "Q3" }), []);
  assert.deepEqual(select({ query: "Phase 2" }), ["g", "i", "h"]);
  assert.deepEqual(select({ query: "PFS" }), ["i"]);
  assert.deepEqual(select({ query: "Suite-B" }), ["d"]);
  assert.deepEqual(select({ query: "Community IKE method" }), ["f"]);
  assert.deepEqual(select({ query: "ellis" }), []);
  assert.deepEqual(select({ query: "partner", status: "finding", severity: "medium" }), ["c"]);
  assert.deepEqual(groupFindings(report, { query: "partner", status: "na" }), []);
  assert.deepEqual(groupFindings({ findings: [] }), []);
});

test("keys remain unique across communities and stay stable under filtering", () => {
  const report = fixture();
  const view = groupFindings(report);
  const keys = [...objects(view), ...branches(view)].map(item => item.key);
  assert.equal(keys.length, new Set(keys).size);
  const selected = groupFindings(report, { query: "Community access" });
  assert.equal(selected.length, 1);
  assert.equal(objects(selected)[0].key, objects(view).at(-1).key);
  assert.equal(branches(selected)[0].key, branches(view).at(-1).key);
});

test("a single domain gateway report is visible without communities, VPN findings or successful reads", () => {
  const report = { inventory: { communities: [], gateways: [] }, findings: [] };
  assert.equal(gatewayStatusTitle, "Gateway PQE Support Status");
  assert.deepEqual(groupFindings(report), []);
  assert.equal(gatewayMatches(report), true);
  assert.equal(gatewayMatches(report, { query: "  PQE SUPPORT  " }), true);
});

test("shared external peers stay under their communities and never become scored checks",()=>{
  const report=fixture();
  const [mesh,empty,star]=report.inventory.communities;
  const partner={uid:"a",name:"Shared",ipAddress:"192.0.2.15",externallyManaged:true};
  const other={uid:"b",name:"Other",ipAddress:"",externallyManaged:true};
  report.inventory.gateways=[partner,other,{uid:"c",name:"Managed"}];
  Object.assign(mesh,{read:true,externalGatewayUids:["a","b","c"]});
  Object.assign(star,{read:true,externalGatewayUids:["a"]});
  Object.assign(empty,{read:false,externalGatewayUids:["a"]});
  const all=groupFindings(report);
  assert.equal(rows(all).length,report.findings.length);
  assert.deepEqual(objects(all).map(c=>c.externalGateways.rows),[[other,partner],[partner]]);
  const shared=groupFindings(report,{query:"192.0.2.15"});
  assert.deepEqual(ids(shared),[]);
  assert.deepEqual(objects(shared).map(c=>c.title),["Branches","Partner"]);
  assert.deepEqual(objects(shared).map(c=>c.externalGateways.rows),[[partner],[partner]]);
  assert.deepEqual(objects(groupFindings(report,{query:"Other"})).map(c=>c.title),["Branches"]);
  assert.deepEqual(groupFindings(report,{query:"Shared",severity:"high"}),[]);
});

test("gateway search includes unassigned gateways and cluster members without adding VPN checks", () => {
  const report = fixture();
  report.inventory.gateways = [
    { name: "Unassigned", uid: "gw-01", type: "simple-gateway", version: "R82.20" },
    { name: "Regional", diagnostics: [{ name: "West-2", sic: "communicating" }] }
  ];
  for (const query of ["unassigned", "GW-01", "R82.20", "regional", "  WEST-2  ", "communicating"]) {
    assert.equal(gatewayMatches(report, { query }), true, query);
    assert.deepEqual(groupFindings(report, { query }), []);
  }
  assert.equal(gatewayMatches(report, { query: "Phase 1" }), false);
  assert.equal(gatewayMatches(report, { query: "IKEv2" }), false);
  assert.deepEqual(ids(groupFindings(report, {query:"IKEv2"})),["f"]);
  assert.equal(gatewayMatches(report, { severity: "medium" }), false);
  assert.equal(gatewayMatches(report, { status: "finding" }), false);
  assert.equal(rows(groupFindings(report)).length, report.findings.length);
});
