import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { sampleScope, sampleSnapshot } from "../src/workflows/pqe/sample.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { debugExport } from "../public/insights.js";
import { groupFindings } from "../public/groups.js";

const inventory=sampleScope();
const connection={inventory,version:"v2.2",domain:"",label:"Sample network",demo:true};
const options={communityUids:inventory.communities.map(c=>c.uid),goal:"readiness"};

test("sample report separates six domain gateways from three community assessments",()=>{
  const data=sampleSnapshot(options);
  assert.deepEqual(Object.keys(inventory).sort(),["communities","warnings"]);
  assert.deepEqual(Object.keys(data).sort(),["communities","gateways","options","profiles","warnings"]);
  assert.deepEqual(data.options,options);
  const report=reportFor(data,connection);
  assert.equal(report.format,"checkpoint-pqe/2");
  assert.equal(report.criteria.Q4,"aes-gcm-dh19-v2");
  assert.deepEqual(JSON.parse(JSON.stringify(report)),report);
  assert.equal(report.negotiation,"Unverified");
  assert.deepEqual(Object.keys(report.scope).sort(),["communityUids","domain","gatewayScope","goal","host","source","version","vpnScope"]);
  assert.equal(report.scope.vpnScope,"community");
  assert.equal(report.scope.gatewayScope,"domain");
  assert.deepEqual(Object.keys(report.inventory).sort(),["communities","gateways"]);
  assert.equal(report.inventory.communities.length,3);
  assert.equal(report.inventory.gateways.length,6);
  assert.equal(report.findings.length,18);
  assert.doesNotMatch(JSON.stringify(report.findings),/Standalone-Gateway/);
  for(const gateway of report.inventory.gateways) {
    if(gateway.uid==="vendor") {
      assert.equal(gateway.externallyManaged,true);
      assert.equal(gateway.ipAddress,"192.0.2.15");
      assert.deepEqual(Object.keys(gateway).sort(),["externallyManaged","ipAddress","name","type","uid","version"]);
    } else assert.deepEqual(Object.keys(gateway).sort(),["name","type","uid","version"]);
  }
  assert.deepEqual([...new Set(report.findings.map(f=>f.check))].sort(),["Q1","Q2","Q4","Q5","X1"]);
  const methods=report.findings.filter(f=>f.check==="Q1");
  assert.equal(methods.length,3);
  assert.equal(new Set(methods.map(f=>f.communityUid)).size,3);
  assert.equal(new Set(report.findings.map(f=>f.id)).size,18);
  assert.equal(report.findings.filter(f=>f.check==="X1").length,3);
  for(const row of report.findings) {
    assert.deepEqual(Object.keys(row).sort(),["check","communityUid","evidence","id","owner","phase",
      "recommendation","rollback","severity","status","subject","title","validation",...(row.check==="Q2"?["exchange"]:[]),
      ...(row.check==="Q2" && row.communityUid!=="logistics"?["exchangeMethods","alternateFallback"]:[]),
      ...(["Q1","Q2","Q5","X1"].includes(row.check) || (row.check==="Q4" && row.communityUid==="logistics")?["technicalDetails"]:[])].sort());
  }
});

test("selecting a single community keeps the entire gateway inventory and limits VPN findings",()=>{
  const selection={...options,communityUids:["partners"]};
  const data=sampleSnapshot(selection);
  const gatewayUids=["hq","west","east","depot","vendor","standalone"];
  assert.deepEqual(data.gateways.map(g=>g.uid),gatewayUids);
  const all=sampleSnapshot(options);
  all.options=selection;
  all.gateways[0].extra="sensitive";
  all.communities[0]["shared-secrets"]=["sensitive"];
  const report=reportFor(all,connection);
  assert.deepEqual(report.inventory.gateways.map(g=>g.uid),gatewayUids);
  assert.deepEqual(report.inventory.communities.map(c=>c.uid),["partners"]);
  assert.ok(report.findings.every(f=>f.communityUid==="partners"));
  assert.equal(report.findings.length,6);
  assert.doesNotMatch(JSON.stringify(report),/sensitive|Distribution Centers|Branch Mesh/);
  assert.equal(sampleSnapshot({...options,communityUids:["logistics"]}).profiles.length,0);
});

test("a domain with no VPN communities still returns gateways without checking VPN blades",()=>{
  for (const gatewayCheck of [true,false]) {
    const data=sampleSnapshot({...options,communityUids:[],gatewayCheck});
    assert.deepEqual(data.communities,[]);
    assert.deepEqual(data.profiles,[]);
    const standalone=data.gateways.find(g=>g.uid==="standalone");
    assert.ok(!("network-security-blades" in standalone));
    const report=reportFor(data,{...connection,inventory:{communities:[],warnings:[]}});
    assert.deepEqual(report.inventory.communities,[]);
    assert.deepEqual(report.findings,[]);
    assert.equal(report.inventory.gateways.length,6);
    const gateway=report.inventory.gateways.find(g=>g.uid==="standalone");
    assert.equal(gateway.version,"R82.10");
    if (gatewayCheck) {
      assert.deepEqual(gateway.diagnostics,[{name:"Standalone-Gateway",sic:"communicating",value:0,reason:""}]);
    } else {
      assert.ok(report.inventory.gateways.every(g=>!("diagnostics" in g)));
    }
  }
});

test("the gateway export deduplicates UIDs without conflating two distinct gateway objects with one name",()=>{
  const data=sampleSnapshot({...options,communityUids:[],gatewayCheck:true});
  const first=data.gateways[0];
  data.gateways.push({...first,name:"Stale alias"}, {uid:"other",name:first.name,type:first.type}, null);
  data.gateways.find(g=>g.uid==="depot").diagnostics[0].value=1;
  const {inventory:{gateways}}=reportFor(data,connection);
  assert.equal(gateways.length,7);
  assert.deepEqual(gateways.filter(g=>g.name===first.name).map(g=>g.uid),[first.uid,"other"]);
  assert.equal(gateways.find(g=>g.uid==="depot").diagnostics[0].value,null);
});

test("the JSON scope ID includes the community and gateway inventory scopes",()=>{
  const {scope,scopeId}=reportFor(sampleSnapshot(options),connection);
  assert.equal(scopeId,createHash("sha256").update(JSON.stringify(scope)).digest("hex").slice(0,24));
});

test("community findings and IDs are independent of membership even for a large mesh or an empty community",()=>{
  const selection={...options,communityUids:["branches"]};
  const data=sampleSnapshot(selection);
  const current=reportFor(data,connection);
  for (const size of [0,1,11,100]) {
    data.communities[0].gateways=Array.from({length:size},(_,i)=>({uid:"g"+i,name:"member-"+i}));
    const result=reportFor(data,connection);
    assert.equal(result.inventory.communities[0].evidence.members,size);
    assert.deepEqual(result.warnings,[]);
    assert.deepEqual(result.findings,current.findings);
  }
});

test("community selection order and display-name changes preserve scope and finding IDs",()=>{
  const data=sampleSnapshot(options);
  const first=reportFor(data,connection);
  data.options.communityUids.reverse();
  data.communities.reverse();
  data.communities[0].name="Renamed community";
  data.gateways[0].name="Zulu Hub";
  const next=reportFor(data,connection);
  const ids=list=>list.findings.map(f=>f.id).sort();
  assert.equal(first.scopeId,next.scopeId);
  assert.deepEqual(ids(first),ids(next));
  assert.equal(new Set(ids(first)).size,first.findings.length);
});

test("scope IDs distinguish changes to scoring, community selection and domain",()=>{
  const original=reportFor(sampleSnapshot(options),connection);
  for (const other of [
    reportFor(sampleSnapshot({...options,goal:"required"}),connection),
    reportFor(sampleSnapshot({...options,communityUids:["branches"]}),connection),
    reportFor(sampleSnapshot(options),{...connection,domain:"Different domain"})
  ]) {
    assert.notEqual(other.scopeId,original.scopeId);
  }
});

test("missing community details retain names and warn about incomplete coverage",()=>{
  const data=sampleSnapshot(options);
  data.communities=data.communities.filter(c=>c.uid!=="partners");
  const report=reportFor(data,connection);
  const partner=report.inventory.communities.find(c=>c.uid==="partners");
  assert.equal(partner.name,"Partner-East");
  assert.equal(partner.read,false);
  assert.ok(report.warnings.length);
  assert.ok(report.inventory.gateways.some(g=>g.uid==="vendor"));
  assert.ok(report.inventory.gateways.some(g=>g.uid==="standalone"));
});

for (const uid of ["partners","branches"]) test(`Q2 details for ${uid} stay searchable in the full report and out of debug JSON`,()=>{
  const snapshot=sampleSnapshot({...options,communityUids:[uid]});
  snapshot.profiles[0].name="Private pilot profile";
  snapshot.profiles[0]["key-exchange-methods"]=["group-19"];
  const report=reportFor(snapshot,connection);
  const phases=report.findings.filter(f=>f.check==="Q2");
  assert.equal(phases.length,2);
  for (const phase of phases) {
    assert.match(phase.evidence,uid==="partners"?/enabled using ML-KEM-768/:/requires ML-KEM-768/);
    assert.doesNotMatch(phase.evidence,/Private pilot profile|DH 19|slot 1/);
    assert.match(phase.technicalDetails,/Private pilot profile.*DH 19.*slot 1/);
    assert.match(phase.recommendation,uid==="partners"?/disable standard fallback/:/Keep these settings/);
  }
  const [section]=groupFindings(report,{query:"Private pilot profile"});
  assert.deepEqual(section.objects[0].branches[0].rows,phases);
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/Private pilot profile|technicalDetails/);
  assert.doesNotMatch(JSON.stringify(report),/mgmt_cli/);
});

test("the default MKE base is omitted from Q2 while Q4 reports the custom phase groups",()=>{
  const snapshot=sampleSnapshot({...options,communityUids:["branches"]});
  assert.deepEqual(snapshot.profiles[0]["key-exchange-methods"],["group-15"]);
  const current=reportFor(snapshot,connection);
  const q4=current.findings.find(f=>f.check==="Q4");
  assert.equal(q4.status,"met");
  assert.match(q4.evidence,/Phase 1 AES-GCM-128.*DH 19.*Phase 2 AES-GCM-256.*DH 20/);
  const phases=current.findings.filter(f=>f.check==="Q2");
  assert.equal(phases.length,2);
  for (const row of phases) {
    assert.match(row.technicalDetails,/uses slot 1/);
    assert.doesNotMatch(JSON.stringify(row),/DH 15|group[- ]15/i);
  }
  snapshot.profiles[0]["key-exchange-methods"]=["group-19"];
  const updated=reportFor(snapshot,connection);
  assert.deepEqual(updated.findings.find(f=>f.check==="Q4"),q4);
  for (const phase of updated.findings.filter(f=>f.check==="Q2")) {
    assert.match(phase.technicalDetails,/DH 19 and slot 1/);
  }
});

test("Q2 and Q4 capture the inactive proposal and the custom DH group separately",()=>{
  const snapshot=sampleSnapshot({...options,communityUids:["logistics"]});
  const phase=snapshot.communities[0]["ike-phase-1"];
  phase["multiple-key-exchanges"]["additional-key-exchange-1-methods"]=["ml-kem-768"];
  phase["diffie-hellman-group"]="group-15";
  const {findings}=reportFor(snapshot,connection);
  const first=findings.find(f=>f.check==="Q2" && f.phase==="Phase 1");
  const second=findings.find(f=>f.check==="Q2" && f.phase==="Phase 2");
  const tunnel=findings.find(f=>f.check==="Q4");
  assert.match(first.technicalDetails,/additional-key-exchange-1-methods = ml-kem-768/);
  assert.match(second.technicalDetails,/ike-p2-use-pfs = false/);
  assert.match(tunnel.technicalDetails,/Phase 1.*DH Group 15/);
  phase["multiple-key-exchanges"]={"additional-key-exchange-3-methods":["ml-kem-1024"]};
  const moved=reportFor(snapshot,connection).findings.find(f=>f.id===first.id);
  assert.match(moved.technicalDetails,/additional-key-exchange-3-methods = ml-kem-1024/);
});

test("X1 keeps access settings searchable and out of redacted debug JSON",()=>{
  const snapshot=sampleSnapshot(options);
  const current=reportFor(snapshot,connection);
  for (const row of current.findings.filter(f=>f.check==="X1")) {
    const implied=row.communityUid==="partners";
    assert.ok(row.technicalDetails.includes("encrypted-traffic.enabled = "+implied));
    assert.match(row.technicalDetails,/wire-mode.allow-uninspected-encrypted-routing = false/);
  }
  const [section]=groupFindings(current,{query:"encrypted-traffic.community-members = satellite gateways only"});
  assert.deepEqual(section.objects.map(item=>item.title),["Partner-East"]);
  assert.doesNotMatch(JSON.stringify(debugExport(current)),/technicalDetails|encrypted-traffic|satellite gateways only/);
  const site=snapshot.communities.find(c=>c.uid==="partners");
  site["encrypted-traffic"]["community-members"]="both center and satellite gateways";
  site["excluded-services"]=[{name:"NTP"}];
  site["wire-mode"]={...site["wire-mode"],"allow-uninspected-encrypted-routing":true};
  const partner=reportFor(snapshot,connection).findings.find(f=>f.check==="X1" && f.communityUid==="partners");
  assert.match(partner.technicalDetails,/community-members = both center and satellite gateways/);
  assert.match(partner.technicalDetails,/excluded-services = NTP/);
  assert.match(partner.technicalDetails,/allow-uninspected-encrypted-routing = true/);
  assert.match(partner.technicalDetails,/allow-uninspected-encrypted-traffic = false/);
});

test("Q1 keeps both IKE methods searchable with the reported support flag",()=>{
  const snapshot=sampleSnapshot(options);
  snapshot.communities.find(c=>c.uid==="logistics").supportIkeV2=true;
  const current=reportFor(snapshot,connection);
  for (const row of current.findings.filter(f=>f.check==="Q1")) {
    const fallback=row.communityUid==="logistics";
    const method=fallback?"prefer ikev2 but support ikev1":"ikev2 only";
    const field="encryption-method = "+method;
    assert.equal(row.technicalDetails,field+(fallback?". supportIkeV2 = true":""));
    assert.equal(row.status,fallback?"finding":"met");
    const [section]=groupFindings(current,{query:field});
    assert.ok(section.objects.some(o=>o.title===row.subject));
  }
});

test("Q5 keeps the Phase 2 PFS flag searchable independently of Q4",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  for (const row of current.findings.filter(f=>f.check==="Q5")) {
    const enabled=row.communityUid!=="logistics";
    const flag="ike-phase-2.ike-p2-use-pfs = "+enabled;
    assert.equal(row.technicalDetails,flag);
    assert.equal(row.status,enabled?"met":"finding");
    assert.equal(row.severity,enabled?"info":"medium");
    const [section]=groupFindings(current,{query:flag});
    assert.ok(section.objects.some(o=>o.title===row.subject));
  }
});

test("gateway evidence is member-scoped, exported safely and changes the assessment scope",()=>{
  const liveOptions={...options,gatewayCheck:true};
  const data=sampleSnapshot(liveOptions);
  data.gateways[0].diagnostics[0].raw="sensitive information";
  const report=reportFor(data,connection);
  assert.equal(report.scope.gatewayCheck,true);
  const hq=report.inventory.gateways.find(g=>g.uid==="hq");
  assert.deepEqual(hq.diagnostics,[{name:"Chicago-Hub",sic:"communicating",value:1,reason:""}]);
  assert.doesNotMatch(JSON.stringify(report),/sensitive information/);
  assert.doesNotMatch(JSON.stringify(report.findings),/Chicago-Hub|SIC communicating|"peer":/);
  assert.ok(report.findings.some(row=>row.exchange==="Standard fallback allowed"));
  const plain=reportFor(sampleSnapshot(options),connection);
  assert.notEqual(report.scopeId,plain.scopeId);
  assert.ok(plain.inventory.gateways.every(g=>!("diagnostics" in g)));
});

test("the sample shows Chicago-Hub's override alongside the inactive proposal without changing Q2",()=>{
  const data=sampleSnapshot({...options,communityUids:["logistics"],gatewayCheck:true,versionCheck:true});
  const report=reportFor(data,connection);
  const [community]=report.inventory.communities;
  assert.deepEqual(community.mlKemOverrides,{members:[{name:"Chicago-Hub",cluster:""}],incomplete:true});
  const q2=report.findings.find(f=>f.check==="Q2" && f.phase==="Phase 1");
  assert.equal(q2.title,"Quantum Safe Key Exchange Disabled");
  assert.equal(q2.status,"finding");
  data.gateways.find(g=>g.uid==="hq").diagnostics[0].value=0;
  const rerun=reportFor(data,connection);
  assert.deepEqual(rerun.inventory.communities[0].mlKemOverrides.members,[]);
  assert.deepEqual(rerun.findings,report.findings);
});

test("Distribution Centers explains the affected phases and preserves searchable diagnostic values",()=>{
  const report=reportFor(sampleSnapshot({...options,communityUids:["logistics"]}),connection);
  const description=report.findings.find(f=>f.check==="Q4");
  assert.equal(description.title,"Tunnel Cryptography Requires Improvement");
  assert.match(description.evidence,/AES-128 encryption for both Phase 1 and Phase 2, along with Diffie-Hellman Group 14 for Phase 1/);
  assert.match(description.evidence,/baseline established for this PQE assessment/);
  assert.doesNotMatch(description.evidence,/SHA|\(standard\)|ike-p2/);
  assert.match(description.recommendation,/Suite-B-GCM-128.*Suite-B-GCM-256.*configure AES-GCM-128 or AES-GCM-256 for both phases.*Group 19 or higher.*SmartConsole/s);
  assert.deepEqual(description.technicalDetails.split("\n"),[
    "Phase 1 — AES-128, SHA-256, DH Group 14",
    "Phase 2 — AES-128, SHA-256",
    "Perfect Forward Secrecy — Disabled"
  ]);
  assert.equal(groupFindings(report,{query:"SHA-256"})[0].objects[0].branches[0].rows[0].id,description.id);
  assert.deepEqual(groupFindings(report,{query:"Suite-B-GCM-256"}),[]);
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/technicalDetails|DH Group 14/);
});
