import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { sampleScope, sampleSnapshot } from "../src/workflows/pqe/sample.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { asCsv, compare } from "../public/report-ui.js";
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

test("domain-wide assessments cannot compare against older community-only gateway scope",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const legacy=structuredClone(current);
  delete legacy.scope.gatewayScope;
  legacy.scopeId=createHash("sha256").update(JSON.stringify(legacy.scope)).digest("hex").slice(0,24);
  assert.notEqual(current.scopeId,legacy.scopeId);
  assert.throws(()=>compare(current,legacy),/same network/);
});

test("a saved pair-based report cannot be compared with a community assessment",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const prior=structuredClone(current);
  delete prior.scope.vpnScope;
  prior.scopeId=createHash("sha256").update(JSON.stringify(prior.scope)).digest("hex").slice(0,24);
  assert.notEqual(current.scopeId,prior.scopeId);
  assert.throws(()=>compare(current,prior),/same network|community/i);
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
    assert.equal(compare(result,current).changes.size,0);
  }
});

test("community selection order and display-name changes preserve comparison identities",()=>{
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
  assert.ok(compare(next,first).summary.includes("0 missing"));
});

test("comparison rejects different goals, community selections, domains and report formats",()=>{
  const original=reportFor(sampleSnapshot(options),connection);
  for (const other of [
    reportFor(sampleSnapshot({...options,goal:"required"}),connection),
    reportFor(sampleSnapshot({...options,communityUids:["branches"]}),connection),
    reportFor(sampleSnapshot(options),{...connection,domain:"Different domain"})
  ]) {
    assert.notEqual(other.scopeId,original.scopeId);
    assert.throws(()=>compare(other,original),/same network/);
  }
  assert.throws(()=>compare(original,{...original,format:"checkpoint-pqe/1"}),/valid/);
  assert.throws(()=>compare(original,{...original,createdAt:"not a date"}),/valid/);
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

test("a missing or incompletely collected result cannot confirm an improvement",()=>{
  const original=reportFor(sampleSnapshot(options),connection);
  const next=structuredClone(original);
  next.findings[0].status="met";
  next.findings.splice(1,1);
  assert.match(compare(next,original).summary,/1 confirmed improvements · 1 missing/);
  next.warnings=["Partial coverage"];
  assert.match(compare(next,original).summary,/0 confirmed improvements · 1 missing/);
});

for (const uid of ["partners","branches"]) test(`Q2 details for ${uid} stay searchable, export safely and compare with the earlier evidence format`,()=>{
  const snapshot=sampleSnapshot({...options,communityUids:[uid]});
  snapshot.profiles[0].name="Private pilot profile";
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
  const csv=asCsv(report);
  assert.match(csv,/evidence,recommendation,technicalDetails/);
  assert.ok(csv.includes(phases[0].technicalDetails));
  const old=structuredClone(report);
  for(const row of old.findings.filter(f=>f.check==="Q2")) {
    row.evidence=row.technicalDetails;
    delete row.technicalDetails;
  }
  assert.equal(compare(report,old).changes.size,0);
  phases[0].technicalDetails=phases[0].technicalDetails.replace("DH 19","DH 20");
  assert.equal(compare(report,old).changes.get(phases[0].id),"Evidence changed");
});

test("the new Q2 and Q4 wording alone does not count as a configuration change",()=>{
  const snapshot=sampleSnapshot({...options,communityUids:["logistics"]});
  const current=reportFor(snapshot,connection);
  const prior=structuredClone(current);
  const first=prior.findings.find(f=>f.check==="Q2" && f.phase==="Phase 1");
  const second=prior.findings.find(f=>f.check==="Q2" && f.phase==="Phase 2");
  const tunnel=prior.findings.find(f=>f.check==="Q4");
  first.evidence="ML-KEM-1024 is configured but inactive. Quantum Safe Key Exchange is disabled (use-multiple-key-exchanges = false), so this community does not use multiple key exchanges in Phase 1. use-standard-proposal = true. Only the standard proposal is enabled.";
  second.evidence="The reply does not identify any saved PQE methods. Quantum Safe Key Exchange is disabled (use-multiple-key-exchanges = false), so this community does not use multiple key exchanges in Phase 2. ike-p2-use-pfs = false. There is no independent Phase 2 key exchange.";
  tunnel.evidence="Phase 1 AES-128 SHA256 DH 14 (standard). Phase 2 AES-128 SHA256";
  for (const row of [first,second,tunnel]) delete row.technicalDetails;
  assert.equal(compare(current,prior).changes.size,0);
  const phase=snapshot.communities[0]["ike-phase-1"];
  phase["multiple-key-exchanges"]["additional-key-exchange-1-methods"]=["ml-kem-768"];
  phase["diffie-hellman-group"]="group-15";
  const changed=compare(reportFor(snapshot,connection),prior).changes;
  assert.equal(changed.get(first.id),"Evidence changed");
  assert.equal(changed.get(tunnel.id),"Evidence changed");
  assert.equal(changed.size,2);
  phase["multiple-key-exchanges"]={"additional-key-exchange-3-methods":["ml-kem-1024"]};
  assert.equal(compare(reportFor(snapshot,connection),current).changes.get(first.id),"Evidence changed");
});

test("X1 changes in wording preserve comparisons, search and export for both access settings",()=>{
  const snapshot=sampleSnapshot(options);
  const current=reportFor(snapshot,connection);
  const prior=structuredClone(current);
  const csv=asCsv(current);
  const rows=prior.findings.filter(row=>row.check==="X1");
  for (const row of rows) {
    const implied=row.communityUid==="partners";
    assert.ok(csv.includes(row.technicalDetails.replaceAll("\n"," ")));
    assert.ok(csv.includes(row.recommendation.replaceAll("\n\n"," ")));
    row.evidence=(implied?"Implied acceptance applies to satellite gateways only.":"Implied acceptance is off.")+
      " No excluded services. Wire Mode is off.";
    delete row.technicalDetails;
  }
  assert.equal(compare(current,prior).changes.size,0);
  const [section]=groupFindings(current,{query:"encrypted-traffic.community-members = satellite gateways only"});
  assert.deepEqual(section.objects.map(item=>item.title),["Partner-East"]);
  assert.doesNotMatch(JSON.stringify(debugExport(current)),/technicalDetails|encrypted-traffic|satellite gateways only/);
  const partner=rows.find(row=>row.communityUid==="partners");
  const site=snapshot.communities.find(c=>c.uid==="partners");
  site["encrypted-traffic"]["community-members"]="both center and satellite gateways";
  assert.equal(compare(reportFor(snapshot,connection),prior).changes.get(partner.id),"Evidence changed");
  site["encrypted-traffic"]["community-members"]="satellite gateways only";
  site["excluded-services"]=[{name:"NTP"}];
  site["wire-mode"]={...site["wire-mode"],"allow-uninspected-encrypted-routing":true};
  partner.evidence="Implied acceptance applies to satellite gateways only. Excluded from encryption — NTP. Wire Mode allows uninspected routing where applicable.";
  const routing=reportFor(snapshot,connection);
  assert.equal(compare(routing,prior).changes.size,0);
  site["wire-mode"]["allow-uninspected-encrypted-traffic"]=true;
  assert.equal(compare(reportFor(snapshot,connection),routing).changes.get(partner.id),"Evidence changed");
});

test("Q1 keeps both IKE methods searchable and comparable with earlier reports",()=>{
  const snapshot=sampleSnapshot(options);
  snapshot.communities.find(c=>c.uid==="logistics").supportIkeV2=true;
  const current=reportFor(snapshot,connection);
  const prior=structuredClone(current);
  const csv=asCsv(current);
  assert.equal(csv.split("\r\n").length,current.findings.length+1);
  for (const row of prior.findings.filter(f=>f.check==="Q1")) {
    const fallback=row.communityUid==="logistics";
    const method=fallback?"prefer ikev2 but support ikev1":"ikev2 only";
    const field="encryption-method = "+method;
    assert.equal(row.technicalDetails,field+(fallback?". supportIkeV2 = true":""));
    assert.ok(csv.includes(row.technicalDetails));
    assert.ok(csv.includes(row.recommendation.replaceAll("\n\n"," ")));
    const [section]=groupFindings(current,{query:field});
    assert.ok(section.objects.some(o=>o.title===row.subject));
    row.evidence=fallback?"Community encryption-method is Prefer IKEv2, allow IKEv1. Community supportIkeV2 = true.":
      "Community encryption-method is IKEv2 only.";
    delete row.technicalDetails;
  }
  assert.equal(compare(current,prior).changes.size,0);
  const fallback=current.findings.find(f=>f.check==="Q1" && f.communityUid==="logistics");
  snapshot.communities.find(c=>c.uid==="logistics")["encryption-method"]="ikev2 only";
  assert.equal(compare(reportFor(snapshot,connection),prior).changes.get(fallback.id),"Now meets goal");
});

test("Q5 keeps the PFS flag searchable and comparable with the original inline evidence",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const prior=structuredClone(current);
  const csv=asCsv(current);
  for (const row of prior.findings.filter(f=>f.check==="Q5")) {
    const enabled=row.communityUid!=="logistics";
    const flag="ike-phase-2.ike-p2-use-pfs = "+enabled;
    assert.equal(row.technicalDetails,flag);
    assert.ok(csv.includes(flag));
    assert.ok(csv.includes(row.evidence));
    const [section]=groupFindings(current,{query:flag});
    assert.ok(section.objects.some(o=>o.title===row.subject));
    row.evidence=flag+". Perfect Forward Secrecy is "+(enabled?"on":"off")+" for the community.";
    delete row.technicalDetails;
  }
  assert.equal(compare(current,prior).changes.size,0);
  const changed=sampleSnapshot(options);
  changed.communities.find(c=>c.uid==="branches")["ike-phase-2"]["ike-p2-use-pfs"]=false;
  const q5=current.findings.find(f=>f.check==="Q5" && f.communityUid==="branches");
  assert.equal(compare(reportFor(changed,connection),prior).changes.get(q5.id),"Previously meets goal");
});

test("older reports with separate fallback results stay comparable without false improvements or missing rows",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const prior=structuredClone(current);
  const proposals=prior.findings.filter(f=>f.check==="Q2");
  for(const f of proposals) {
    prior.findings.push({...f,id:"legacy-"+f.id,check:"Q3"});
    delete f.exchange;
    f.status="finding";
  }
  const {summary,changes}=compare(current,prior);
  assert.equal(changes.size,proposals.length);
  for (const f of proposals) assert.equal(changes.get(f.id),"Criteria changed · review Q2");
  assert.match(summary,/0 confirmed improvements · 0 missing/);
  assert.doesNotMatch(asCsv(current),/"Q3"/);
  assert.ok(prior.findings.some(f=>f.check==="Q3"));
  assert.throws(()=>asCsv(prior),/VPN/);
});

test("the Q4 and Q5 split cannot turn an earlier combined finding into a confirmed improvement",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const prior=structuredClone(current);
  const q4=prior.findings.find(f=>f.check==="Q4" && f.communityUid==="partners");
  const q5=prior.findings.find(f=>f.check==="Q5" && f.communityUid==="partners");
  prior.findings=prior.findings.filter(f=>f.check!=="Q5");
  q4.status="finding";
  q4.evidence="Review PFS";
  const result=compare(current,prior);
  assert.match(result.summary,/0 confirmed improvements/);
  assert.match(result.changes.get(q4.id),/Criteria changed/);
  assert.equal(result.changes.get(q5.id),"New result");
  const updated=structuredClone(current);
  updated.findings.find(f=>f.id===q5.id).status="finding";
  assert.match(compare(current,updated).summary,/1 confirmed improvements/);
  assert.match(asCsv(current),/"Q5","finding","medium".*ike-p2-use-pfs = false/);
});

test("Q4 distinguishes a revised DH and AES-GCM baseline from a configuration improvement",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  assert.equal(current.criteria.Q4,"aes-gcm-dh19-v1");
  const prior=structuredClone(current);
  const q4=prior.findings.find(f=>f.check==="Q4" && f.communityUid==="partners");
  q4.status="finding";
  assert.match(compare(current,prior).summary,/1 confirmed improvements/);
  for(const criteria of [undefined,{Q4:"different"}]) {
    prior.criteria=criteria;
    const {changes,summary}=compare(current,prior);
    assert.equal(changes.get(q4.id),"Criteria changed · review Q4");
    assert.match(summary,/0 confirmed improvements/);
    assert.ok(current.findings.filter(f=>f.check!=="Q4").every(f=>!changes.has(f.id)));
  }
});

test("CSV export and comparison reject unrelated checks and legacy reports",()=>{
  const report=reportFor(sampleSnapshot(options),connection);
  const [header]=asCsv(report).split("\r\n");
  assert.doesNotMatch(header,/package|layer|rule|hitCount|expiryDays|months/i);
  for (const other of [
    {...report,format:"checkpoint-pqe/1"},
    {...report,findings:[{...report.findings[0],check:"X2"}]}
  ]) {
    assert.throws(()=>asCsv(other),/VPN/);
    assert.throws(()=>compare(report,other),/VPN/);
  }
});

test("VPN CSV keeps evidence and recommendations and ignores legacy review data during export and comparison",()=>{
  const current=reportFor(sampleSnapshot(options),connection);
  const prior=structuredClone(current);
  const row=prior.findings[0];
  prior.reviews={[row.id]:{assignee:"Former reviewer",until:"2026-12-31",note:"Private note"}};
  const csv=asCsv(prior);
  const fields=csv.split("\r\n")[0].split(",");
  for (const key of ["validation","rollback","owner","communityUid","id","assignee","until","note"]) {
    assert.ok(!fields.includes(key),key);
  }
  for (const key of ["evidence","recommendation"]) {
    assert.ok(fields.includes(key),key);
    assert.ok(csv.includes(row[key].replace(/[\r\n]+/g," ").replaceAll('"','""')),key);
  }
  assert.equal(csv,asCsv(current));
  assert.doesNotMatch(csv,/Former reviewer|Private note/);
  assert.equal(compare(current,prior).changes.size,0);
});

test("CSV quotes untrusted fields and neutralizes spreadsheet formulas",()=>{
  const report=reportFor(sampleSnapshot(options),connection);
  const row=report.findings[0];
  row.subject='=1+2';
  row.evidence=' +evidence, "with quotes"';
  const csv=asCsv(report);
  assert.ok(csv.includes("'=1+2"));
  assert.ok(csv.includes("' +evidence, "+'""with quotes""'));
  assert.ok(csv.includes("Unverified"));
  assert.equal(csv.split("\r\n").length,report.findings.length+1);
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
  assert.doesNotMatch(asCsv(report),/Chicago-Hub|SIC communicating|,peer,/);
  assert.match(asCsv(report),/Standard fallback allowed/);
  const plain=reportFor(sampleSnapshot(options),connection);
  assert.throws(()=>compare(report,plain),/same network/);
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

test("Distribution Centers explains the affected phases and preserves diagnostic values in search and CSV",()=>{
  const report=reportFor(sampleSnapshot({...options,communityUids:["logistics"]}),connection);
  const description=report.findings.find(f=>f.check==="Q4");
  assert.equal(description.title,"Tunnel Cryptography Requires Improvement");
  assert.match(description.evidence,/AES-128 encryption for both Phase 1 and Phase 2, along with Diffie-Hellman Group 14 for Phase 1/);
  assert.match(description.evidence,/baseline established for this PQE assessment/);
  assert.doesNotMatch(description.evidence,/SHA|\(standard\)|ike-p2/);
  assert.match(description.recommendation,/Suite-B-GCM-128.*Suite-B-GCM-256.*configure AES-GCM-128 or AES-GCM-256 for both phases.*Group 19 or higher.*SmartConsole/s);
  assert.deepEqual(description.technicalDetails.split("\n"),[
    "Phase 1 — AES-128, SHA-256, DH Group 14 (standard)",
    "Phase 2 — AES-128, SHA-256",
    "Perfect Forward Secrecy — Disabled"
  ]);
  assert.equal(groupFindings(report,{query:"SHA-256"})[0].objects[0].branches[0].rows[0].id,description.id);
  assert.deepEqual(groupFindings(report,{query:"Suite-B-GCM-256"}),[]);
  const csv=asCsv(report);
  assert.equal(csv.split(/\r?\n/).length,report.findings.length+1);
  for (const row of report.findings.filter(f=>["Q2","Q4"].includes(f.check))) {
    assert.ok(csv.includes(row.technicalDetails.replaceAll("\n"," ")));
  }
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/technicalDetails|DH Group 14/);
});
