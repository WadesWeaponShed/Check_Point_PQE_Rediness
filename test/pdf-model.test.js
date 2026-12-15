import test from "node:test";
import assert from "node:assert/strict";
import { sampleScope, sampleSnapshot } from "../src/workflows/pqe/sample.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { gatewayView } from "../public/report-ui.js";
import { pdfModel } from "../public/pdf-model.js";
import { debugExport } from "../public/insights.js";

const inventory=sampleScope();
const connection={inventory,version:"v2.2",domain:"",label:"Lab",demo:true};
const sample=(communityUids=inventory.communities.map(c=>c.uid),diagnostics=true)=>sampleSnapshot({
  communityUids,goal:"readiness",gatewayCheck:diagnostics,versionCheck:diagnostics
});
function model(snapshot) {
  const report=reportFor(snapshot,connection);
  const rows=gatewayView(report,true).rows;
  const before=JSON.stringify(report);
  const data=pdfModel(report,rows);
  assert.equal(data.gateways,rows);
  assert.equal(JSON.stringify(report),before);
  return data;
}

test("the report uses assessment totals and separates gateway support from both-phase configuration",()=>{
  const {communities,counts,gateways}=model(sample());
  assert.deepEqual(counts,{met:12,finding:5,unknown:0,na:1});
  assert.equal(gateways.length,5);
  assert.ok(gateways.every(g=>g.uid!=="vendor"));
  const [branch,depot,partner]=communities;
  assert.deepEqual(communities.map(c=>c.exchange),["required","disabled","optional"]);
  assert.deepEqual(communities.map(c=>c.topology),["meshed","star","star"]);
  assert.deepEqual(communities.map(c=>c.fallbackPhases),[[],[],[1,2]]);
  assert.deepEqual(branch.members.map(g=>g.uid),["hq","west","east"]);
  assert.equal(branch.checks.length,6);
  assert.ok(branch.checks.every(c=>c.status==="met"));
  assert.match(branch.priority,/Denver-Branch/);
  assert.match(branch.checks[1].setting,/ML-KEM-768 required/);
  assert.match(branch.checks[3].setting,/AES-GCM-128, DH 19.*AES-GCM-256, DH 20/);
  assert.match(depot.checks[1].setting,/ML-KEM-1024 inactive/);
  assert.equal(depot.checks[2].status,"na");
  assert.match(depot.priority,/Depot-Edge/);
  assert.deepEqual(depot.external,[]);
  assert.deepEqual(partner.external,[{name:"Partner-Gateway",ipAddress:"192.0.2.15"}]);
  assert.equal(partner.checks[1].short,"Fallback allowed");
  assert.equal(partner.checks[5].severity,"high");
  assert.match(partner.checks[5].setting,/satellite gateways only/);
  assert.ok(!JSON.stringify(communities).includes("Standalone-Gateway"));
});

test("fallback guidance selects only the affected phases, independently of the community verdict",()=>{
  const data=sample(["branches"],false);
  const [c]=data.communities;
  const first=c["ike-phase-1"],second=c["ike-phase-2"];
  const phases=()=>model(data).communities[0].fallbackPhases;
  second["use-standard-proposal"]=true;
  assert.deepEqual(phases(),[2]);
  first["use-standard-proposal"]=true;
  assert.deepEqual(phases(),[1,2]);
  second["ike-p2-use-pfs"]=false;
  assert.deepEqual(phases(),[1]);
  delete second["ike-p2-use-pfs"];
  assert.deepEqual(phases(),[1]);
  second["ike-p2-use-pfs"]=true;
  delete first["use-standard-proposal"];
  assert.deepEqual(phases(),[2]);
  first["use-standard-proposal"]=true;
  first["use-multiple-key-exchanges"]=false;
  assert.deepEqual(phases(),[2]);
});

test("the fallback guide needs a readable custom IKEv2 community and known topology",()=>{
  for (const change of [
    {complete:false},{type:"unknown"},{"encryption-suite":"suite-b-gcm-128"},
    {"encryption-suite":"vpn-a"},{supportIkeV2:false},
    {"encryption-method":"prefer ikev2 but support ikev1"},{"encryption-method":"unknown"}
  ]) {
    const data=sample(["partners"]);
    Object.assign(data.communities[0],change);
    const [c]=model(data).communities;
    assert.deepEqual(c.fallbackPhases,[],JSON.stringify(change));
    if (change.type) assert.equal(c.topology,"");
    assert.doesNotMatch(c.checks.map(f=>f.action).join(" "),/disabling standard fallback/);
  }
});

test("a second fallback path through the profile excludes that phase even with the standard proposal enabled",()=>{
  const data=sample(["branches"],false);
  const [c]=data.communities;
  c["ike-phase-1"]["use-standard-proposal"]=true;
  for (const alternative of ["none","group-19","kyber-768"]) {
    data.profiles[0]["additional-key-exchange-1-methods"]=["ml-kem-768",alternative];
    const [community]=model(data).communities;
    assert.deepEqual(community.fallbackPhases,[],alternative);
    assert.doesNotMatch(community.checks[1].action,/disabling standard fallback/);
    assert.doesNotMatch(community.priority,/disabling standard fallback/);
  }
});

test("an older report missing profile path evidence cannot trigger fallback commands",()=>{
  const report=reportFor(sample(["partners"]),connection);
  for (const f of report.findings) delete f.alternateFallback;
  const [c]=pdfModel(report,[]).communities;
  assert.equal(c.exchange,"optional");
  assert.deepEqual(c.fallbackPhases,[]);
});

test("membership links are UID-based, preserve all cluster readings and distinguish unknown references",()=>{
  const data=sample(["branches"]);
  const [gateway]=data.gateways;
  gateway.type="simple-cluster";
  gateway.diagnostics.push({...gateway.diagnostics[0],name:"Second member",value:0});
  data.gateways[1].name=gateway.name;
  data.communities[0].gateways=[gateway.uid,gateway.uid,null];
  const [community]=model(data).communities;
  assert.deepEqual(community.members.map(g=>g.uid),["hq","hq"]);
  assert.match(community.members[0].output,/1$/);
  assert.match(community.members[1].output,/0$/);
  assert.equal(community.membershipIncomplete,true);
  assert.equal(community.memberCount,3);
  const config=sample(["partners"],false);
  config.communities[0]["center-gateways"]=[null];
  const [c]=model(config).communities;
  assert.equal(c.memberCount,2);
  assert.equal(c.membershipIncomplete,true);
  assert.equal(c.members.length,0);
  assert.equal(c.external.length,1);
});

test("unreadable, unsupported-suite and gateway-only reports never infer passing exchanges",()=>{
  const data=sample(["branches","logistics"],false);
  data.communities.find(c=>c.uid==="branches").complete=false;
  data.communities.find(c=>c.uid==="logistics")["encryption-suite"]="vpn-a";
  const {communities:[first,second],counts}=model(data);
  assert.equal(first.read,false);
  assert.equal(first.memberCount,null);
  assert.equal(first.exchange,"unknown");
  assert.ok(first.checks.every(c=>c.status==="unknown"));
  assert.equal(second.checks.length,5);
  assert.equal(second.checks[1].phase,"");
  assert.equal(second.exchange,"unknown");
  assert.equal(counts.unknown,7);
  const gatewaysOnly=model(sample([],false));
  assert.equal(gatewaysOnly.communities.length,0);
  assert.equal(gatewaysOnly.gateways.length,5);
  assert.deepEqual(gatewaysOnly.counts,{finding:0,met:0,unknown:0,na:0});
});

test("the report reads normalized methods from resolved profiles and never treats Kyber or one phase as mandatory ML-KEM",()=>{
  const data=sample(["branches"]);
  const c=data.communities[0];
  c["ike-phase-1"]["multiple-key-exchanges"]={uid:"mke"};
  data.profiles[0].name="Profile label ML-KEM-512";
  const key="additional-key-exchange-1-methods";
  data.profiles[0][key]=["kyber-1024"];
  const legacy=model(data).communities[0];
  assert.equal(legacy.exchange,"other");
  assert.equal(legacy.checks[1].short,"Legacy Kyber");
  assert.doesNotMatch(JSON.stringify(legacy),/Profile label|ML-KEM-512|DH 15/);
  data.profiles[0][key]=["ml-kem-1024"];
  c["ike-phase-2"]["ike-p2-use-pfs"]=false;
  const partial=model(data).communities[0];
  assert.equal(partial.exchange,"other");
  assert.match(partial.checks[1].setting,/ML-KEM-1024/);
  assert.equal(partial.checks[2].status,"na");
  assert.doesNotMatch(partial.checks[3].setting,/DH 20/);
  c["ike-phase-2"]["ike-p2-use-pfs"]=true;
  c.supportIkeV2=false;
  assert.equal(model(data).communities[0].checks[1].short,"IKEv2 unavailable");
});

test("the report preserves the effective Suite-B preset and distinguishes other access findings",()=>{
  const data=sample(["branches"]);
  const [c]=data.communities;
  c["encryption-suite"]="suite-b-gcm-256";
  c["wire-mode"]["allow-uninspected-encrypted-routing"]=true;
  c["excluded-services"]=[{name:"test"}];
  const [community]=model(data).communities;
  assert.equal(community.checks[3].setting,"Suite-B-GCM-256 preset");
  assert.match(community.checks[5].setting,/Wire Mode on.*1 excluded service/);
  assert.match(community.checks[5].action,/routes.*exceptions/);
  c["wire-mode"]["allow-uninspected-encrypted-routing"]=false;
  assert.equal(model(data).communities[0].checks[5].short,"Excluded services");
  const redacted=JSON.stringify(debugExport(reportFor(data,connection)));
  assert.doesNotMatch(redacted,/managedGatewayUids|exchangeMethods|ML-KEM-768|Chicago-Hub|Branch Mesh/);
});

test("mixed and incomplete proposals remain distinct from an unqualified ML-KEM requirement",()=>{
  const data=sample(["branches"]);
  const profile=data.profiles[0];
  const key="additional-key-exchange-1-methods";
  profile[key]=["ml-kem-768","kyber-768"];
  const mixed=model(data).communities[0];
  assert.equal(mixed.exchange,"other");
  assert.equal(mixed.checks[1].short,"PQC required");
  assert.match(mixed.checks[1].setting,/ML-KEM-768, Kyber offered/);
  profile[key]=["ml-kem-768","none"];
  const optional=model(data).communities[0];
  assert.equal(optional.exchange,"optional");
  assert.match(optional.checks[1].setting,/Another path permits/);
  delete data.communities[0]["ike-phase-1"]["use-standard-proposal"];
  assert.equal(model(data).communities[0].exchange,"unknown");
});

test("report settings use allowlisted evidence even if source fields contain arbitrary data",()=>{
  const data=sample(["branches"]);
  const [c]=data.communities;
  c["encrypted-traffic"]={enabled:true,"community-members":"private-field"};
  c["excluded-services"]=[{name:"private-field"}];
  c["ike-phase-1"]["encryption-algorithm"]="private-field";
  c["ike-phase-1"]["diffie-hellman-group"]="private-field";
  data.profiles[0].name="private-field";
  const result=model(data);
  assert.doesNotMatch(JSON.stringify(result),/private-field/);
  assert.match(result.communities[0].checks[3].setting,/Other cipher, DH unverified/);
  assert.match(result.communities[0].checks[5].setting,/1 excluded service/);
});
