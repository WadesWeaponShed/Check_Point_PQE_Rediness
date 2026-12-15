import test from "node:test";
import assert from "node:assert/strict";
import { sampleScope, sampleSnapshot } from "../src/workflows/pqe/sample.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { compare, gatewayCsv, gatewayView } from "../public/report-ui.js";
import { debugExport, gatewayReleases } from "../public/insights.js";
import { externalGatewaysByCommunity, groupFindings } from "../public/groups.js";

function assessment(diagnostics, source = "management") {
  return {
    scope: { source, gatewayCheck: true },
    inventory: { gateways: [{ name: "Branch Cluster", diagnostics }] },
    warnings: [],
    reads: []
  };
}

test("gateway results show the validated assignment for each communicating member, including zero", () => {
  const data = assessment([
    { name: "West", sic: "communicating", value: 0, reason: "" },
    { name: "East", sic: "communicating", value: 1, reason: "" }
  ]);
  const { rows, summary } = gatewayView(data, true);
  assert.equal(rows.length, 2);
  for (const [member, value] of [["West", 0], ["East", 1]]) {
    const row = rows.find(r => r.name.includes(member));
    assert.equal(row.sic, "communicating");
    assert.equal(row.output, "use_mlkem_over_kyber = " + value);
  }
  assert.doesNotMatch(summary, /simulated/i);
  data.scope.source = "sample";
  assert.match(gatewayView(data, true).summary, /simulated/i);
});

test("skipped or failed SIC never displays a stale command result", () => {
  for (const sic of ["skipped", "not communicating", "unavailable", "failed", "unknown"]) {
    const reason = "SIC communication was not confirmed. Script skipped.";
    const { rows } = gatewayView(assessment([{ name: "West", sic, value: 1, reason }]), true);
    assert.equal(rows[0].output, "Not run", sic);
    assert.equal(rows[0].reason, reason);
  }
});

test("unverified script results show Unknown and the reason without exposing raw text", () => {
  for (const value of [null, undefined, 2, "0", "1", false, true]) {
    const reason = "No verified kernel value.";
    const result = gatewayView(assessment([{
      name: "East", sic: "communicating", value, reason, raw: "private task log"
    }]), true);
    assert.equal(result.rows[0].output, "Unknown");
    assert.equal(result.rows[0].reason, reason);
    assert.doesNotMatch(JSON.stringify(result), /private task log/);
  }
});

test("configuration-only runs hide prior values and explain the next step for this session", () => {
  const data = assessment([{ name: "East", sic: "communicating", value: 0, reason: "" }]);
  assert.equal(gatewayView(data, true).rows.length, 1);
  delete data.scope.gatewayCheck;
  for (const canCheck of [false, true]) {
    const view = gatewayView(data, canCheck);
    assert.equal(view.rows.length, 1);
    assert.equal(view.rows[0].name, "Branch Cluster");
    assert.equal(view.rows[0].sic, "Not tested");
    assert.equal(view.rows[0].output, "Not run");
    assert.match(view.hint, canCheck ? /assessment scope/i : /log in/i);
    assert.doesNotMatch(JSON.stringify(view), /use_mlkem_over_kyber\s*=\s*[01]/);
  }
});

test("missing gateways point to domain access even without any VPN communities", () => {
  const data = assessment([]);
  data.inventory.gateways=[];
  for (const gatewayCheck of [true, false]) {
    data.scope.gatewayCheck=gatewayCheck;
    const view=gatewayView(data, gatewayCheck);
    assert.deepEqual(view.rows, []);
    assert.match(view.hint,/permissions.*management domain/);
    assert.doesNotMatch(view.hint,/community|membership/i);
  }
});

function gatewayReport(gatewayCheck=true) {
  const data=sampleSnapshot({communityUids:[],goal:"readiness",gatewayCheck});
  return reportFor(data,{demo:true,inventory:sampleScope(),version:"v2.2",domain:"",label:"Sample network"});
}

test("the sample shows external peers only under Partner-East and keeps the domain CSV with diagnostics on or off",()=>{
  for(const enabled of [true,false]) {
    assert.equal(externalGatewaysByCommunity(gatewayReport(enabled)).size,0);
    const inventory=sampleScope();
    const data=sampleSnapshot({communityUids:inventory.communities.map(c=>c.uid),goal:"readiness",gatewayCheck:enabled});
    const report=reportFor(data,{demo:true,inventory,version:"v2.2",domain:"",label:"Sample network"});
    const partner=report.inventory.gateways.find(g=>g.uid==="vendor");
    assert.equal(partner.ipAddress,"192.0.2.15");
    for(const query of ["","Partner-East","Externally Managed Gateways","PARTNER-gateway","interoperable-device","192.0.2.15"]) {
      const tables=externalGatewaysByCommunity(report,{query});
      assert.deepEqual([...tables.keys()],["partners"]);
      assert.deepEqual(tables.get("partners"),{name:"Partner-East",rows:[partner],total:1});
      const groups=groupFindings(report,{query})[0].objects;
      assert.deepEqual(groups.filter(c=>c.externalGateways).map(c=>c.title),["Partner-East"]);
    }
    for(const filters of [{query:"Chicago-Hub"},{query:"Branch Mesh"},{severity:"high"},{status:"met"}]) {
      assert.equal(externalGatewaysByCommunity(report,filters).size,0);
    }
    assert.match(gatewayCsv(report),/gatewayType,externallyManaged,ipAddress,gatewayOrMember/);
    assert.ok(gatewayCsv(report).includes('"interoperable-device","true","192.0.2.15","Partner-Gateway"'));
    assert.doesNotMatch(JSON.stringify(debugExport(report)),/192\.0\.2\.15|Partner-Gateway/);
    const prior=structuredClone(report);
    partner.ipAddress="";
    assert.match(compare(report,prior).summary,/0 new · 1 changed/);
    assert.deepEqual(externalGatewaysByCommunity(report).get("partners").rows,[partner]);
    report.inventory.gateways=report.inventory.gateways.filter(g=>g!==partner);
    assert.equal(externalGatewaysByCommunity(report).size,0);
  }
});

test("a separate CSV exports all domain gateways, even with zero VPN checks", () => {
  const report=gatewayReport();
  const gateway=report.inventory.gateways.find(g=>g.uid==="standalone");
  gateway.diagnostics[0].raw="private task log";
  const csv=gatewayCsv(report);
  assert.match(csv,/gatewayOrMember,gatewayVersion,sic,commandOutput/);
  assert.match(csv,/Standalone-Gateway.*use_mlkem_over_kyber = 0/);
  assert.match(csv,/Depot-Edge.*Not run/);
  assert.doesNotMatch(csv,/private task log/);
  assert.equal(csv.split("\r\n").length,7);
  const config=gatewayReport(false);
  config.inventory.gateways[0].name="=formula";
  assert.match(gatewayCsv(config),/"'=formula"/);
  assert.match(gatewayCsv(config),/Standalone-Gateway.*Not tested.*Not run/);
  assert.doesNotMatch(gatewayCsv(config),/use_mlkem_over_kyber/);
});

test("gateway views, exports and comparisons ignore a legacy gateway IKE flag",()=>{
  for(const enabled of [true,false]) {
    const report=gatewayReport(enabled);
    const previous=structuredClone(report);
    previous.inventory.gateways[0].supportIkeV2=false;
    previous.inventory.gateways[1].supportIkeV2=true;
    assert.deepEqual(gatewayView(report,enabled),gatewayView(previous,enabled));
    assert.doesNotMatch(JSON.stringify(gatewayView(previous,enabled)),/supportIkeV2|ikeWarning|Not reported/);
    assert.equal(gatewayView(previous,enabled,"IKEv2").rows.length,0);
    assert.equal(gatewayCsv(previous),gatewayCsv(report));
    assert.doesNotMatch(gatewayCsv(report),/supportIkeV2|Not reported/);
    assert.match(compare(report,previous).summary,/0 new · 0 changed/);
  }
});

test("configured version changes stay visible without running diagnostics",()=>{
  const report=gatewayReport(false);
  const previous=structuredClone(report);
  report.inventory.gateways[0].version="R82.30";
  assert.equal(gatewayView(report,false).rows[0].version,"R82.30");
  assert.match(gatewayCsv(report),/R82\.30/);
  assert.match(compare(report,previous).summary,/0 new · 1 changed/);
});

test("gateway-only comparison counts new, changed and missing gateways regardless of order",()=>{
  const original=gatewayReport();
  const current=structuredClone(original);
  const gateways=current.inventory.gateways.reverse();
  assert.match(compare(current,original).summary,/Gateways · 0 new · 0 changed · 0 missing/);
  gateways.find(g=>g.uid==="standalone").diagnostics[0].value=1;
  gateways.splice(gateways.findIndex(g=>g.uid==="depot"),1);
  gateways.push({uid:"new-unit",name:"Remote"});
  const result=compare(current,original);
  assert.match(result.summary,/Gateways · 1 new · 1 changed · 1 missing/);
  assert.doesNotMatch(result.summary,/improvements|VPN checks/);
  assert.equal(result.changes.size,0);
});

test("gateway search narrows the on-screen table and leaves the full export intact",()=>{
  const report=gatewayReport();
  const {summary,rows}=gatewayView(report,true,"  STANDALONE ");
  assert.match(summary,/Showing 1 of 6 gateways/);
  assert.deepEqual(rows.map(r=>r.name),["Standalone-Gateway"]);
  assert.equal(gatewayCsv(report).split("\r\n").length,7);
  assert.equal(gatewayView(report,true,"support status").rows.length,6);
});

function reportWithVersions() {
  const report=gatewayReport();
  report.scope.versionCheck=true;
  report.inventory.gateways=[{
    uid:"parent",name:"Branch Cluster",version:"R82",type:"simple-cluster",diagnostics:[
      {name:"West",sic:"communicating",value:null,reason:"Override unavailable.",release:"R82.10",take:24,versionReason:"",raw:"private log"},
      {name:"East",sic:"communicating",value:0,reason:"",release:"",take:null,versionReason:"No CPshared line."},
      {name:"North",sic:"not communicating",value:1,reason:"Script skipped.",release:"R82.10",take:99,versionReason:""}
    ]
  }];
  return report;
}

test("installed release and Jumbo Hotfix take are independent of the override and the configured cluster version",()=>{
  const report=reportWithVersions();
  const {rows,summary}=gatewayView(report,true);
  assert.match(summary,/1 of 3 overrides verified/);
  assert.match(summary,/1 of 3 releases and takes verified/);
  assert.deepEqual(rows.map(r=>[r.name,r.version,r.release,r.take,r.versionReason,r.output,r.reason]),[
    ["West (Branch Cluster)","R82","R82.10",24,"","Unknown","Override unavailable."],
    ["East (Branch Cluster)","R82","",null,"No CPshared line.","use_mlkem_over_kyber = 0","Kyber override off"],
    ["North (Branch Cluster)","R82","",null,"Not run","Not run","Script skipped."]
  ]);
  const csv=gatewayCsv(report);
  assert.match(csv,/configuredVersion,sic,commandOutput,details,installedRelease,jumboHotfixTake,versionReason/);
  assert.match(csv,/West .*"R82","communicating","Unknown","Override unavailable\.","R82\.10","24"/);
  assert.match(csv,/East .*"use_mlkem_over_kyber = 0".*"No CPshared line\."/);
  assert.doesNotMatch(csv,/private log|"99"/);
  const redacted=debugExport(report);
  assert.equal(redacted.versionCheck,true);
  assert.doesNotMatch(JSON.stringify(redacted),/R82|West|East|North|24|Branch Cluster|CPshared|private log/);
});

test("only R82 members below Take 41 receive the upgrade recommendation in the evidence and CSV",()=>{
  const report=reportWithVersions();
  const cluster=report.inventory.gateways[0];
  cluster.version="R82.10";
  cluster.diagnostics=[
    {name:"West",sic:"communicating",release:"R82",take:40,value:null,reason:"Override unavailable."},
    {name:"East",sic:"communicating",release:"R82",take:41,value:1},
    {name:"North",sic:"communicating",release:"R82.10",take:24,value:0}
  ];
  const {rows,summary}=gatewayView(report,true);
  const [west,east,north]=rows;
  assert.match(summary,/1 upgrade recommended/i);
  assert.match(west.pqeSupport,/Kyber/i);
  assert.match(west.recommendation,/upgrade.*Take 41/i);
  assert.match(west.recommendation,/ML-KEM/i);
  for (const row of [east,north]) {
    assert.match(row.pqeSupport,/ML-KEM/i);
    assert.equal(row.recommendation,"");
  }
  const [header,...records]=gatewayCsv(report).split("\r\n");
  assert.match(header,/versionReason,pqeSupport,recommendation$/);
  assert.equal(records.length,rows.length);
  for (const row of rows) {
    const record=records.find(line=>line.includes(row.name));
    assert.ok(record?.endsWith('"'+row.pqeSupport+'","'+row.recommendation+'"'),row.name);
  }
});

test("R82.10 and R82.20 share one reference row for VPN and HTTPS Inspection",()=>{
  const rows=gatewayReleases.filter(row=>row.version==="R82.10 and above");
  assert.equal(rows.length,1);
  for (const [release,take] of [["R82.10",24],["R82.20",12]]) {
    assert.deepEqual(gatewayReleases.filter(row=>row.matches(release,take)),rows,release);
  }
  assert.match(rows[0].capability,/ML-KEM/);
  assert.match(rows[0].capability,/X25519MLKEM768/);
});

test("the Take 41 cutoff applies to base R82 releases only",()=>{
  const report=reportWithVersions();
  const member=report.inventory.gateways[0].diagnostics[0];
  for (const [release,take,support,upgrade] of [
    ["R81.20",24,/no native|unsupported|not supported/i,false],
    ["R82.0",39,/Kyber/i,true],
    ["R82.00",40,/Kyber/i,true],
    ["R82",103,/ML-KEM/i,false],
    ["R82.20",12,/ML-KEM/i,false],
    ["R82.30",12,/unknown|unverified/i,false]
  ]) {
    Object.assign(member,{release,take});
    const [row]=gatewayView(report,true).rows;
    assert.match(row.pqeSupport,support,release);
    assert.equal(/upgrade/i.test(row.recommendation),upgrade,release);
  }
});

test("search finds verified takes and upgrade recommendations while keeping clusters together",()=>{
  const report=reportWithVersions();
  const cluster=report.inventory.gateways[0];
  Object.assign(cluster.diagnostics[0],{release:"R82",take:39});
  report.inventory.gateways.push({name:"Standalone",version:"R82.10",
    diagnostics:[{sic:"communicating",release:"R82.10",take:24,value:0}]});
  for (const query of ["upgrade","TAKE 39","Hybrid Kyber"]) {
    const view=gatewayView(report,true,query);
    assert.equal(view.rows.length,3);
    assert.ok(view.rows.every(row=>row.uid===cluster.uid));
    assert.match(view.summary,/1 upgrade recommended/);
  }
  assert.equal(gatewayView(report,true,"Take 99").rows.length,0);
  report.scope.versionCheck=false;
  assert.equal(gatewayView(report,true,"upgrade").rows.length,0);
});

test("unverified versions and stale results after failed SIC cannot trigger upgrades",()=>{
  const report=reportWithVersions();
  const cluster=report.inventory.gateways[0];
  Object.assign(cluster.diagnostics[2],{release:"R82",take:40});
  const [,missing,skipped]=gatewayView(report,true).rows;
  for (const row of [missing,skipped]) {
    assert.doesNotMatch(row.pqeSupport,/Kyber|ML-KEM/i);
    assert.doesNotMatch(row.recommendation,/upgrade/i);
  }
  assert.doesNotMatch(gatewayCsv(report),/upgrade/i);
});

test("version output requires the opt-in, successful SIC and a valid release and take together",()=>{
  for(const [release,take] of [["R82",null],["R82.10",0],["R82.10",10000],["R82","24"],["output text",24],["R82x10",12]]) {
    const report=reportWithVersions();
    Object.assign(report.inventory.gateways[0].diagnostics[0],{release,take});
    const [row]=gatewayView(report,true).rows;
    assert.equal(row.release,"");
    assert.equal(row.take,null);
    assert.match(row.versionReason,/No verified/);
    assert.doesNotMatch(row.recommendation,/upgrade/i);
  }
  for (const option of ["versionCheck","gatewayCheck"]) {
    const report=reportWithVersions();
    Object.assign(report.inventory.gateways[0].diagnostics[1],{release:"R82",take:40,versionReason:""});
    delete report.scope[option];
    assert.doesNotMatch(gatewayCsv(report),/R82\.10|CPshared|installedRelease|jumboHotfixTake|pqeSupport|recommendation/);
    assert.equal(debugExport(report).versionCheck,undefined);
    assert.ok(gatewayView(report,true).rows.every(r=>!("release" in r) && !("take" in r) && !r.recommendation));
  }
});

test("installed release changes count once per cluster and comparison requires matching version scope",()=>{
  const original=reportWithVersions();
  for(const change of [{take:25},{release:"R82.20"},{versionReason:"Release differs from management."}]) {
    const next=structuredClone(original);
    Object.assign(next.inventory.gateways[0].diagnostics[0],change);
    assert.match(compare(next,original).summary,/Gateways · 0 new · 1 changed/);
  }
  const legacy=structuredClone(original);
  delete legacy.scope.versionCheck;
  assert.throws(()=>compare(original,legacy),/scope and settings/);
});

test("the offline gateway-only sample shows simulated versions with no extra management requests",()=>{
  const data=sampleSnapshot({communityUids:[],goal:"readiness",gatewayCheck:true,versionCheck:true});
  const report=reportFor(data,{demo:true,inventory:sampleScope(),version:"v2.2",domain:"",label:"Sample network"});
  assert.equal(report.scope.versionCheck,true);
  assert.deepEqual(report.reads,[]);
  const {rows,summary}=gatewayView(report,true);
  assert.match(summary,/Simulated.*4 of 6 releases and takes verified/);
  const standalone=rows.find(r=>r.uid==="standalone");
  assert.equal(standalone.release,"R82.10");
  assert.equal(standalone.take,24);
  assert.match(gatewayCsv(report),/Standalone-Gateway.*"R82\.10","24"/);
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/Standalone-Gateway|R82\.10/);
});

test("the default offline sample demonstrates one R82 upgrade in the gateway table and CSV",()=>{
  const inventory=sampleScope();
  const data=sampleSnapshot({communityUids:inventory.communities.map(c=>c.uid),goal:"readiness",gatewayCheck:true,versionCheck:true});
  const report=reportFor(data,{demo:true,inventory,version:"v2.2",domain:"",label:"Sample network"});
  assert.deepEqual(report.reads,[]);
  const {rows,summary}=gatewayView(report,true);
  const upgrades=rows.filter(row=>row.recommendation);
  assert.match(summary,/1 upgrade recommended/);
  assert.deepEqual(upgrades.map(r=>[r.name,r.release,r.take]),[["Denver-Branch","R82",39]]);
  const [denver]=upgrades;
  assert.match(denver.pqeSupport,/Hybrid Kyber/i);
  assert.match(denver.recommendation,/upgrade.*Take 41 or higher.*ML-KEM/i);
  const record=gatewayCsv(report).split("\r\n").find(line=>line.includes(denver.name));
  assert.ok(record?.includes(denver.recommendation));
});
