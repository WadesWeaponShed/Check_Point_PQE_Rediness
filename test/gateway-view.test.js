import test from "node:test";
import assert from "node:assert/strict";
import { sampleScope, sampleSnapshot } from "../src/workflows/pqe/sample.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { gatewayView } from "../public/report-ui.js";
import { debugExport, gatewayReleases } from "../public/insights.js";
import { externalGatewaysByCommunity, gatewayMatches, groupFindings } from "../public/groups.js";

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

test("the sample shows external peers only under Partner-East and retains the full inventory in JSON with diagnostics on or off",()=>{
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
    const full=JSON.parse(JSON.stringify(report));
    assert.deepEqual(full.inventory.gateways.filter(g=>g.externallyManaged),[partner]);
    assert.deepEqual(full.inventory.communities.find(c=>c.uid==="partners").externalGatewayUids,["vendor"]);
    assert.doesNotMatch(JSON.stringify(debugExport(report)),/192\.0\.2\.15|Partner-Gateway/);
    partner.ipAddress="";
    assert.deepEqual(externalGatewaysByCommunity(report).get("partners").rows,[partner]);
    report.inventory.gateways=report.inventory.gateways.filter(g=>g!==partner);
    assert.equal(externalGatewaysByCommunity(report).size,0);
  }
});

test("gateway views ignore legacy IKE flags",()=>{
  for(const enabled of [true,false]) {
    const report=gatewayReport(enabled);
    const expected=gatewayView(report,enabled);
    report.inventory.gateways[0].supportIkeV2=false;
    report.inventory.gateways[1].supportIkeV2=true;
    assert.deepEqual(gatewayView(report,enabled),expected);
    assert.doesNotMatch(JSON.stringify(gatewayView(report,enabled)),/supportIkeV2|ikeWarning|Not reported/);
    assert.equal(gatewayView(report,enabled,"IKEv2").rows.length,0);
  }
});

test("configured versions stay visible without running diagnostics",()=>{
  const report=gatewayReport(false);
  report.inventory.gateways[0].version="R82.30";
  assert.equal(gatewayView(report,false).rows[0].version,"R82.30");
});

test("gateway search narrows the on-screen table and leaves the full export intact",()=>{
  const report=gatewayReport();
  const {summary,rows}=gatewayView(report,true,"  STANDALONE ");
  assert.match(summary,/Showing 1 of 5 gateways/);
  assert.deepEqual(rows.map(r=>r.name),["Standalone-Gateway"]);
  assert.equal(report.inventory.gateways.length,6);
  assert.equal(gatewayView(report,true,"support status").rows.length,5);
});

test("gateway status and search exclude external peers but retain managed gateways with failed SIC",()=>{
  for (const enabled of [true,false]) {
    const report=gatewayReport(enabled);
    const {rows,summary}=gatewayView(report,enabled);
    assert.deepEqual(rows.map(r=>r.uid),report.inventory.gateways.filter(g=>g.uid!=="vendor").map(g=>g.uid));
    assert.ok(rows.some(r=>r.name==="Depot-Edge" && r.output==="Not run"));
    assert.doesNotMatch(summary,/Showing/);
    assert.match(summary,enabled ? /3 of 5 readings verified.*1 not run/ : /5 gateways · Configuration only/);
    for (const query of ["Partner-Gateway","vendor","interoperable-device"]) {
      assert.equal(gatewayMatches(report,{query}),false);
      assert.deepEqual(gatewayView(report,enabled,query).rows,[]);
    }
    assert.ok(report.inventory.gateways.some(g=>g.name==="Partner-Gateway"));
  }
});

test("an external-only inventory shows no managed gateways without suggesting a permission failure",()=>{
  const report=gatewayReport();
  report.inventory.gateways=report.inventory.gateways.filter(g=>g.externallyManaged);
  const {rows,summary,hint}=gatewayView(report,true);
  assert.deepEqual(rows,[]);
  assert.match(summary,/No managed gateways found/);
  assert.match(hint,/externally managed/);
  assert.doesNotMatch(hint,/permissions/);
  assert.ok(report.inventory.gateways.some(g=>g.name==="Partner-Gateway"));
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
  assert.doesNotMatch(JSON.stringify(rows),/private log|"take":99/);
  const redacted=debugExport(report);
  assert.equal(redacted.versionCheck,true);
  assert.doesNotMatch(JSON.stringify(redacted),/R82|West|East|North|24|Branch Cluster|CPshared|private log/);
});

test("only R82 members below Take 41 receive the upgrade recommendation",()=>{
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
    assert.equal(debugExport(report).versionCheck,undefined);
    assert.ok(gatewayView(report,true).rows.every(r=>!("release" in r) && !("take" in r) && !r.recommendation));
  }
});

test("gateway JSON retains only verified member releases and excludes raw diagnostics",()=>{
  const options={communityUids:[],goal:"readiness",gatewayCheck:true,versionCheck:true};
  const snapshot=sampleSnapshot(options);
  const connection={demo:true,inventory:sampleScope(),version:"v2.2",domain:"",label:"Sample network"};
  const cluster=reportWithVersions().inventory.gateways[0];
  snapshot.gateways=[cluster];
  const report=reportFor(snapshot,connection);
  const json=JSON.stringify(report);
  assert.doesNotMatch(json,/private log|"take":99/);
  const [gateway]=JSON.parse(json).inventory.gateways;
  assert.deepEqual(gateway.diagnostics.map(d=>[d.name,d.release,d.take,d.value]),[
    ["West","R82.10",24,null],["East","",null,0],["North","",null,null]
  ]);
  snapshot.options.versionCheck=false;
  const plain=reportFor(snapshot,connection);
  assert.notEqual(report.scopeId,plain.scopeId);
  assert.ok(plain.inventory.gateways[0].diagnostics.every(d=>!("release" in d || "take" in d || "versionReason" in d)));
});

test("the offline gateway-only sample shows simulated versions with no extra management requests",()=>{
  const data=sampleSnapshot({communityUids:[],goal:"readiness",gatewayCheck:true,versionCheck:true});
  const report=reportFor(data,{demo:true,inventory:sampleScope(),version:"v2.2",domain:"",label:"Sample network"});
  assert.equal(report.scope.versionCheck,true);
  assert.deepEqual(report.reads,[]);
  const {rows,summary}=gatewayView(report,true);
  assert.match(summary,/Simulated.*3 of 5 overrides verified.*4 of 5 releases and takes verified.*1 not run/);
  const standalone=rows.find(r=>r.uid==="standalone");
  assert.equal(standalone.release,"R82.10");
  assert.equal(standalone.take,24);
  const [reading]=report.inventory.gateways.find(g=>g.uid==="standalone").diagnostics;
  assert.equal(standalone.release,reading.release);
  assert.equal(standalone.take,reading.take);
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/Standalone-Gateway|R82\.10/);
});

test("the default offline sample demonstrates one R82 upgrade in the gateway table",()=>{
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
});
