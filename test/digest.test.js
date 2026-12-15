import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {audit} from "../scripts/audit-pqe-commands.mjs";
import {sampleScope,sampleSnapshot} from "../src/workflows/pqe/sample.js";
import {reportFor} from "../src/workflows/pqe/report.js";
import {communityExchanges,debugExport,unknownReasons} from "../public/insights.js";

const html=await readFile(new URL("../public/digest.html",import.meta.url),"utf8");
const md=await readFile(new URL("../PQE-DIGEST.md",import.meta.url),"utf8");

test("the guide contains all five VPN categories and links to real sections",()=>{
  const sections=[...html.matchAll(/<section id="([^"]+)">/g)].map(match=>match[1]);
  assert.deepEqual(sections.filter(slug=>/^[a-z]\d-/.test(slug)).map(slug=>slug.slice(0,2)),["q1","q2","q4","q5","x1"]);
  assert.doesNotMatch(html,/show-access-|show-packages?|hits-settings|\b(?:X2|P[123])\b/);
  for(const [,id] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(sections.includes(id),id);
});

test("the guide includes the VPN configuration and gated diagnostic requests for each version",async()=>{
  const examples=JSON.parse(html.match(/<template id="trace">(.+?)<\/template>/)[1]
    .replaceAll("&lt;","<").replaceAll("&gt;",">").replaceAll("&amp;","&"));
  for(const version of ["v2","v2.1","v2.2"]) {
    const {reads}=await audit(version);
    assert.equal(reads.length,23);
    assert.ok(md.includes("| "+version+" | 11 | "+reads.length+" | 0 |"));
    assert.equal(new Set(reads.map(r=>r.name)).size,11);
    assert.deepEqual(examples[version],reads,"Rebuild the guide for "+version);
    for(const {name} of reads) assert.ok(md.includes("`"+name+"`"),name);
    assert.ok(md.includes("fw ctl get int use_mlkem_over_kyber"));
    assert.ok(reads.filter(r=>r.name==="run-script").every(r=>r.body.script.includes("cpinfo -y all")));
  }
});

test("the documented Suite-B example carries the inactive profile through the report and export",()=>{
  const excerpt=[...md.matchAll(/```json\n([\s\S]*?)\n```/g)].map(match=>JSON.parse(match[1]))
    .find(example=>example["encryption-suite"]==="suite-b-gcm-256");
  assert.ok(excerpt);
  const inventory=sampleScope();
  const snapshot=sampleSnapshot({communityUids:["branches"],goal:"readiness"});
  Object.assign(snapshot.communities[0],excerpt);
  const report=reportFor(snapshot,{inventory,demo:true,domain:"",label:"Sample",version:"v2.2"});
  assert.deepEqual(communityExchanges(report),[{
    name:"Branch Mesh",suite:"Suite-B-GCM-256",method:"IKEv2 only",phase1:"Standard only",
    phase1Note:"ML-KEM-1024 configured but inactive",phase2:"N/A",pfs:"Off"
  }]);
  assert.equal(report.findings.length,6);
  assert.deepEqual(unknownReasons(report),[]);
  assert.deepEqual(debugExport(report).unknown,[]);
  const {findings}=JSON.parse(JSON.stringify(report));
  const first=findings.find(f=>f.check==="Q2" && f.phase==="Phase 1");
  assert.equal(first.status,"finding");
  assert.equal(first.title,"Quantum Safe Key Exchange Disabled");
  assert.equal(first.exchange,"Standard only");
  assert.match(first.evidence,/ML-KEM-1024/);
  assert.match(first.recommendation,/select Quantum Safe Key Exchange/);
  assert.match(first.technicalDetails,/use-multiple-key-exchanges = false/);
  assert.ok(!findings.some(f=>f.check==="Q3"));
});

test("the guide matches the sample readiness totals and Partner-East fallback results",()=>{
  const inventory=sampleScope();
  const connection={inventory,demo:true,gatewayCheck:true,version:"v2.2",domain:"",label:"Sample network"};
  const options={communityUids:inventory.communities.map(c=>c.uid),goal:"readiness",gatewayCheck:true,versionCheck:true};
  const {findings,criteria}=reportFor(sampleSnapshot(options),connection);
  assert.ok(html.includes(criteria.Q4));
  const totals=["finding","unknown","met","na"].map(s=>findings.filter(row=>row.status===s).length);
  assert.ok(md.includes("| "+["All three communities",findings.length,...totals].join(" | ")+" |"));
  assert.doesNotMatch(html,/Migration readiness|Require post-quantum exchange|selected goal/i);
  const partner=reportFor(sampleSnapshot({...options,communityUids:["partners"]}),connection);
  assert.equal(partner.findings.length,6);
  const gatewayOnly=reportFor(sampleSnapshot({...options,communityUids:[]}),connection);
  assert.equal(gatewayOnly.findings.length,0);
  assert.equal(gatewayOnly.inventory.gateways.length,6);
  assert.equal(gatewayOnly.inventory.gateways.filter(g=>!g.externallyManaged).length,5);
  assert.deepEqual(gatewayOnly.inventory.gateways,partner.inventory.gateways);
  const standalone=gatewayOnly.inventory.gateways.find(g=>g.name==="Standalone-Gateway");
  assert.equal(standalone.diagnostics[0].value,0);
  assert.ok(html.includes(standalone.name) && html.includes("Gateway PQE Support Status"));
  const q2=partner.findings.filter(f=>f.check==="Q2");
  assert.equal(q2.length,2);
  assert.ok(q2.every(row=>row.status==="met" && row.exchange==="Standard fallback allowed"));
  assert.equal(partner.inventory.gateways.find(g=>g.uid==="hq").diagnostics[0].value,1);
});
