import assert from "node:assert/strict";
import test from "node:test";
import {reportFor} from "../src/workflows/pqe/report.js";
import {tracePhase} from "../src/workflows/pqe/debug.js";
import {communityExchanges,communityFields,communityProposals,debugExport,evidenceParts,requestStats,unknownReasons} from "../public/insights.js";
import {asCsv} from "../public/report-ui.js";
import {groupFindings} from "../public/groups.js";

function scenario(suite="vpn a",override=false) {
  const gateways=Array.from({length:11},(_,i)=>({
    uid:"internal-id-"+i,name:"private-gateway-"+i,version:"R82.10",type:"simple-gateway",vpn:true
  }));
  Object.assign(gateways[0],{type:"simple-cluster","cluster-members":[
    {uid:"private-member-a",name:"Member A"},{uid:"private-member-b",name:"Member B"}
  ]});
  const mesh={uid:"internal-mesh",name:"private-mesh",type:"vpn-community-meshed",gateways,
    "encryption-method":"ikev2 only","encryption-suite":suite,
    "granular-encryptions":override?[{"internal-gateway":gateways[0],"external-gateway":gateways[1],"encryption-suite":"vpn b","encryption-method":"ikev2 only"}]:[],
    "encrypted-traffic":{enabled:true},"excluded-services":[],
    "wire-mode":{"allow-uninspected-encrypted-traffic":false,"allow-uninspected-encrypted-routing":false}};
  const empty={...mesh,uid:"internal-empty",name:"private-empty",gateways:[],"encrypted-traffic":{enabled:false}};
  const communities=[mesh,empty];
  const report=reportFor({gateways,communities,profiles:[],warnings:[],
    options:{communityUids:communities.map(c=>c.uid),goal:"readiness",gatewayCheck:true}},
    {domain:"internal-domain",label:"internal-host",version:"v2.2",inventory:{communities,warnings:[]}});
  return report;
}

test("an eleven-gateway mesh and an empty community each separate missing PFS from the preset gap",()=>{
  const report=scenario();
  assert.equal(report.findings.length,10);
  assert.equal(report.findings.filter(f=>f.status==="unknown").length,6);
  assert.equal(report.findings.filter(f=>f.status==="met").length,3);
  assert.equal(report.findings.filter(f=>f.status==="finding").length,1);
  const gaps=unknownReasons(report);
  assert.equal(gaps.length,4);
  assert.equal(gaps.filter(g=>g.checks==="Q5" && g.results===1 && g.cause.includes("PFS")).length,2);
  for(const g of gaps.filter(g=>g.checks!=="Q5")) {
    assert.equal(g.results,2);
    assert.equal(g.checks,"Q2, Q4");
    assert.equal(g.cause,"Community preset VPN A");
  }
  const filtered=groupFindings(report,{query:"private-mesh"});
  const matches=filtered.flatMap(s=>s.objects.flatMap(o=>o.branches.flatMap(b=>b.rows)));
  assert.deepEqual(matches.map(r=>r.check),["Q1","Q2","Q4","Q5","X1"]);
  assert.equal(matches[0].status,"met");
  assert.deepEqual(groupFindings(report,{query:"private-gateway-0"}),[]);
  assert.deepEqual(communityExchanges(report),["private-empty","private-mesh"].map(name=>({
    name,method:"IKEv2 only",suite:"VPN A",phase1:"Unknown",phase2:"Unknown",pfs:"Unknown"
  })));
});

test("community evidence counts overrides but keeps scoring and unknown causes at community scope",()=>{
  for(const [raw,expected] of [[null,"Missing"],["secret-field","Unrecognized"]]) {
    const report=scenario(raw,true);
    const community=report.inventory.communities.find(c=>c.uid==="internal-mesh");
    const empty=report.inventory.communities.find(c=>c.uid==="internal-empty");
    assert.deepEqual(communityFields(community).slice(2),["Mesh members 11",expected,"missing / missing",1]);
    assert.equal(communityFields(empty)[2],"Mesh members 0");
    const gaps=unknownReasons(report).filter(g=>g.checks!=="Q5");
    assert.equal(gaps.length,2);
    for(const gap of gaps) {
      assert.match(gap.cause,new RegExp(expected,"i"));
      assert.equal(gap.checks,"Q2, Q4");
      assert.doesNotMatch(gap.cause,/VPN B/);
    }
    assert.doesNotMatch(JSON.stringify(report),/secret-field/);
  }
});

test("missing Suite-B phase data identifies each affected phase instead of blaming the preset",()=>{
  for(const suite of ["Suite-B-GCM-128","Suite-B-GCM-256"]) {
    const report=scenario(suite,true);
    for(const c of report.inventory.communities) {
      assert.equal(c.evidence.suite,suite);
      assert.equal(c.evidence.overrides,1);
      const gaps=unknownReasons(report).filter(g=>g.communityUid===c.uid && g.checks!=="Q5");
      assert.equal(gaps.length,2);
      for(const phase of ["Phase 1","Phase 2"]) {
        const gap=gaps.find(g=>g.cause.includes(phase));
        assert.equal(gap.checks,"Q2");
        assert.equal(gap.results,1);
        assert.match(gap.next,phase==="Phase 1"?/use-multiple-key-exchanges/:/ike-p2-use-pfs/);
      }
    }
  }
});

test("failed requests, successful but incomplete evidence and computed checks stay separate in the redacted file",()=>{
  const report=scenario();
  const trace=tracePhase("assessment");
  trace.request("show-simple-cluster");
  trace.failure("show-simple-cluster","private-gateway-0",{statusCode:403,response:{message:"secret-response",code:"unknown-secret-token"}});
  trace.request("show-gateways-and-servers");
  trace.issue("show-simple-cluster","private-member-a","missing_member_uid");
  report.reviews={a:{note:"secret-note"}};
  report.debug=trace.snapshot();
  report.debug.requests.unshift({phase:"discovery",name:"show-api-versions",count:1,failed:0});
  assert.deepEqual(requestStats(report),{total:3,commands:3,assessment:2,discovery:1,failed:1,known:true});
  const share=debugExport(report);
  assert.equal(share.issues[0].status,403);
  assert.equal(share.issues[1].status,null);
  assert.equal(share.issues[1].code,"missing_member_uid");
  assert.equal(share.issues[1].name,"show-simple-cluster");
  assert.deepEqual(new Set(share.unknown.map(g=>g.target)),new Set(share.communities.map(c=>c.target)));
  assert.equal(share.vpnScope,"community");
  assert.ok(share.communities.every(c=>c.method==="IKEv2 only"));
  assert.equal(share.results,10);
  assert.doesNotMatch(JSON.stringify(share),/internal-|private-|Member A|secret-|secret-token|pairs/);
});

test("Q2 summaries join phases by community UID even for identical display names",()=>{
  const report=scenario();
  const [a,b]=report.inventory.communities;
  b.evidence.method="IKEv1 only";
  a.evidence.phase2Flags.pfs=true;
  b.evidence.phase2Flags.pfs=false;
  b.evidence.suite="Suite-B-GCM-128";
  const phase=(communityUid,phase,exchange)=>({communityUid,phase,exchange,check:"Q2",subject:"Shared name"});
  report.findings=[
    phase(a.uid,"Phase 2","ML-KEM required"),phase(b.uid,"Phase 1","Standard only"),
    phase(a.uid,"Phase 1","Standard fallback allowed"),phase(b.uid,"Phase 2","N/A")
  ];
  assert.deepEqual(communityExchanges(report),[
    {name:"Shared name",method:"IKEv2 only",suite:"VPN A",phase1:"Standard fallback allowed",phase2:"ML-KEM required",pfs:"On"},
    {name:"Shared name",method:"IKEv1 only",suite:"Suite-B-GCM-128",phase1:"Standard only",phase2:"N/A",pfs:"Off"}
  ]);
});

test("community details emphasize the actual evidence values and leave exported text intact",()=>{
  const q1=scenario().findings.find(row=>row.check==="Q1");
  assert.deepEqual(evidenceParts(q1).filter(part=>part.value),[{value:"IKEv2 Only"}]);
  for(const [check,evidence,values] of [
    ["Q1",q1.technicalDetails,["ikev2 only"]],
    ["Q1","This VPN community is configured to Prefer IKEv2, allow IKEv1.",["Prefer IKEv2, allow IKEv1"]],
    ["Q1","encryption-method = prefer ikev2 but support ikev1. supportIkeV2 = true",["prefer ikev2 but support ikev1","true"]],
    ["Q1","Keep IKEv2 Only enabled.",["IKEv2 Only"]],
    ["Q1","In SmartConsole, open VPN Communities → Select Community → Encryption → Encryption Method and select IKEv2 Only.",
      ["VPN Communities → Select Community → Encryption → Encryption Method","IKEv2 Only"]],
    ["Q1","Community encryption-method is Prefer IKEv2, allow IKEv1. Community supportIkeV2 = true.",["Prefer IKEv2, allow IKEv1","true"]],
    ["Q1","Community encryption-method is missing or unrecognized.",["missing or unrecognized"]],
    ["Q1","Community details could not be read.",[]],
    ["Q2","ML-KEM-1024 is configured but inactive.",["ML-KEM-1024","inactive"]],
    ["Q2","use-standard-proposal = false.",["false"]],
    ["Q4","Phase 1 AES-GCM-256 SHA384 DH 19 (MKE base).",["AES-GCM-256","SHA384","DH 19"]],
    ["Q5","Perfect Forward Secrecy (PFS) is enabled for this VPN community.",["enabled"]],
    ["Q5","Perfect Forward Secrecy (PFS) is disabled for this VPN community.",["disabled"]],
    ["Q5","ike-phase-2.ike-p2-use-pfs = true",["true"]],
    ["Q5","ike-phase-2.ike-p2-use-pfs = false",["false"]],
    ["Q5","ike-phase-2.ike-p2-use-pfs = false.",["false"]],
    ["X1","Implied acceptance is off. Excluded from encryption — DNS. Wire Mode is off.",["off","DNS","off"]],
    ["X1","Accept all encrypted traffic is enabled for satellite gateways only.",["Accept all encrypted traffic","enabled","satellite gateways only"]],
    ["X1","Wire Mode is disabled, keeping VPN traffic subject to stateful firewall inspection.",["Wire Mode is disabled"]],
    ["X1","Services excluded from VPN encryption include NTP, DNS.",["NTP, DNS"]],
    ["X1","encrypted-traffic.enabled = true",["true"]]
  ]) {
    const parts=evidenceParts({check,evidence});
    assert.deepEqual(parts.filter(p=>typeof p!=="string").map(p=>p.value),values);
    assert.equal(parts.map(p=>p.value??p).join(""),evidence);
  }
});

test("Q4 suite recommendations export in one row and searches match the actual suite",()=>{
  const report=scenario("suite-b-gcm-128");
  assert.deepEqual(groupFindings(report,{query:"Suite-B-GCM-256"}),[]);
  const matches=groupFindings(report,{query:"Suite-B-GCM-128"});
  assert.ok(matches[0].objects.every(o=>o.branches.some(b=>b.rows.some(r=>r.check==="Q4"))));
  const rows=asCsv(report).split(/\r?\n/);
  assert.equal(rows.length,report.findings.length+1);
  const q4=rows.filter(line=>line.includes('"Q4"'));
  assert.equal(q4.length,2);
  for (const line of q4) assert.match(line,/Tunnel cryptography meets baseline.*Suite-B-GCM-128.*Suite-B-GCM-256.*Custom DH groups/);
});

test("VPN CSV includes the community method and one row per finding",()=>{
  const report=scenario();
  const [header,...rows]=asCsv(report).split("\r\n");
  assert.match(header,/,vpnScope,/);
  assert.match(header,/,ikeMethod,/);
  assert.doesNotMatch(header,/peer|pair/i);
  assert.equal(rows.length,report.findings.length);
  assert.ok(rows.every(row=>row.includes('"community"') && row.includes('"IKEv2 only"')));
});

test("a direct community flag is shown only when boolean and is independent of gateway values",()=>{
  const report=scenario();
  report.inventory.gateways[0].supportIkeV2=false;
  const c=report.inventory.communities[0];
  for(const flag of [undefined,null,"true",true,false]) {
    c.evidence.supportIkeV2=flag;
    const method=typeof flag==="boolean"?["IKEv2 only","supportIkeV2 = "+flag,flag?"":"community-ike-disabled"]:"IKEv2 only";
    assert.deepEqual(communityProposals(c)[0][1],method);
    assert.deepEqual(communityExchanges(report).find(item=>item.name===c.name).method,method);
    const exported=debugExport(report).communities[0];
    if (typeof flag==="boolean") assert.equal(exported.supportIkeV2,flag);
    else assert.ok(!Object.hasOwn(exported,"supportIkeV2"));
  }
});
