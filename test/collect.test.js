import test from "node:test";
import assert from "node:assert/strict";
import { collect, discover } from "../src/workflows/pqe/collect.js";
import { assessQuantum, communityEvidence } from "../src/workflows/pqe/quantum.js";
import { reportFor } from "../src/workflows/pqe/report.js";
import { communityExchanges, communityProposals, debugExport } from "../public/insights.js";
import { groupFindings } from "../public/groups.js";

const secret = "sentinel-for-private-api-material";
const deny = () => { throw Object.assign(new Error(secret), { statusCode: 403, response: { sid: secret } }); };
const options = { communityUids: ["star"], goal: "readiness" };
const peer = (uid, type) => ({ uid, name: uid, type });
const withIke = (gateway, ...flags) => ({...gateway,"vpn-settings":{
  certificates:flags.map(supportIkeV2=>({private:secret,o:{uid:gateway.uid,supportIkeV2,private:secret}}))
}});
const star = peer("star", "vpn-community-star");
const mesh = peer("mesh", "vpn-community-meshed");
const hub = peer("hub", "simple-gateway");
const outside = peer("outside", "interoperable-device");
const cluster = peer("cluster", "simple-cluster");
const profile = {
  uid: "profile", name: "Hybrid", "key-exchange-methods": ["group-19"],
  "additional-key-exchange-1-methods": ["ML-KEM-768"]
};
const activeProposal = {
  "use-multiple-key-exchanges":true, "use-standard-proposal":false,
  "multiple-key-exchanges":{uid:profile.uid}
};
const reads = [
  "show-vpn-communities-star", "show-vpn-communities-meshed",
  "show-vpn-community-star", "show-vpn-community-meshed", "show-multiple-key-exchanges",
  "show-gateways-and-servers", "show-interoperable-devices"
];

function mock(overrides = {}) {
  const calls = [];
  const handlers = {
    "show-vpn-communities-star": [{ ...star, "shared-secrets": [secret] }],
    "show-vpn-communities-meshed": [{ ...mesh, comments: secret }],
    "show-vpn-community-star": {
      ...star, "shared-secrets": [{ key: secret }], "center-gateways": [hub],
      "satellite-gateways": [{ ...outside, "vpn-settings": { password: secret } }],
      "encryption-suite":"custom", "encryption-method":"ikev2 only",
      "ike-phase-1": activeProposal,
      "ike-phase-2": { ...activeProposal, "ike-p2-use-pfs":true },
      "encrypted-traffic": { enabled: true, "community-members": "satellite gateways only" },
      "excluded-services": [peer("https", "service-tcp")],
      "wire-mode": { "allow-uninspected-encrypted-routing": false }
    },
    "show-vpn-community-meshed": { ...mesh, gateways: [hub.uid, cluster.uid] },
    "show-gateways-and-servers": [
      { ...hub, version: "R82.10", "network-security-blades": { "site-to-site-vpn": true, firewall: secret } },
      cluster, { ...peer("node", "cluster-member"), version: "R82.20" },
      peer(secret, "host"), peer("management", "management-server")
    ],
    "show-interoperable-devices": [],
    "show-simple-cluster": { ...cluster, "cluster-members": [{ uid: "node", name: "node", "trust-details": secret }] },
    "show-multiple-key-exchanges": { ...profile, comments: secret },
    ...overrides
  };
  const invoke = method => async (id, command, body, context, version) => {
    calls.push({ method, id, command, body, context, version });
    if (!Object.hasOwn(handlers, command)) throw new Error("Unexpected read");
    const reply = handlers[command];
    return typeof reply === "function" ? reply(body, context) : structuredClone(reply);
  };
  const issues = [];
  return { calls, issues, issue: (name, target, code) => issues.push({name,target,code}),
    list: invoke("list"), command: invoke("command") };
}

test("discovery returns only star and mesh identities and isolates unavailable inventories", async () => {
  const api = mock();
  assert.deepEqual(await discover(api, "s", "v2.1"), { communities: [star, mesh], warnings: [] });
  assert.deepEqual(api.calls.map(c => c.command), reads.slice(0, 2));
  assert.ok(api.calls.every(c => c.method === "list" && c.body["details-level"] === "standard"));
  const denied = mock({ "show-vpn-communities-star": deny });
  const result = await discover(denied, "s", "v2.1");
  assert.deepEqual(result.communities, [mesh]);
  assert.match(result.warnings.join(" "), /star/);
  assert.ok(!JSON.stringify(result).includes(secret));
});

test("seven configuration reads cover star, mesh, profile and full inventory regardless of blade metadata", async () => {
  for (const version of ["v2", "v2.1", "v2.2"]) {
    const api = mock({"show-gateways-and-servers":[
      {...hub, version:"R82.10"}, cluster, {...peer("node","cluster-member"), version:"R82.20"}
    ]});
    const chosen = { communityUids: ["star", "mesh"], goal: "required" };
    const result = await collect(api, "s", version, chosen);
    assert.deepEqual(Object.keys(result).sort(), ["communities", "gateways", "options", "profiles", "warnings"]);
    assert.deepEqual(result.options, chosen);
    assert.deepEqual(api.calls.map(c => c.command).sort(), [...reads].sort());
    assert.ok(api.calls.every(c => c.context === "primary" && c.version === version && c.id === "s"));
    assert.ok(api.calls.slice(2).every(c => c.body["details-level"] === "full"));
    assert.deepEqual(result.gateways.map(g => g.uid), ["hub", "cluster", "outside"]);
    assert.ok(result.gateways.every(g=>!("diagnostics" in g)));
    assert.equal(api.calls.find(c=>c.command==="show-gateways-and-servers").method,"list");
    assert.equal(api.calls.find(c=>c.command==="show-interoperable-devices").method,"list");
    assert.ok(!JSON.stringify(result).includes(secret));
    if (version === "v2") assert.match(result.warnings.join(" "), /API v2 lacks/);
    else assert.deepEqual(result.warnings, []);
  }
});

test("one selected community keeps all inventory gateways and its typed external references", async () => {
  const api = mock();
  const inventory = await discover(api, "s", "v2.2");
  const progress = [];
  const result = await collect(api, "s", "v2.2", { ...options, communityUids: ["star", "star"] }, msg => progress.push(msg), inventory);
  assert.deepEqual(result.options, options);
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.gateways.map(g => g.uid), ["hub", "cluster", "outside"]);
  assert.equal(result.gateways[0].version, "R82.10");
  assert.equal(communityEvidence(result.communities[0]).satellites,1);
  assert.deepEqual(result.profiles.map(p => p.uid), ["profile"]);
  assert.equal(result.communities[0]["encrypted-traffic"].enabled, true);
  assert.equal(result.communities[0]["excluded-services"][0].name, "https");
  assert.equal(result.communities[0]["wire-mode"]["allow-uninspected-encrypted-routing"], false);
  assert.deepEqual(api.calls.filter(c => c.method === "command").map(c => c.body.uid), ["star", "profile"]);
  assert.ok(progress.length > 0);
  assert.ok(!JSON.stringify({ result, inventory, progress }).includes(secret));
});

test("one interoperable inventory read resolves a shared external peer by UID with diagnostics on or off", async()=>{
  const inventory={communities:[star,mesh],warnings:[]};
  const partner={uid:"partner-id",name:"sample-partner",type:"interoperable-device",
    domain:{name:secret},icon:"NetworkObjects/gateway",color:"black"};
  for (const gatewayCheck of [false,true]) {
    const api=mock({
      "show-vpn-community-star":{...star,"center-gateways":[hub],"satellite-gateways":[partner]},
      "show-vpn-community-meshed":{...mesh,gateways:[hub.uid,partner.uid,partner.uid]},
      "show-gateways-and-servers":[{...hub,"ipv4-address":"192.0.2.100"},partner],
      "show-interoperable-devices":[
        {...partner,uid:"other-id","ip-address":"192.0.2.99"},
        {...partner,"ipv4-address":"192.0.2.12","ipv6-address":"2001:db8::12",
          interfaces:[{"ipv4-address":"192.0.2.55"}],"vpn-settings":{password:secret},comments:secret}
      ]
    });
    const targets=[];
    api.checkGateway=async ({uid,name})=>{
      targets.push(uid);
      return {name,sic:"communicating",value:0,reason:""};
    };
    const data=await collect(api,"s","v2.2",{...options,communityUids:[star.uid,mesh.uid],gatewayCheck},undefined,inventory);
    const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
    const external=report.inventory.gateways.filter(g=>g.externallyManaged);
    assert.equal(api.calls.filter(c=>c.command==="show-interoperable-devices").length,1);
    assert.deepEqual(targets,gatewayCheck?[hub.uid]:[]);
    assert.equal(report.inventory.communities.length,2);
    for (const community of report.inventory.communities) {
      assert.deepEqual(community.externalGatewayUids,[partner.uid]);
    }
    assert.equal(external.length,2);
    assert.equal(external.find(g=>g.uid===partner.uid).ipAddress,"192.0.2.12, 2001:db8::12");
    assert.equal(external.find(g=>g.uid==="other-id").ipAddress,"192.0.2.99");
    assert.ok(external.every(g=>g.name==="sample-partner"));
    assert.equal(report.inventory.gateways.find(g=>g.uid===hub.uid).ipAddress,undefined);
    assert.doesNotMatch(JSON.stringify([data,report]),/sentinel-for-private-api-material|192\.0\.2\.55/);
    assert.doesNotMatch(JSON.stringify(debugExport(report)),/sample-partner|partner-id|192\.0\.2\.|2001:db8/);
  }
});

test("external membership is limited to confirmed peers of each readable, selected community",async()=>{
  const denied=peer("denied",star.type), unselected=peer("unselected",star.type);
  const center=peer("center",outside.type), unrelated=peer("unrelated",outside.type);
  const inventory={communities:[star,mesh,denied,unselected],warnings:[]};
  const api=mock({
    "show-vpn-community-star":({uid})=>{
      if (uid===denied.uid) return deny();
      if (uid===unselected.uid) return {...unselected,"satellite-gateways":[unrelated]};
      return {...star,"center-gateways":[center],"satellite-gateways":[{uid:outside.uid},center.uid]};
    },
    "show-vpn-community-meshed":{...mesh,gateways:[hub,"unknown-uid",{name:outside.name}]},
    "show-gateways-and-servers":[hub],
    "show-interoperable-devices":[outside,unrelated]
  });
  const data=await collect(api,"s","v2.2",{...options,communityUids:[star.uid,mesh.uid,denied.uid]},undefined,inventory);
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  const communities=new Map(report.inventory.communities.map(c=>[c.uid,c]));
  assert.deepEqual(communities.get(star.uid).externalGatewayUids?.toSorted(),[center.uid,outside.uid]);
  assert.equal(communities.get(mesh.uid).read,true);
  assert.equal(communities.get(denied.uid).read,false);
  for (const c of [mesh,denied]) assert.ok(!Object.hasOwn(communities.get(c.uid),"externalGatewayUids"));
  assert.ok(!communities.has(unselected.uid));
  assert.ok(!api.calls.some(c=>c.body.uid===unselected.uid));
});

test("gateway-only inventory separates third-party types from Check Point objects, servers and untyped references",async()=>{
  const inventory={communities:[],warnings:[]};
  const api=mock({"show-gateways-and-servers":[
    hub,cluster,peer("node","cluster-member"),peer("member","CpmiClusterMember"),
    peer("legacy","legacy-virtual-system"),peer("vsx","vsx-cluster"),peer("branch","lsm-gateway"),
    peer("cp","CpmiGatewayCkp"),peer("managed","CpmiGatewayCluster"),peer("cloud","cloudguard-gateway"),
    peer("management","management-server"),peer("voip","voip-domain-h323-gateway"),
    {...peer("untagged",""),icon:"NetworkObjects/gateway"},
    {...peer("partner","vendor-device"),icon:"NetworkObjects/gateway","ipv4-address":"192.0.2.120"},
    peer("other","third-party-gateway"),peer("external","CpmiGatewayPlain"),outside
  ]});
  const data=await collect(api,"s","v2.2",{...options,communityUids:[]},undefined,inventory);
  const {gateways}=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""}).inventory;
  assert.deepEqual(gateways.filter(g=>g.externallyManaged).map(g=>g.uid).sort(),["external","other","outside","partner"]);
  assert.equal(gateways.find(g=>g.uid==="partner").ipAddress,"192.0.2.120");
  assert.ok(!gateways.some(g=>["node","member","management","voip"].includes(g.uid)));
});

test("interoperable UIDs never authorize diagnostics even when a managed gateway or cluster member shares the UID",async()=>{
  const api=mock({"show-interoperable-devices":[peer("hub","interoperable-device"),peer("node","interoperable-device")]});
  api.checkGateway=()=>assert.fail("Conflicting UIDs must not be checked");
  const inventory={communities:[],warnings:[]};
  const data=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true},undefined,inventory);
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  assert.deepEqual(report.inventory.gateways.filter(g=>g.externallyManaged).map(g=>g.uid).sort(),["hub","node"]);
  assert.ok(report.inventory.gateways.every(g=>g.diagnostics.length && g.diagnostics.every(d=>d.sic==="skipped")));
  assert.match(report.warnings.join(" "),/Conflicting management information/);
});

test("denied interoperable inventory keeps typed external peers and distinguishes missing addresses",async()=>{
  const inventory={communities:[mesh],warnings:[]};
  const candidates=[
    {...outside,"ipv4-address":"invalid",interfaces:[{"ipv4-address":"192.0.2.88"}]},
    {...peer("vendor","third-party-gateway"),"ipv4-address":"192.0.2.20"},
    {...peer("remote","simple-gateway"),"externally-managed":true,"ipv6-address":"2001:db8::13"}
  ];
  const api=mock({
    "show-vpn-community-meshed":{...mesh,gateways:[...candidates,hub,cluster,peer("node","cluster-member"),
      peer("vsx","CpmiVsxNetobj"),peer("vs","virtual-system"),peer("virtual","CpmiVsNetobj"),"unknown-uid"]},
    "show-gateways-and-servers":[peer("vsx","CpmiVsxNetobj"),candidates[2],peer("node","cluster-member")],
    "show-interoperable-devices":deny
  });
  api.checkGateway=()=>assert.fail("Community-only identities and external gateways cannot authorize diagnostics");
  const data=await collect(api,"s","v2.2",{...options,communityUids:[mesh.uid],gatewayCheck:true},undefined,inventory);
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  const external=report.inventory.gateways.filter(g=>g.externallyManaged);
  assert.deepEqual(external.map(g=>g.uid).sort(),["outside","remote","vendor"]);
  assert.deepEqual(report.inventory.communities[0].externalGatewayUids?.toSorted(),["outside","remote","vendor"]);
  assert.equal(external.find(g=>g.uid==="outside").ipAddress,"");
  assert.equal(external.find(g=>g.uid==="vendor").ipAddress,"192.0.2.20");
  assert.equal(external.find(g=>g.uid==="remote").ipAddress,"2001:db8::13");
  assert.ok(external.every(g=>g.diagnostics[0].sic==="skipped"));
  assert.match(report.warnings.join(" "),/external|interoperable/i);
  assert.doesNotMatch(JSON.stringify([data,report]),/sentinel-for-private-api-material|192\.0\.2\.88/);
});

test("Suite-B reports standard-only Phase 1 and disabled PFS without looking up inactive profiles",async()=>{
  const api=mock({"show-vpn-community-star":{...star,"encryption-suite":"suite-b-gcm-256",
    "encryption-method":"ikev2 only","ike-phase-1":{"use-multiple-key-exchanges":false,
      "use-standard-proposal":true,"multiple-key-exchanges":{uid:"unused-profile",comments:secret,
        "key-exchange-methods":["group-15"],"additional-key-exchange-1-methods":["ml-kem-1024"]}},
    "ike-phase-2":{...activeProposal,"ike-p2-use-pfs":false}}});
  const data=await collect(api,"s","v2.2",options);
  assert.deepEqual(api.calls.map(c=>c.command),[
    "show-vpn-communities-star","show-vpn-communities-meshed","show-vpn-community-star","show-gateways-and-servers","show-interoperable-devices"
  ]);
  const evidence=communityEvidence(data.communities[0]);
  assert.equal(evidence.phase1Flags.multiple,false);
  assert.deepEqual(evidence.phase1Flags.inactiveMethods,["ML-KEM-1024"]);
  assert.deepEqual(communityProposals({evidence})[0][3],["Off","ML-KEM-1024 configured but inactive"]);
  assert.equal(evidence.phase2Flags.pfs,false);
  const rows=assessQuantum(data);
  assert.equal(rows.find(f=>f.check==="Q1").status,"met");
  const first=rows.find(f=>f.check==="Q2" && f.phase==="Phase 1");
  assert.match(first.evidence,/ML-KEM-1024/i);
  assert.match(first.technicalDetails,/additional-key-exchange-1-methods = ml-kem-1024/i);
  assert.equal(first.exchange,"Standard only");
  const second=rows.find(f=>f.check==="Q2" && f.phase==="Phase 2");
  assert.equal(second.exchange,"N/A");
  assert.equal(second.title,"Phase 2 Key Exchange Depends on Phase 1");
  assert.match(second.technicalDetails,/use-multiple-key-exchanges = true/);
  assert.equal(rows.find(f=>f.check==="Q4").status,"met");
  assert.equal(rows.find(f=>f.check==="Q5").status,"finding");
  assert.ok(!JSON.stringify([data,rows]).includes(secret));
});

test("two inactive phases each have one searchable and exportable Standard only result",async()=>{
  const phase={"use-standard-proposal":true,"use-multiple-key-exchanges":false,
    "multiple-key-exchanges":{...profile,"additional-key-exchange-1-methods":["ml-kem-1024"]}};
  const api=mock({"show-vpn-community-star":{...star,"encryption-suite":"suite-b-gcm-256",
    "encryption-method":"ikev2 only","ike-phase-1":phase,"ike-phase-2":{...phase,"ike-p2-use-pfs":true}}});
  const inventory=await discover(api,"s","v2.2");
  const data=await collect(api,"s","v2.2",options,undefined,inventory);
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  const [summary]=communityExchanges(report);
  assert.deepEqual([summary.phase1,summary.phase2],["Standard only","Standard only"]);
  const [section]=groupFindings(report,{query:"Standard only"});
  const rows=section.objects.flatMap(o=>o.branches.flatMap(b=>b.rows));
  assert.deepEqual(rows.map(r=>r.phase),["Phase 1","Phase 2"]);
  assert.ok(rows.every(r=>r.check==="Q2" && r.title==="Quantum Safe Key Exchange Disabled" && r.status==="finding"));
  const [details]=groupFindings(report,{query:"additional-key-exchange-1-methods"});
  assert.deepEqual(details.objects.flatMap(o=>o.branches.flatMap(b=>b.rows)),rows);
  const exported=JSON.parse(JSON.stringify(report)).findings.filter(row=>row.exchange==="Standard only");
  assert.deepEqual(exported,rows);
  for(const row of exported) {
    assert.match(row.evidence,/ML-KEM-1024/);
    assert.match(row.technicalDetails,/additional-key-exchange-1-methods = ml-kem-1024/i);
  }
});

test("MKE reads require explicit enablement and Phase 2 also requires PFS",async()=>{
  for(const suite of ["custom","suite-b-gcm-128","suite-b-gcm-256"]) {
    for(const flag of [undefined,null,"true",1,false]) {
      const api=mock({"show-vpn-community-star":{...star,"encryption-suite":suite,
        "ike-phase-1":{...activeProposal,"use-standard-proposal":true,"use-multiple-key-exchanges":flag},
        "ike-phase-2":{...activeProposal,"ike-p2-use-pfs":flag}}});
      const data=await collect(api,"s","v2.2",options);
      assert.equal(api.calls.filter(c=>c.command==="show-multiple-key-exchanges").length,0);
      const results=assessQuantum(data).filter(f=>f.check==="Q2");
      assert.equal(results.length,2);
      const expected=flag===false ? ["finding","na"] : ["unknown","unknown"];
      assert.deepEqual(results.map(f=>f.status).sort(),expected);
    }
  }
});

test("Suite-B reuses complete embedded MKE profiles and resolves shared selectors only once",async()=>{
  for(const suite of ["suite-b-gcm-128","suite-b-gcm-256"]) {
    for(const selector of [{uid:profile.uid},{name:profile.name},profile]) {
      const phase={...activeProposal,"multiple-key-exchanges":selector};
      const api=mock({"show-vpn-community-meshed":{...mesh,"encryption-suite":suite,
        "encryption-method":"ikev2 only","ike-phase-1":phase,
        "ike-phase-2":{...phase,"ike-p2-use-pfs":true,"use-standard-proposal":true}}});
      const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]});
      const requests=api.calls.filter(c=>c.command==="show-multiple-key-exchanges");
      assert.deepEqual(requests.map(c=>c.body),selector===profile?[]:[{...selector,"details-level":"full"}]);
      assert.deepEqual(data.profiles.map(p=>p.uid),[profile.uid]);
      const rows=assessQuantum(data);
      const first=rows.find(f=>f.check==="Q2" && f.phase==="Phase 1");
      assert.equal(first.exchange,"ML-KEM required");
      assert.match(first.evidence,/ML-KEM-768/);
      assert.doesNotMatch(first.evidence,/Suite-B|Hybrid|DH 19|slot 1/i);
      assert.ok(first.technicalDetails.toLowerCase().startsWith(suite));
      assert.match(first.technicalDetails,/Hybrid uses DH 19 and slot 1 \(ML-KEM-768\).*Standard proposal disabled/);
      assert.equal(rows.find(f=>f.check==="Q2" && f.phase==="Phase 2").exchange,"Standard fallback allowed");
      assert.deepEqual(data.warnings,[]);
      assert.ok(!JSON.stringify(data).includes(secret));
    }
  }
});

test("granular settings are counted and flagged once, with no extra profile reads or retained overrides",async()=>{
  const granular = { "internal-gateway":hub, "external-gateway":outside,
    "ike-phase-1":{"multiple-key-exchanges":{uid:"granular-only"}},
    "ike-phase-2":{"multiple-key-exchanges":{...profile,uid:"embedded-override",name:secret}} };
  const api=mock({"show-vpn-community-star":{...star,"center-gateways":[hub],"satellite-gateways":[outside],
    "encryption-suite":"custom","encryption-method":"ikev2 only",
    "ike-phase-1":activeProposal,
    "granular-encryptions":[granular,{...granular,"internal-gateway":"Any"}]}});
  const data=await collect(api,"s","v2.2",options);
  assert.deepEqual(api.calls.filter(c=>c.command==="show-multiple-key-exchanges").map(c=>c.body.uid),["profile"]);
  assert.deepEqual(data.profiles.map(p=>p.uid),["profile"]);
  assert.equal(communityEvidence(data.communities[0]).overrides,2);
  assert.ok(!("granular-encryptions" in data.communities[0]));
  assert.equal(data.warnings.filter(w=>/granular|override/i.test(w)).length,1);
  assert.doesNotMatch(JSON.stringify(data),/embedded-override|granular-only|sentinel-for-private-api-material/);
});

test("absent, empty and malformed exception lists preserve distinct coverage evidence",async()=>{
  for (const [value,count,warn] of [[undefined,null,false],[[],0,false],[{uid:secret},null,true]]) {
    const api=mock({"show-vpn-community-meshed":{...mesh,"granular-encryptions":value}});
    const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]});
    assert.equal(communityEvidence(data.communities[0]).overrides,count);
    assert.equal(data.warnings.some(w=>/granular|override/i.test(w)),warn);
    assert.ok(!JSON.stringify(data).includes(secret));
  }
});

test("without diagnostics community membership retains only counts and distinguishes zero from unavailable",async()=>{
  for (const [gateways,count] of [[undefined,null],[[],0],[{name:secret},null],[[{uid:secret},{uid:secret}],2]]) {
    const api=mock({"show-vpn-community-meshed":{...mesh,gateways}});
    const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]});
    assert.equal(communityEvidence(data.communities[0]).members,count);
    assert.ok(!JSON.stringify(data).includes(secret));
    assert.deepEqual(data.gateways.map(g=>g.uid),["hub","cluster"]);
  }
});

test("community overrides reuse diagnostics by UID across star and mesh without changing proposals or targets",async()=>{
  const inventory={communities:[star,mesh],warnings:[]};
  const connection={inventory,label:"lab",version:"v2.2",domain:""};
  const chosen={...options,communityUids:["star","mesh"]};
  const branch={uid:"branch",name:"Branch gateway",type:"simple-gateway"};
  const parent={...cluster,name:"Branch cluster"};
  const api=mock({
    "show-vpn-community-star":{...star,"center-gateways":[withIke(hub,true),hub.uid],
      "satellite-gateways":[branch.uid],"encryption-suite":"custom",
      "ike-phase-1":{"use-multiple-key-exchanges":false,"use-standard-proposal":true}},
    "show-vpn-community-meshed":{...mesh,gateways:[hub.uid,{uid:parent.uid,comments:secret},parent.uid]},
    "show-gateways-and-servers":[hub,branch,parent,peer("unrelated","simple-gateway")],
    "show-simple-cluster":{...parent,"cluster-members":[
      {uid:"a",name:"First node"},{uid:"b",name:"Second node"}]}
  });
  const checked=[];
  api.checkGateway=async ({uid,name})=>{
    checked.push(uid);
    return {name,sic:"communicating",value:uid==="a"?0:1,reason:""};
  };
  const run=gatewayCheck=>collect(api,"s","v2.2",{...chosen,gatewayCheck},undefined,inventory);
  const snapshot=await run(true);
  const report=reportFor(snapshot,connection);
  assert.deepEqual(checked.sort(),["a","b","branch","hub","unrelated"]);
  assert.deepEqual(api.calls.map(c=>c.command).sort(),[
    "show-gateways-and-servers","show-interoperable-devices","show-simple-cluster","show-vpn-community-meshed","show-vpn-community-star"
  ]);
  for (const {uid,mlKemOverrides} of report.inventory.communities) {
    assert.equal(mlKemOverrides.incomplete,false);
    assert.equal(mlKemOverrides.members.length,2);
    assert.deepEqual(new Set(mlKemOverrides.members),new Set([
      {name:hub.name,cluster:""},
      uid===star.uid ? {name:branch.name,cluster:""} : {name:"Second node",cluster:parent.name}
    ]));
  }
  assert.ok(!JSON.stringify([snapshot,report]).includes(secret));
  assert.doesNotMatch(JSON.stringify(debugExport(report)),/Branch gateway|Second node|Branch cluster|mlKemOverrides/);
  const disabled=reportFor(await run(false),connection);
  assert.ok(disabled.inventory.communities.every(c=>!("mlKemOverrides" in c)));
  assert.deepEqual(report.findings,disabled.findings);
});

test("empty, missing and unread community lists never inherit a domain-wide override",async()=>{
  const inventory={communities:[mesh],warnings:[]};
  const connection={inventory,label:"lab",version:"v2.2",domain:""};
  for (const [detail,expected] of [
    [{...mesh,gateways:[]},{members:[],incomplete:false}],
    [mesh,{members:[],incomplete:true}],
    [deny,undefined]
  ]) {
    const api=mock({"show-vpn-community-meshed":detail,"show-gateways-and-servers":[hub]});
    api.checkGateway=async ({name})=>({name,sic:"communicating",value:1,reason:""});
    const data=await collect(api,"s","v2.2",{...options,communityUids:[mesh.uid],gatewayCheck:true},undefined,inventory);
    const report=reportFor(data,connection);
    assert.equal(report.inventory.gateways[0].diagnostics[0].value,1);
    assert.deepEqual(report.inventory.communities[0].mlKemOverrides,expected);
  }
});

test("only verified overrides appear and incomplete coverage stays distinct from a verified zero",async()=>{
  const inventory={communities:[star],warnings:[]};
  const connection={inventory,label:"lab",version:"v2.2",domain:""};
  const remote=peer("remote","simple-gateway");
  const confirmed={name:hub.name,cluster:""};
  for (const [refs,sic,value,incomplete] of [
    [[], "communicating",1,false],
    [[remote],"communicating",0,false],
    [[remote],"communicating",null,true],
    [[remote],"communicating","1",true],
    [[remote],"not communicating",1,true],
    [[outside],"skipped",1,true],
    [[{name:remote.name}],"communicating",1,true],
    [[{uid:secret,name:remote.name}],"communicating",1,true],
    [undefined,"communicating",1,true]
  ]) {
    const api=mock({
      "show-vpn-community-star":{...star,"center-gateways":[hub],"satellite-gateways":refs},
      "show-gateways-and-servers":[hub,remote,outside]
    });
    api.checkGateway=async ({name})=>name===hub.name
      ? {name,sic:"communicating",value:1,reason:""} : {name,sic,value,reason:""};
    const data=await collect(api,"s","v2.2",{...options,gatewayCheck:true},undefined,inventory);
    assert.ok(!JSON.stringify(data).includes(secret));
    const result=reportFor(data,connection).inventory.communities[0];
    assert.deepEqual(result.mlKemOverrides,{members:[confirmed],incomplete});
  }
});

test("custom community DH 19 and PFS DH 20 pass even when the embedded exchange profile uses DH 15",async()=>{
  const phase={...activeProposal,"multiple-key-exchanges":{...profile,"key-exchange-methods":["group-15"],
    "additional-key-exchange-1-methods":["ml-kem-1024"]}};
  const detail={...mesh,gateways:[hub],"encryption-method":"ikev2 only","encryption-suite":"custom",
    "ike-phase-1":{...phase,"encryption-algorithm":"aes-gcm-128","diffie-hellman-group":"group-19"},
    "ike-phase-2":{...phase,"encryption-algorithm":"aes-gcm-256","ike-p2-use-pfs":true,"ike-p2-pfs-dh-grp":"group-20"}};
  const inventory={communities:[mesh],warnings:[]};
  const api=mock({"show-vpn-community-meshed":detail});
  const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]},undefined,inventory);
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  const q4=report.findings.find(f=>f.check==="Q4");
  assert.equal(q4.status,"met");
  assert.match(q4.evidence,/Phase 1 AES-GCM-128 DH 19.*Phase 2 AES-GCM-256 DH 20/);
  assert.doesNotMatch(q4.evidence,/DH 15|MKE/);
  const proposals=report.findings.filter(f=>f.check==="Q2");
  assert.equal(proposals.length,2);
  for (const row of proposals) {
    assert.equal(row.exchange,"ML-KEM required");
    assert.match(row.technicalDetails,/Hybrid uses slot 1 \(ml-kem-1024\)/);
    assert.doesNotMatch(JSON.stringify(row),/DH 15|group[- ]15/i);
  }
  assert.ok(!api.calls.some(c=>c.command==="show-multiple-key-exchanges"));
});

test("MyIntranet scores a one-member custom mesh once using the full community and embedded profile",async()=>{
  const inline={...profile,"key-exchange-methods":["group-15"],"additional-key-exchange-1-methods":["ml-kem-1024"]};
  const phase={"encryption-algorithm":"aes-gcm-128","data-integrity":"sha384","use-standard-proposal":true,
    "use-multiple-key-exchanges":true,"multiple-key-exchanges":inline};
  const detail={...mesh,name:"MyIntranet",gateways:[withIke(hub,true)],"encryption-method":"ikev2 only","encryption-suite":"custom",
    "ike-phase-1":{...phase,"diffie-hellman-group":"group-15","ike-p1-rekey-time":1440},
    "ike-phase-2":{...phase,"ike-p2-use-pfs":true,"ike-p2-pfs-dh-grp":"group-15","ike-p2-rekey-time":3600}};
  const inventory={communities:[{...mesh,name:"MyIntranet"}],warnings:[]};
  const api=mock({"show-vpn-community-meshed":detail,"show-gateways-and-servers":[{...hub,version:"R82.10",vpn:true}]});
  const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]},undefined,inventory);
  assert.deepEqual(api.calls.map(c=>c.command),["show-vpn-community-meshed","show-gateways-and-servers","show-interoperable-devices"]);
  assert.deepEqual(api.calls[0].body,{uid:"mesh","details-level":"full"});
  assert.equal(data.profiles.length,1);
  assert.ok(!("supportIkeV2" in data.gateways[0]));
  const report=reportFor(data,{inventory,label:"lab",version:"v2.2",domain:""});
  const byCheck=check=>report.findings.filter(f=>f.check===check);
  assert.equal(report.findings.length,6);
  assert.ok(report.findings.every(f=>f.subject==="MyIntranet" && !("peer" in f)));
  assert.deepEqual(report.warnings,[]);
  assert.equal(byCheck("Q1").length,1);
  assert.equal(byCheck("Q1")[0].status,"met");
  assert.match(byCheck("Q1")[0].evidence,/IKEv2 only/i);
  assert.equal(byCheck("Q2").length,2);
  for(const f of byCheck("Q2")) {
    assert.equal(f.title,"ML-KEM optional: Standard Fallback Allowed");
    assert.match(f.evidence,/^Quantum Safe Key Exchange is enabled using ML-KEM-1024\. However, this VPN community still allows connections without post-quantum protection as fallback\./);
    assert.match(f.evidence,/sending a PQC proposal and a standard proposal/);
    assert.match(f.evidence,/continues the negotiation using the standard proposal\./);
    assert.doesNotMatch(f.evidence,/use-multiple-key-exchanges|Hybrid|DH 15|slot 1/);
    assert.match(f.technicalDetails,/use-multiple-key-exchanges = true.*Hybrid uses slot 1 \(ml-kem-1024\).*Standard proposal enabled/);
    assert.equal(f.exchange,"Standard fallback allowed");
    assert.equal(f.status,"met");
  }
  assert.equal(byCheck("Q3").length,0);
  const [q4]=byCheck("Q4");
  assert.equal(q4.status,"finding");
  assert.match(q4.evidence,/Diffie-Hellman Group 15 for Phase 1 and Diffie-Hellman Group 15 for Phase 2/);
  assert.doesNotMatch(q4.evidence,/AES-GCM-128|ike-p[12]-rekey-time/);
  assert.match(q4.technicalDetails,/Phase 1.*AES-GCM-128.*15.*1440.*Phase 2.*AES-GCM-128.*15.*3600/s);
  assert.match(q4.recommendation,/\b19\b/);
  assert.equal(byCheck("Q5").length,1);
  assert.equal(byCheck("Q5")[0].status,"met");
  assert.match(byCheck("Q5")[0].evidence,/Perfect Forward Secrecy \(PFS\) is enabled/);
  assert.equal(byCheck("Q5")[0].technicalDetails,"ike-phase-2.ike-p2-use-pfs = true");
  assert.deepEqual(communityProposals(report.inventory.communities[0]),[
    ["MyIntranet","IKEv2 only","Phase 1","On","On","—"],["MyIntranet","IKEv2 only","Phase 2","On","On","On"]
  ]);
  assert.ok(!("supportIkeV2" in report.inventory.gateways[0]));
  const debug=debugExport(report);
  assert.deepEqual(debug.communities[0].phase2Flags,{multiple:true,standard:true,pfs:true});
  assert.doesNotMatch(JSON.stringify(debug),/Hybrid|hub|ml-kem-1024/);
  const output=JSON.stringify([data,report,debug]);
  assert.doesNotMatch(output,/vpn-settings|certificates|sentinel-for-private-api-material/);
});

test("nested certificate data and gateway flags are discarded regardless of source",async()=>{
  for (const value of [true,false,secret]) {
    const member=withIke({...hub,supportIkeV2:value},value);
    const record=withIke({...hub,supportIkeV2:value,version:"R82.10"},value);
    const api=mock({"show-vpn-community-meshed":{...mesh,gateways:[member],"encryption-method":"ikev2 only"},
      "show-gateways-and-servers":[record]});
    const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]});
    assert.equal(communityEvidence(data.communities[0]).members,1);
    assert.doesNotMatch(JSON.stringify(data),/supportIkeV2|vpn-settings|certificates|sentinel-for-private-api-material/);
    const q1=assessQuantum(data).find(row=>row.check==="Q1");
    assert.equal(q1.status,"met");
    assert.match(q1.evidence,/IKEv2 only/i);
  }
});

test("a direct community flag stays independent from the nested gateway flag",async()=>{
  for (const supportIkeV2 of [true,false,"false",null,{name:secret}]) {
    const nested = supportIkeV2===false;
    const api=mock({"show-vpn-community-meshed":{...mesh,gateways:[withIke(hub,nested)],
      "encryption-method":"ikev2 only",supportIkeV2},
      "show-gateways-and-servers":[{...hub,vpn:true,version:"R82.10"}]});
    const data=await collect(api,"s","v2.2",{...options,communityUids:["mesh"]});
    assert.equal(data.communities[0].supportIkeV2,typeof supportIkeV2==="boolean"?supportIkeV2:undefined);
    assert.equal(communityEvidence(data.communities[0]).supportIkeV2,data.communities[0].supportIkeV2);
    assert.ok(!("supportIkeV2" in data.gateways[0]));
    const q1=assessQuantum(data).find(row=>row.check==="Q1");
    assert.equal(q1.status,supportIkeV2===false?"finding":"met");
    if (supportIkeV2===false) {
      assert.equal(q1.title,"Community reports IKEv2 support disabled");
      assert.match(q1.evidence,/supportIkeV2 = false/);
    } else {
      assert.doesNotMatch(q1.evidence,/supportIkeV2/);
      if (supportIkeV2===true) assert.match(q1.technicalDetails,/supportIkeV2 = true/);
      else assert.equal(q1.technicalDetails,"encryption-method = ikev2 only");
    }
    assert.ok(!JSON.stringify(data).includes(secret));
  }
});

test("community members cannot add, rename or enrich a managed gateway from inventory",async()=>{
  const onlyInCommunity=peer("community-only","simple-gateway");
  const api=mock({
    "show-vpn-community-star":{...star,"center-gateways":[{...hub,name:"alternate",version:"R82.10"}],
      "satellite-gateways":[onlyInCommunity,cluster]},
    "show-gateways-and-servers":[hub]
  });
  const targets=[];
  api.checkGateway=async ({uid,name})=>{
    targets.push(uid);
    return {name,sic:"communicating",value:0,reason:""};
  };
  const data=await collect(api,"s","v2.2",{...options,gatewayCheck:true});
  assert.deepEqual(data.gateways.map(g=>g.uid),["hub"]);
  assert.equal(data.gateways[0].name,"hub");
  assert.equal(data.gateways[0].version,undefined);
  const summary=communityEvidence(data.communities[0]);
  assert.equal(summary.centers,1);
  assert.equal(summary.satellites,2);
  assert.doesNotMatch(JSON.stringify(data.communities),/community-only|alternate|R82\.10/);
  assert.deepEqual(targets,["hub"]);
  assert.deepEqual(api.calls.map(c=>c.command),[
    "show-vpn-communities-star","show-vpn-communities-meshed","show-vpn-community-star","show-gateways-and-servers","show-interoperable-devices"
  ]);
});

test("malformed and stale selections stop before collecting any details", async () => {
  const api = mock();
  const inventory = await discover(api, "s", "v2.2");
  for (const communityUids of [undefined, null, "star", ["star", "missing"]]) {
    await assert.rejects(collect(api, "s", "v2.2", { ...options, communityUids }, undefined, inventory), /community/);
  }
  assert.equal(api.calls.length, 2);
});

test("denied or mismatched community details do not block domain gateway collection", async () => {
  for (const reply of [deny, mesh, { ...star, type: mesh.type }]) {
    const api = mock({ "show-vpn-community-star": reply });
    const result = await collect(api, "s", "v2.1", options);
    assert.deepEqual(result.communities, [{ ...star, complete: false }]);
    assert.deepEqual(result.gateways.map(g=>g.uid), ["hub","cluster"]);
    assert.deepEqual(result.profiles, []);
    assert.equal(api.calls.length, 5);
    assert.match(result.warnings.join(" "), /star/);
    assert.ok(!JSON.stringify(result).includes(secret));
  }
});

test("missing inventory and inconsistent profiles preserve community evidence without targeting member references", async () => {
  const api = mock({
    "show-gateways-and-servers": deny,
    "show-multiple-key-exchanges": { ...profile, uid: "mismatch" }
  });
  api.checkGateway=()=>assert.fail("A missing inventory cannot authorize a diagnostic");
  const result = await collect(api, "s", "v2.2", {...options,gatewayCheck:true});
  assert.equal(result.communities[0].complete, true);
  assert.deepEqual(result.gateways.map(g=>g.uid), ["outside"]);
  assert.equal(result.gateways[0].diagnostics[0].sic,"skipped");
  assert.deepEqual(result.profiles, []);
  assert.equal(result.warnings.length, 2);
  assert.equal(assessQuantum(result).find(row=>row.check==="Q1").status,"met");
  assert.ok(!JSON.stringify(result).includes(secret));
});

test("show-simple-cluster runs once per inventory cluster only when diagnostics are requested",async()=>{
  for(const gatewayCheck of [false,true]){
    const api=mock({"show-gateways-and-servers":[hub,cluster,outside]});
    const checked=[];
    api.checkGateway=async ({uid,name})=>{
      checked.push(uid);
      return {name,sic:"communicating",value:0,reason:""};
    };
    await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck},undefined,{communities:[],warnings:[]});
    assert.deepEqual(api.calls.map(c=>c.command),gatewayCheck?
      ["show-gateways-and-servers","show-simple-cluster","show-interoperable-devices"]:
      ["show-gateways-and-servers","show-interoperable-devices"]);
    assert.deepEqual(api.calls[0].body,{"details-level":"full"});
    if(gatewayCheck) assert.deepEqual(api.calls[1].body,{uid:"cluster","details-level":"full"});
    assert.deepEqual(checked.sort(),gatewayCheck?["hub","node"]:[]);
  }
});

test("diagnostics target each managed member once, never a cluster object or partner",async()=>{
  const api=mock({"show-gateways-and-servers":[hub,cluster,outside],"show-simple-cluster":{...cluster,"cluster-members":[
    {uid:"node",name:"node"},{uid:"node",name:"node"},{uid:"node2",name:"node2"},{name:"missing"}
  ]}});
  const targets=[];
  api.checkGateway=async ({uid,name})=>{
    targets.push(uid);
    return {name,sic:"communicating",value:uid==="node"?1:0,reason:""};
  };
  const result=await collect(api,"s","v2.2",{...options,gatewayCheck:true,communityUids:["star","mesh"]});
  assert.deepEqual(targets.sort(),["hub","node","node2"]);
  assert.deepEqual(api.calls.map(c=>c.command).sort(),[...reads,"show-simple-cluster"].sort());
  assert.deepEqual(result.gateways.find(g=>g.uid==="cluster").diagnostics.map(d=>d.value),[1,0,null]);
  assert.match(result.warnings.join(" "),/different ML-KEM/);
  assert.equal(result.gateways.find(g=>g.uid==="outside").diagnostics[0].sic,"skipped");
  assert.ok(result.gateways.every(g=>!("targets" in g)));
});
test("denied or inconsistent cluster details never authorize member diagnostics",async()=>{
  const detail={...cluster,"cluster-members":[peer("member","cluster-member")]};
  for (const reply of [deny,{...detail,uid:"wrong"},{...detail,name:"wrong"},{...detail,type:"simple-gateway"},
    {...detail,"externally-managed":true},{...cluster,"cluster-member-names":["member"]}]) {
    const api=mock({"show-gateways-and-servers":[cluster],"show-simple-cluster":reply});
    api.checkGateway=()=>assert.fail("Unexpected cluster or member diagnostic");
    const {gateways}=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true});
    assert.equal(gateways[0].diagnostics[0].sic,"skipped");
  }
});

test("gateway-only scans work with no communities, independent of VPN blade and diagnostic selection", async () => {
  const office = { ...peer("office","simple-gateway"), "network-security-blades": { "site-to-site-vpn": false } };
  const lab = peer("lab","CpmiGatewayCkp");
  const partner = peer("partner","CpmiGatewayPlain");
  const vsx = peer("vsx","CpmiVsxNetobj");
  for (const gatewayCheck of [false,true]) {
    const api = mock({
      "show-vpn-communities-star": [],
      "show-vpn-communities-meshed": [],
      "show-gateways-and-servers": [office, lab, partner, vsx, peer("manager","CpmiHostCkp"),
        peer("log","log-server"), peer("srv","management-server"), peer("host","host")]
    });
    const checked = [];
    api.checkGateway = async ({uid,name}) => {
      checked.push(uid);
      return {name, sic:"communicating",value:0,reason:""};
    };
    const result = await collect(api, "s", "v2", {communityUids:[], goal:"readiness", gatewayCheck});
    assert.deepEqual(result.communities, []);
    assert.deepEqual(result.profiles, []);
    assert.deepEqual(result.gateways.map(g=>g.uid), ["office","lab","partner","vsx"]);
    assert.deepEqual(checked.sort(), gatewayCheck ? ["lab","office"] : []);
    assert.deepEqual(api.calls.map(c=>c.command),[
      "show-vpn-communities-star","show-vpn-communities-meshed","show-gateways-and-servers","show-interoperable-devices"
    ]);
    assert.doesNotMatch(result.warnings.join(" "),/Wire Mode/);
    if (gatewayCheck) {
      assert.match(result.gateways[2].diagnostics[0].reason,/External/);
      assert.match(result.gateways[3].diagnostics[0].reason,/unsupported/);
    } else assert.ok(result.gateways.every(g=>!("diagnostics" in g)));
  }
});

test("a community without members cannot prevent checks on an unattached gateway", async () => {
  const api=mock({
    "show-vpn-community-star":{...star,"center-gateways":[],"satellite-gateways":[]},
    "show-gateways-and-servers":[hub]
  });
  const checked=[];
  api.checkGateway=async ({uid,name})=>{
    checked.push(uid);
    return {name,sic:"communicating",value:1,reason:""};
  };
  const result=await collect(api,"s","v2.2",{...options,gatewayCheck:true});
  assert.deepEqual(checked,["hub"]);
  assert.equal(result.gateways[0].diagnostics[0].value,1);
  assert.equal(result.communities[0].complete,true);
  assert.ok(!api.calls.some(c=>c.command==="show-vpn-community-meshed"));
});

test("cluster members are verified by UID, never executed twice or resolved through management hosts", async () => {
  const parent={...cluster, type:"CpmiGatewayCluster", "cluster-member-names":["node","hub","missing"]};
  const node=peer("node","CpmiClusterMember");
  const manager=peer("manager","CpmiHostCkp");
  const api=mock({
    "show-gateways-and-servers":[parent,node,hub,manager],
    "show-simple-cluster":{...cluster,"cluster-members":[
      {uid:node.uid, name:node.name}, {uid:hub.uid,name:hub.name}, {uid:"wrong",name:node.name},
      {uid:manager.uid, name:manager.name}, {uid:cluster.uid,name:cluster.name}
    ]}
  });
  const checked=[];
  api.checkGateway=async ({uid,name})=>{
    checked.push(uid);
    return {name,sic:"communicating",value:1,reason:""};
  };
  const result=await collect(api,"s","v2.1",{...options,communityUids:[],gatewayCheck:true});
  assert.deepEqual(checked.sort(),["hub","node"]);
  assert.deepEqual(result.gateways.map(g=>g.uid),["cluster"]);
  const {diagnostics}=result.gateways[0];
  assert.deepEqual(diagnostics.map(d=>d.value),[1,1,null,null,null,null]);
  assert.equal(diagnostics.find(d=>d.name==="missing").sic,"skipped");
  assert.match(result.warnings.join(" "),/unverified/);
});

test("a disputed cluster member cannot be checked through its standalone inventory listing",async()=>{
  for (const member of [{...hub,name:"conflicting-name"},{...hub,"externally-managed":true}]) {
    const api=mock({
      "show-gateways-and-servers":[hub,cluster],
      "show-simple-cluster":{...cluster,"cluster-members":[member]}
    });
    const checked=[];
    api.checkGateway=async ({uid,name})=>{
      checked.push(uid);
      return {name,sic:"communicating",value:1,reason:""};
    };
    const data=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true});
    assert.deepEqual(checked,[]);
    assert.ok(data.gateways.find(g=>g.uid===cluster.uid).diagnostics.every(d=>d.sic==="skipped"));
  }
});

test("cluster member identities must be unambiguous within the reply even when inventory omits members",async()=>{
  for (const disputed of [
    [{uid:"a",name:"duplicate"}, {uid:"b",name:"duplicate"}],
    [{uid:"a",name:"first"}, {uid:"a",name:"second"}]
  ]) {
    const api=mock({
      "show-gateways-and-servers":[cluster],
      "show-simple-cluster":{...cluster,"cluster-members":[...disputed,{uid:"c",name:"verified"}]}
    });
    const checked=[];
    api.checkGateway=async ({uid,name})=>{
      checked.push(uid);
      return {name,sic:"communicating",value:0,reason:""};
    };
    const data=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true});
    assert.deepEqual(checked,["c"]);
    const members=data.gateways[0].diagnostics;
    assert.equal(members.filter(d=>d.sic==="skipped" && d.value===null).length,2);
    assert.equal(members.find(d=>d.name==="verified").value,0);
  }
});

test("gateway-only runs report unavailable or empty inventory without guessing targets",async()=>{
  for (const rows of [deny,[],[peer("manager","CpmiHostCkp")]]) {
    const api=mock({"show-gateways-and-servers":rows});
    api.checkGateway=()=>assert.fail("No inventory target");
    const result=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true},undefined,
      {communities:[],warnings:[]});
    assert.deepEqual(api.calls.map(c=>c.command),["show-gateways-and-servers","show-interoperable-devices"]);
    assert.deepEqual(result.gateways,[]);
    assert.match(result.warnings.join(" "),/read permissions/);
    assert.ok(!JSON.stringify(result).includes(secret));
    assert.deepEqual(api.issues.map(i=>i.code),rows===deny?[]:["no_gateway_inventory"]);
  }
});

test("diagnostic and configuration scans of 12 simple gateways each require one read per inventory",async()=>{
  const gateways=Array.from({length:12},(_,i)=>({
    ...peer("gw-"+i,i%2?"CpmiGatewayCkp":"simple-gateway"),
    ...(i%3===0?{vpn:false}:i%3===1?{version:"R82.10"}:{})
  }));
  for(const communityUids of [["mesh"],[]]) {
    for(const gatewayCheck of [false,true]) {
      const api=mock({
        "show-vpn-community-meshed":{...mesh,gateways:gateways.slice(0,11),"encryption-method":"ikev2 only"},
        "show-gateways-and-servers":gateways
      });
      const targets=[];
      api.checkGateway=async ({uid,name})=>{
        targets.push(uid);
        return {name,sic:"communicating",value:0,reason:""};
      };
      const data=await collect(api,"s","v2.2",{...options,communityUids,gatewayCheck},undefined,
        {communities:[mesh],warnings:[]});
      assert.deepEqual(api.calls.map(c=>c.command),communityUids.length?
        ["show-vpn-community-meshed","show-gateways-and-servers","show-interoperable-devices"]:
        ["show-gateways-and-servers","show-interoperable-devices"]);
      assert.deepEqual(targets.sort(),gatewayCheck?gateways.map(g=>g.uid).sort():[]);
      assert.equal(data.gateways.length,12);
      assert.equal(assessQuantum(data).filter(row=>row.check==="Q1").length,communityUids.length);
      assert.deepEqual(api.issues,[]);
    }
  }
});

test("ambiguous, incomplete, external and unsupported identities never authorize a diagnostic",async()=>{
  const rows=[
    {...hub,name:""}, {...hub,uid:"",name:"no-uid"},
    {uid:"no-type",name:"no-type","network-security-blades":{firewall:true}},
    peer("partner","CpmiGatewayPlain"), outside, peer("vsx","CpmiVsxNetobj"),
    {...peer("ext","simple-gateway"),"externally-managed":true},
    {...peer("indeterminate","simple-gateway"),"externally-managed":"false"},
    {...cluster,"externally-managed":true},
    peer("duplicate-uid","simple-gateway"), {...peer("duplicate-uid","simple-gateway"),name:"different-name"},
    {...peer("duplicate-a","simple-gateway"),name:"duplicate"},
    {...peer("duplicate-b","simple-gateway"),name:"duplicate"}
  ];
  const api=mock({"show-gateways-and-servers":rows});
  api.checkGateway=()=>assert.fail("Unverified target");
  const data=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true},undefined,
    {communities:[],warnings:[]});
  assert.deepEqual(api.calls.map(c=>c.command),["show-gateways-and-servers","show-interoperable-devices"]);
  assert.ok(data.gateways.some(g=>g.uid==="duplicate-a"));
  assert.ok(data.gateways.every(g=>g.diagnostics.length && g.diagnostics.every(d=>d.sic==="skipped" && d.value===null)));
});

test("debug identifies rejected identities without disclosing unexpected reply data",async()=>{
  const api=mock({
    "show-vpn-communities-meshed":[{uid:"mesh"}],
    "show-multiple-key-exchanges":{uid:secret,name:secret},
    "show-gateways-and-servers":[cluster],
    "show-simple-cluster":{...cluster,name:secret}
  });
  api.checkGateway=()=>assert.fail("Unverified cluster");
  const snapshot=await collect(api,"s","v2.2",{...options,gatewayCheck:true});
  assert.ok(!JSON.stringify([snapshot,api.issues]).includes(secret));
  assert.deepEqual(api.issues,[
    {name:"show-vpn-communities-meshed",target:"mesh",code:"invalid_community_list"},
    {name:"show-multiple-key-exchanges",target:"profile",code:"identity_mismatch"},
    {name:"show-simple-cluster",target:"cluster",code:"identity_mismatch"}
  ]);
  const wrong=mock({"show-vpn-community-star":{...star,uid:secret}});
  await collect(wrong,"s","v2.2",options);
  assert.deepEqual(wrong.issues,[{name:"show-vpn-community-star",target:"star",code:"identity_mismatch"}]);
});

test("the cluster release cannot substitute for member evidence, even on malformed references",async()=>{
  const parent={...cluster,version:"R82.20"};
  const node={...peer("node","cluster-member"),version:"R81.10"};
  const api=mock({
    "show-gateways-and-servers":[parent,node,peer("vsx","CpmiVsxNetobj")],
    "show-simple-cluster":{...parent,"cluster-members":[
      {...cluster,version:"R82.20"}, {uid:"other",name:"node"}, {uid:"node",name:"unexpected"}, {name:"no-uid"}
    ]}
  });
  api.checkGateway=()=>assert.fail("No safe diagnostic target");
  const result=await collect(api,"s","v2.2",{...options,communityUids:[],gatewayCheck:true});
  assert.ok(result.gateways[0].diagnostics.every(d=>d.sic==="skipped"));
  const labels=code=>api.issues.filter(i=>i.code===code).map(i=>i.target);
  assert.deepEqual(labels("missing_member_version"),[]);
  assert.deepEqual(labels("missing_member_uid"),["cluster","node","unexpected","no-uid"]);
  assert.deepEqual(labels("unsupported_gateway_type"),["vsx"]);
});

const installedOptions = { ...options, communityUids:[], gatewayCheck:true, versionCheck:true };

test("installed release evidence follows the verified UID through gateway-only and VPN runs",async()=>{
  for (const communityUids of [[],["mesh"]]) {
    const one={uid:"a",name:"member-a",type:"cluster-member"};
    const two={uid:"b",name:"member-b",type:"cluster-member"};
    const api=mock({
      "show-vpn-community-meshed":{...mesh,gateways:[withIke(hub,true),withIke(cluster,true)],"encryption-method":"ikev2 only"},
      "show-gateways-and-servers":[{...cluster,version:"R82.20"},two,one,hub],
      "show-simple-cluster":{...cluster,version:"R82.20",vpn:true,"cluster-members":[one,two]}
    });
    const takes=new Map([["a",24],["b",35],["hub",61]]);
    const checked=[];
    api.checkGateway=async ({uid,name})=>{
      checked.push(uid);
      return {name,sic:"communicating",value:uid==="a"?null:0,reason:uid==="a"?"Getter unavailable.":"",
        release:"R82.10",take:takes.get(uid),versionReason:""};
    };
    const snapshot=await collect(api,"s","v2.2",{...installedOptions,communityUids});
    assert.equal(snapshot.options.versionCheck,true);
    assert.deepEqual(checked.sort(),["a","b","hub"]);
    const parent=snapshot.gateways.find(g=>g.uid===cluster.uid);
    assert.equal(parent.version,"R82.20");
    assert.equal(parent.installedRelease,undefined);
    assert.deepEqual(parent.diagnostics.map(d=>[d.name,d.release,d.take]),[
      ["member-a","R82.10",24],["member-b","R82.10",35]
    ]);
    const simple=snapshot.gateways.find(g=>g.uid===hub.uid);
    assert.equal(simple.version,undefined);
    assert.equal(simple.diagnostics[0].release,"R82.10");
    assert.equal(simple.diagnostics[0].take,61);
    assert.equal(parent.diagnostics[0].value,null);
    assert.deepEqual(api.issues,[]);
    const rows=assessQuantum(snapshot);
    if (!communityUids.length) assert.deepEqual(rows,[]);
    else {
      const q1=rows.find(row=>row.check==="Q1");
      assert.equal(q1.status,"met");
      assert.doesNotMatch(q1.evidence,/JHF|cpinfo|member-a/);
      const inventory={communities:[mesh],warnings:[]};
      const report=reportFor(snapshot,{inventory,label:"lab",version:"v2.2",domain:""});
      const collected=report.inventory.gateways.flatMap(g=>g.diagnostics.map(d=>d.take));
      assert.deepEqual(collected.sort((a,b)=>a-b),[24,35,61]);
    }
  }
});

test("a member release stays missing after failed SIC, an invalid take or a mismatched execution",async()=>{
  for(const invalid of [
    {sic:"not communicating"}, {uid:"other"}, {name:"other"}, {release:""}, {release:"R82.10 invalid"},
    {take:0}, {take:10000}, {take:"24"}, {take:null}, {versionReason:"Unverified package."}
  ]) {
    const member={uid:"node",name:"node",installedRelease:"R82.10",jumboTake:999};
    const api=mock({
      "show-gateways-and-servers":[cluster],
      "show-simple-cluster":{...cluster,"cluster-members":[member]}
    });
    api.checkGateway=async ({name})=>({name,sic:"communicating",value:1,reason:"",
      release:"R82.10",take:24,versionReason:"",...invalid});
    const {gateways:[parent]}=await collect(api,"s","v2.2",installedOptions);
    assert.ok(!JSON.stringify(parent).includes("999"));
    assert.equal(parent.diagnostics[0].release,"");
    assert.equal(parent.diagnostics[0].take,null);
    assert.ok(parent.diagnostics[0].versionReason);
    assert.ok(!api.issues.some(i=>i.code==="missing_member_version"));
  }
});

test("a member release mismatch is reported independently of the parent cluster and VPN community",async()=>{
  const node={...peer("node","cluster-member"),version:"R82.10"};
  const api=mock({
    "show-gateways-and-servers":[{...cluster,version:"R82.20"},node],
    "show-simple-cluster":{...cluster,"cluster-members":[{uid:"node",name:"node"}]},
    "show-vpn-community-meshed":{...mesh,gateways:[cluster],"encryption-method":"ikev2 only"}
  });
  api.checkGateway=async ({name})=>({name,sic:"communicating",value:0,reason:"",
    release:"R82.20",take:24,versionReason:""});
  const data=await collect(api,"s","v2.2",{...installedOptions,communityUids:["mesh"]});
  assert.deepEqual(api.issues.map(i=>[i.code,i.target]),[["release_mismatch","node"]]);
  assert.match(data.warnings.join(" "),/node.*R82\.10.*R82\.20/);
  assert.equal(data.gateways[0].diagnostics[0].take,24);
  assert.equal(assessQuantum(data).find(row=>row.check==="Q1").status,"met");
});

test("only explicit combined opt-in enables cpinfo evidence and release conflicts remain visible",async()=>{
  for (const [gatewayCheck,versionCheck] of [[false,true],[true,false],[true,"true"],[true,true]]) {
    const api=mock({
      "show-gateways-and-servers":[{...hub,version:"R82.10",installedRelease:"R82.20",jumboTake:24}]
    });
    let checks=0;
    api.checkGateway=async ({name})=>{
      checks++;
      return {name,sic:"communicating",value:0,reason:"",
        ...(versionCheck===true?{release:"R82.20",take:24,versionReason:""}:{})};
    };
    const snapshot=await collect(api,"s","v2.2",{...installedOptions,gatewayCheck,versionCheck});
    assert.equal(checks,gatewayCheck?1:0);
    const enabled=gatewayCheck && versionCheck===true;
    assert.equal(snapshot.options.versionCheck,enabled?true:undefined);
    assert.equal(snapshot.gateways[0].version,"R82.10");
    assert.equal(snapshot.gateways[0].diagnostics?.[0].release,enabled?"R82.20":undefined);
    assert.deepEqual(api.issues.map(i=>i.code),enabled?["release_mismatch"]:[]);
    if(enabled) assert.match(snapshot.warnings.join(" "),/Management lists R82.10 and cpinfo reports R82.20/);
  }
});
