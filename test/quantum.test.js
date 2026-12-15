import test from "node:test";
import assert from "node:assert/strict";
import { assessQuantum, versionEvidence } from "../src/workflows/pqe/quantum.js";

function fixture() {
  const profile = {
    uid: "profile", name: "Pilot", "key-exchange-methods": ["group-19"],
    "additional-key-exchange-1-methods": ["ML-KEM-768"]
  };
  const phase = {
    "use-standard-proposal": false, "use-multiple-key-exchanges": true,
    "multiple-key-exchanges": { uid: profile.uid }, "encryption-algorithm": "aes-gcm-256", "data-integrity": "sha384"
  };
  const community = {
    uid: "community", name: "Hub and partner", type: "vpn-community-star",
    "center-gateways": ["hub"], "satellite-gateways": [{ uid: "branch" }], "mesh-center-gateways": false,
    "encryption-method": "ikev2 only", "encryption-suite": "custom", "granular-encryptions": [],
    "ike-phase-1": { ...phase, "diffie-hellman-group": "group-19" },
    "ike-phase-2": { ...phase, "ike-p2-use-pfs": true, "ike-p2-pfs-dh-grp": "group-19" },
    "encrypted-traffic": { enabled: false }, "excluded-services": [],
    "wire-mode": { "allow-uninspected-encrypted-traffic": false, "allow-uninspected-encrypted-routing": false }
  };
  const gateways = ["hub", "branch", "west"].map(uid => ({
    uid, name: uid.toUpperCase(), type: "simple-gateway", version: "R82.10", supportIkeV2: true, "network-security-blades": { "site-to-site-vpn": true }
  }));
  const snapshot = {
    communities: [community], gateways, profiles: [profile],
    options: { goal: "readiness" }
  };
  function result(id, phase = "") {
    return assessQuantum(snapshot).find(row => row.check === id && row.phase === phase);
  }
  return { snapshot, result, community, profile, gateways, one: community["ike-phase-1"], two: community["ike-phase-2"] };
}

test("the community reports one Q2 result per phase and excludes private response fields", () => {
  const { snapshot, community, profile } = fixture();
  community["shared-secrets"] = [{ secret: "must-stay-local" }];
  profile.comments = "must-stay-local";
  const before = structuredClone(snapshot);
  const output = assessQuantum(snapshot);
  assert.deepEqual(snapshot, before);
  assert.equal(output.length, 6);
  assert.deepEqual(output.filter(r=>r.check==="Q2").map(r=>[r.phase,r.exchange]),
    [["Phase 1","ML-KEM required"],["Phase 2","ML-KEM required"]]);
  assert.doesNotMatch(JSON.stringify(output),/\bQ3\b/);
  for (const row of output) {
    assert.equal(row.status, "met", row.evidence);
    const {alternateFallback,...fields}=row;
    assert.equal(alternateFallback,row.check==="Q2" ? false : undefined);
    assert.ok(Object.values(fields).every(value => typeof value === "string"));
    assert.equal(row.communityUid, community.uid);
    assert.equal(row.subject, community.name);
    assert.ok(!("peer" in row || "pairId" in row || "peerId" in row));
  }
  assert.doesNotMatch(JSON.stringify(output), /must-stay-local|negotiation verified/i);
  assert.match(output.find(row => row.check === "Q2").title, /required/);
});

test("required ML-KEM explains each phase and preserves its original technical evidence for both goals",()=>{
  const {snapshot,two,result}=fixture();
  two["multiple-key-exchanges"]={
    name:"Old ML-KEM-768 profile", "key-exchange-methods":["group-20"],
    "additional-key-exchange-1-methods":["ml-kem-512","ML_KEM_1024"]
  };
  for (const goal of ["readiness","required"]) {
    snapshot.options.goal=goal;
    const first=result("Q2","Phase 1"), second=result("Q2","Phase 2");
    for (const row of [first,second]) {
      assert.equal(row.exchange,"ML-KEM required");
      assert.equal(row.status,"met");
      assert.equal(row.title,"ML-KEM required: Standard Fallback Disabled");
      assert.ok(row.evidence.includes(row.phase));
      assert.match(row.evidence,/fallback/i);
      assert.doesNotMatch(row.evidence,/use-multiple-key-exchanges|Pilot|profile|DH \d+|slot \d+/i);
      assert.match(row.recommendation,/keep/i);
      assert.match(row.recommendation,/live|active/i);
      assert.doesNotMatch(row.recommendation,/disable standard fallback|mgmt_cli/i);
    }
    assert.match(first.evidence,/ML-KEM-768/);
    assert.doesNotMatch(first.evidence,/ML-KEM-(512|1024)/);
    assert.match(second.evidence,/ML-KEM-512/);
    assert.match(second.evidence,/ML-KEM-1024/);
    assert.doesNotMatch(second.evidence,/ML-KEM-768/);
    assert.equal(first.technicalDetails,"use-multiple-key-exchanges = true. Pilot uses DH 19 and slot 1 (ML-KEM-768). Standard proposal disabled.");
    assert.match(second.technicalDetails,/Old ML-KEM-768 profile.*DH 20.*slot 1 \(ml-kem-512, ML_KEM_1024\)/);
  }
});

test("a required ML-KEM proposal keeps the compatibility warning when a separate slot requires Kyber",()=>{
  const {profile,result}=fixture();
  profile["additional-key-exchange-2-methods"]=["kyber-768"];
  const row=result("Q2","Phase 1");
  assert.equal(row.exchange,"ML-KEM required");
  assert.equal(row.status,"finding");
  assert.equal(row.title,"ML-KEM required by proposal");
  assert.match(row.recommendation,/Kyber/);
  assert.equal(row.technicalDetails,undefined);
});

test("Q1 leaves Traditional Mode for manual review and never scores stale package data", () => {
  const { snapshot, result } = fixture();
  const original = assessQuantum(snapshot);
  assert.match(result("Q1").validation, /Traditional Mode.*separately/);
  assert.doesNotMatch(result("Q1").evidence, /Traditional Mode/);
  for (const value of [true, false]) {
    snapshot.pkg = { "vpn-traditional-mode": value };
    assert.deepEqual(assessQuantum(snapshot), original);
  }
});

test("Q1 explains IKEv2 only and IKEv1 fallback with the API values in technical details", () => {
  const {community, result} = fixture();
  const only = result("Q1");
  assert.equal(only.title, "VPN Community Requires IKEv2 Only");
  assert.equal(only.status, "met");
  assert.equal(only.severity, "info");
  assert.match(only.evidence, /configured to use IKEv2 Only.*All VPN members must support IKEv2.*Connections using IKEv1 are not permitted/s);
  assert.match(only.evidence, /IKEv2 is required for Quantum Safe Key Exchange.*IKEv2 alone does not guarantee post-quantum protection/s);
  assert.match(only.recommendation, /Keep IKEv2 Only enabled.*Phase 1 and Phase 2.*ML-KEM is required and standard fallback is disabled/s);
  assert.equal(only.technicalDetails, "encryption-method = ikev2 only");

  community["encryption-method"] = "prefer ikev2 but support ikev1";
  const fallback = result("Q1");
  assert.equal(fallback.title, "VPN Community Allows IKEv1 Fallback");
  assert.equal(fallback.status, "finding");
  assert.equal(fallback.severity, "medium");
  assert.match(fallback.evidence, /Prefer IKEv2, allow IKEv1.*VPN tunnel using IKEv1/s);
  assert.match(fallback.evidence, /IKEv1 does not support Quantum Safe Key Exchange.*lack post-quantum protection/s);
  assert.match(fallback.recommendation, /Post-quantum encryption requires IKEv2.*confirming that all VPN members support IKEv2/s);
  assert.match(fallback.recommendation, /SmartConsole.*VPN Communities → Select Community → Encryption → Encryption Method and select IKEv2 Only/s);
  assert.equal(fallback.technicalDetails, "encryption-method = prefer ikev2 but support ikev1");
  for (const row of [only, fallback]) assert.doesNotMatch(row.evidence, /encryption-method|supportIkeV2/);

  community.supportIkeV2 = false;
  const blocked = result("Q1");
  assert.equal(blocked.title, "Community reports IKEv2 support disabled");
  assert.match(blocked.evidence, /supportIkeV2 = false/);
  assert.equal(blocked.status, "finding");
});

test("Q1 assesses the community IKE method once, even when no gateway exposes an IKEv2 flag", () => {
  const { snapshot, community, result } = fixture();
  snapshot.gateways = [];
  for (const [method, status] of [
    ["ikev2 only", "met"], ["IKEv2_only", "met"], ["ikev1 only", "finding"],
    ["prefer ikev2 but support ikev1", "finding"], ["ikev1 for ipv4 and ikev2 for ipv6 only", "finding"],
    [undefined, "unknown"], ["unrecognized", "unknown"], [true, "unknown"]
  ]) {
    community["encryption-method"] = method;
    const q1 = result("Q1");
    assert.equal(q1.status, status, String(method));
    if (status === "met") assert.equal(q1.title, "VPN Community Requires IKEv2 Only");
    else if (method !== "prefer ikev2 but support ikev1") {
      assert.equal(q1.title, status === "unknown" ? "Community IKE method unverified" : "Community permits IKEv1");
      assert.equal(q1.recommendation,"PQE requires all VPN communities be set to IKEv2 Only.");
    }
  }
  community["encryption-method"] = "ikev2 only";
  community.supportIkeV2 = false;
  assert.equal(result("Q1").status, "finding");
  for (const goal of ["readiness", "required"]) {
    snapshot.options.goal = goal;
    for (const phase of ["Phase 1", "Phase 2"]) {
      const q2=result("Q2",phase);
      assert.equal(q2.status, "finding");
      assert.equal(q2.severity, "high");
      assert.equal(q2.exchange, "Unknown");
      assert.match(q2.evidence,/supportIkeV2 = false/);
      assert.match(q2.evidence,/ML-KEM-768/);
    }
  }
  community.supportIkeV2 = true;
  assert.equal(result("Q1").status, "met");
  assert.equal(result("Q2","Phase 1").status, "met");
  community["encryption-method"] = "ikev1 only";
  assert.equal(result("Q1").status, "finding");
  delete community["encryption-method"];
  assert.equal(result("Q1").status, "unknown");
});

test("an 11-gateway Suite-B mesh has one set of community results with two standard-only phases", () => {
  const { snapshot, community, result } = fixture();
  delete community["center-gateways"];
  delete community["satellite-gateways"];
  delete community["mesh-center-gateways"];
  const gateways = Array.from({length:11}, (_,i) => ({
    uid:"gw-"+i, name:"Gateway-"+i, type:"simple-gateway", version:"R82.10", vpn:true,
    diagnostics:[{sic:"communicating",value:0,release:"R82.10",take:45}]
  }));
  const standard = {
    "use-multiple-key-exchanges":false, "use-standard-proposal":true,
    "multiple-key-exchanges":{"key-exchange-methods":["group-15"],"additional-key-exchange-1-methods":["ml-kem-1024"]}
  };
  Object.assign(community, {type:"vpn-community-meshed", gateways, "encryption-suite":"suite-b-gcm-256",
    "ike-phase-1":standard, "ike-phase-2":{...standard,"ike-p2-use-pfs":true}});
  Object.assign(snapshot.options, {gatewayCheck:true,versionCheck:true});
  snapshot.gateways = gateways;
  const rows = assessQuantum(snapshot);
  assert.deepEqual(rows.map(r=>r.check+r.phase).sort(),
    ["Q1","Q2Phase 1","Q2Phase 2","Q4","Q5","X1"]);
  const q1 = rows.find(row=>row.check==="Q1");
  assert.equal(q1.status,"met");
  assert.match(q1.evidence,/IKEv2 only/i);
  assert.doesNotMatch(JSON.stringify(rows), /Gateway-\d+|supportIkeV2 is unavailable|↔|55 peer/);
  for (const phase of ["Phase 1","Phase 2"]) {
    const q2=result("Q2",phase);
    assert.equal(q2.status,"finding");
    assert.equal(q2.title,"Quantum Safe Key Exchange Disabled");
    assert.equal(q2.exchange,"Standard only");
    assert.match(q2.evidence,/ML-KEM-1024 configured.*Quantum Safe Key Exchange is disabled/s);
    assert.ok(q2.evidence.includes("only standard key exchange is enabled for "+phase));
    assert.doesNotMatch(q2.evidence,/use-multiple-key-exchanges|use-standard-proposal|Suite-B|additional-key-exchange/);
    assert.match(q2.technicalDetails,/Suite-B-GCM-256/);
    assert.match(q2.technicalDetails,/use-multiple-key-exchanges = false/);
    assert.match(q2.technicalDetails,/use-standard-proposal = true/);
    assert.match(q2.technicalDetails,/additional-key-exchange-1-methods = ml-kem-1024/i);
    assert.match(q2.recommendation,/confirming.*all VPN members.*SmartConsole.*VPN Communities.*Encryption.*select Quantum Safe Key Exchange.*standard fallback/s);
  }
  assert.equal(rows.find(row=>row.check==="Q4").status,"met");
  assert.equal(rows.find(row=>row.check==="Q5").status,"met");
});

test("a saved ML-KEM profile on a Suite-B community cannot override disabled exchanges or PFS", () => {
  const { community, result, snapshot } = fixture();
  const saved = {
    name: "New Default Multiple Key Exchanges", "key-exchange-methods": ["group-15"],
    "additional-key-exchange-1-methods": ["ml-kem-1024"], comments: "sensitive-comment"
  };
  const phase = {
    "encryption-algorithm":"aes-256", "diffie-hellman-group":"group-2",
    "use-standard-proposal":true, "use-multiple-key-exchanges":false, "multiple-key-exchanges":saved
  };
  community["ike-phase-1"] = phase;
  community["ike-phase-2"] = { ...phase, "ike-p2-use-pfs":false };
  for (const suite of ["suite-b-gcm-128","suite-b-gcm-256"]) {
    community["encryption-suite"] = suite;
    for (const goal of ["readiness","required"]) {
      snapshot.options.goal = goal;
      const rows = assessQuantum(snapshot);
      assert.equal(rows.length,6);
      assert.doesNotMatch(JSON.stringify(rows), /sensitive-comment|Exchange proposals unverified/);
      const first = result("Q2","Phase 1");
      assert.equal(first.status,"finding");
      assert.equal(first.title,"Quantum Safe Key Exchange Disabled");
      assert.match(first.evidence,/ML-KEM-1024 configured.*Quantum Safe Key Exchange is disabled.*Phase 1.*without post-quantum protection/s);
      assert.equal(first.severity,goal==="required" ? "high" : "medium");
      assert.equal(first.exchange,"Standard only");
      const second = result("Q2","Phase 2");
      assert.equal(second.status,"na");
      assert.equal(second.exchange,"N/A");
      assert.equal(second.title,"Phase 2 Key Exchange Depends on Phase 1");
      assert.match(second.evidence,/Perfect Forward Secrecy \(PFS\) is disabled.*Phase 2 relies on key material established during Phase 1/s);
      assert.match(second.evidence,/VPN traffic remains encrypted.*no separate Phase 2 key exchange/s);
      assert.doesNotMatch(second.evidence,/ike-p2-use-pfs|use-multiple-key-exchanges|ML-KEM|Suite-B/);
      assert.match(second.technicalDetails,/ike-p2-use-pfs = false/);
      assert.match(second.technicalDetails,/use-multiple-key-exchanges = false/);
      assert.match(second.technicalDetails,/additional-key-exchange-1-methods = ml-kem-1024/i);
      assert.match(second.recommendation,/Confirm compatibility.*all VPN members.*SmartConsole.*VPN Communities.*Encryption.*Use Perfect Forward Secrecy.*Quantum Safe Key Exchange/s);
      assert.equal(result("Q4").status,"met");
      assert.equal(result("Q5").status,"finding");
    }
  }
});

test("only explicit saved PQE methods can be identified as configured but inactive", () => {
  const {one,result}=fixture();
  one["use-multiple-key-exchanges"]=false;
  one["use-standard-proposal"]=true;
  const ref=one["multiple-key-exchanges"];
  ref.name="ML-KEM-1024";
  ref.comments="ML-KEM-512";
  ref["additional-key-exchange-1-methods"]=["group-20","none","private-value"];
  const unknown=result("Q2","Phase 1");
  assert.equal(unknown.title,"Quantum Safe Key Exchange Disabled");
  assert.doesNotMatch(unknown.evidence+unknown.technicalDetails,/ML-KEM|configured but inactive|private-value/i);
  ref["additional-key-exchange-7-methods"]=["ML_KEM_768","ml-kem-768","kyber-512"];
  const saved=result("Q2","Phase 1");
  assert.match(saved.evidence,/ML-KEM-768.*Kyber-512 \(legacy\)/);
  assert.equal(saved.evidence.match(/ML-KEM-768/g).length,1);
  assert.match(saved.technicalDetails,/additional-key-exchange-7-methods = ml-kem-768.*kyber-512/i);
  assert.doesNotMatch(saved.evidence+saved.technicalDetails,/ML-KEM-1024|ML-KEM-512|private-value/i);
  one["use-multiple-key-exchanges"]=true;
  assert.doesNotMatch(result("Q2","Phase 1").evidence,/configured but inactive/);
});

test("Suite-B scores optional and mandatory ML-KEM independently for the two phases", () => {
  const { community, result, snapshot, one } = fixture();
  one["use-standard-proposal"] = true;
  for (const suite of ["suite-b-gcm-128", "suite-b-gcm-256"]) {
    community["encryption-suite"] = suite;
    for (const goal of ["readiness", "required"]) {
      snapshot.options.goal = goal;
      const first=result("Q2","Phase 1");
      assert.equal(first.title, "ML-KEM optional: Standard Fallback Allowed");
      assert.equal(first.exchange, "Standard fallback allowed");
      assert.equal(first.status, goal==="required" ? "finding" : "met");
      assert.equal(first.severity, goal==="required" ? "high" : "info");
      assert.match(first.evidence,/^Quantum Safe Key Exchange is enabled using ML-KEM-768\./);
      assert.doesNotMatch(first.evidence,/use-multiple-key-exchanges|Pilot|DH 19|slot 1/);
      assert.ok(first.technicalDetails.toLowerCase().startsWith(suite));
      assert.match(first.technicalDetails,/use-multiple-key-exchanges = true.*Pilot.*DH 19.*slot 1 \(ML-KEM-768\).*Standard proposal enabled/);
      assert.match(first.recommendation,/^To require post-quantum protection, disable standard fallback after confirming all VPN members support ML-KEM\./);
      assert.equal(result("Q2","Phase 2").status, "met");
      assert.equal(result("Q2","Phase 2").exchange, "ML-KEM required");
    }
  }
});

test("Q2 explains only the ML-KEM methods configured for the phase with standard fallback",()=>{
  const {community,one,two,result}=fixture();
  two["use-standard-proposal"]=true;
  two["multiple-key-exchanges"]={
    name:"Former ML-KEM-768 profile", "key-exchange-methods":["group-20"],
    "additional-key-exchange-1-methods":["ml-kem-512","ML_KEM_1024"]
  };
  const second=result("Q2","Phase 2");
  assert.match(second.evidence,/ML-KEM-512/);
  assert.match(second.evidence,/ML-KEM-1024/);
  assert.doesNotMatch(second.evidence,/ML-KEM-768|group-20|DH 20/);
  assert.match(second.technicalDetails,/Former ML-KEM-768 profile.*DH 20/);
  assert.doesNotMatch(result("Q2","Phase 1").recommendation,/disable standard fallback/);

  one["use-standard-proposal"]=true;
  community.supportIkeV2=false;
  for(const phase of ["Phase 1","Phase 2"]) {
    const unsupported=result("Q2",phase);
    assert.equal(unsupported.exchange,"Unknown");
    assert.match(unsupported.evidence,/supportIkeV2 = false/);
    assert.doesNotMatch(unsupported.recommendation,/disable standard fallback/);
  }
});

test("explicitly disabled MKE directs the operator to the SmartConsole checkbox for each affected phase",()=>{
  const { community, result, one, two } = fixture();
  for (const suite of ["custom", "suite-b-gcm-128", "suite-b-gcm-256"]) {
    community["encryption-suite"]=suite;
    for (const standard of [false, true, undefined, "false"]) {
      for (const phase of [one,two]) {
        phase["use-multiple-key-exchanges"]=false;
        phase["use-standard-proposal"]=standard;
      }
      two["ike-p2-use-pfs"]=true;
      for (const phase of ["Phase 1","Phase 2"]) {
        const q2=result("Q2",phase);
        assert.equal(q2.status,"finding");
        assert.equal(q2.title,standard===true?"Quantum Safe Key Exchange Disabled":"Quantum Safe Key Exchange disabled");
        assert.equal(q2.exchange,standard===true?"Standard only":"Unknown");
        assert.match(standard===true?q2.technicalDetails:q2.evidence,/use-multiple-key-exchanges = false/);
        if (standard!==true) assert.doesNotMatch(q2.evidence,/only standard key exchange is enabled/i);
        assert.match(q2.recommendation,/SmartConsole.*VPN Communities.*Encryption.*Quantum Safe Key Exchange/);
        assert.ok(q2.validation.includes("use-multiple-key-exchanges = true for "+phase));
      }
      two["ike-p2-use-pfs"]=false;
      assert.equal(result("Q2","Phase 2").status,"na");
      assert.match(result("Q2","Phase 2").recommendation,/Enable Perfect Forward Secrecy and Quantum Safe Key Exchange/);
      assert.equal(result("Q5").status,"finding");
    }
  }
});

test("PFS off explains the Phase 1 dependency without inferring a disabled Quantum Safe Key Exchange",()=>{
  const {two,result}=fixture();
  two["ike-p2-use-pfs"]=false;
  for (const flag of [true,undefined,"false"]) {
    two["use-multiple-key-exchanges"]=flag;
    const second=result("Q2","Phase 2");
    assert.equal(second.title,"Phase 2 Key Exchange Depends on Phase 1");
    assert.equal(second.status,"na");
    assert.equal(second.exchange,"N/A");
    assert.match(second.technicalDetails,/ike-p2-use-pfs = false/);
    assert.match(second.recommendation,/Perfect Forward Secrecy/);
    assert.doesNotMatch(second.evidence+second.recommendation,/Quantum Safe Key Exchange is disabled|enable both|Enable Perfect Forward Secrecy and Quantum Safe Key Exchange/i);
    if (flag===true) assert.match(second.technicalDetails,/use-multiple-key-exchanges = true/);
    else assert.doesNotMatch(second.technicalDetails,/use-multiple-key-exchanges = (true|false)/);
  }
});

test("a missing or invalid PFS flag cannot establish that Phase 2 depends on Phase 1",()=>{
  const {two,result}=fixture();
  two["use-multiple-key-exchanges"]=false;
  two["use-standard-proposal"]=true;
  for (const pfs of [undefined,"false",0]) {
    two["ike-p2-use-pfs"]=pfs;
    const second=result("Q2","Phase 2");
    assert.equal(second.status,"unknown");
    assert.equal(second.exchange,"Unknown");
    assert.doesNotMatch(second.evidence,/PFS\) is disabled|Phase 2 relies on|only standard key exchange is enabled/i);
  }
});

test("invalid Suite-B flags or an unresolved profile leave only the affected exchange unverified", () => {
  const { community, result, one } = fixture();
  community["encryption-suite"] = "suite-b-gcm-256";
  for (const [multiple,standard,uid="profile"] of [
    [undefined,true], ["false",true], ["true",false], [true,undefined], [true,true,"missing"]
  ]) {
    Object.assign(one, {"use-multiple-key-exchanges":multiple,"use-standard-proposal":standard,
      "multiple-key-exchanges":{uid}});
    assert.equal(result("Q2","Phase 1").status, "unknown");
    assert.doesNotMatch(result("Q2","Phase 1").recommendation,/enable “Quantum Safe Key Exchange”/);
    assert.equal(result("Q2","Phase 1").exchange, "Unknown");
    assert.equal(result("Q2","Phase 2").exchange, "ML-KEM required");
    assert.equal(result("Q4").status, "met");
  }
});

test("both Suite-B presets pass Q4 even without custom phase data and cannot prove ML-KEM", () => {
  const { community, result, snapshot } = fixture();
  delete community["ike-phase-1"];
  delete community["ike-phase-2"];
  for (const suite of ["suite-b-gcm-128", "Suite-B-GCM-256"]) {
    community["encryption-suite"] = suite;
    for (const goal of ["readiness", "required"]) {
      snapshot.options.goal = goal;
      assert.equal(result("Q4").status, "met");
      assert.match(result("Q4").evidence, new RegExp(suite, "i"));
      assert.equal(result("Q5").status, "unknown");
      for (const phase of ["Phase 1","Phase 2"]) {
        assert.equal(result("Q2",phase).status, "unknown");
        assert.equal(result("Q2",phase).exchange, "Unknown");
      }
    }
  }
});

test("Q5 checks the explicit Phase 2 PFS flag independently for custom, preset and missing suites", () => {
  const { community, one, two, result } = fixture();
  one["ike-p2-use-pfs"] = true;
  community["ike-p2-use-pfs"] = true;
  for (const [suite, status] of [
    ["custom", "met"], ["suite-b-gcm-128", "met"], ["suite-b-gcm-256", "met"],
    ["vpn a", "unknown"], ["vpn b", "unknown"], ["suite-b-gcm-129", "unknown"], [undefined, "unknown"]
  ]) {
    community["encryption-suite"] = suite;
    for (const value of [true, false, undefined, null, "true", "false", 0, 1, {name:"private-value"}]) {
      if (value === undefined) delete two["ike-p2-use-pfs"];
      else two["ike-p2-use-pfs"] = value;
      assert.equal(result("Q4").status, status, suite);
      const pfs = result("Q5");
      if (typeof value === "boolean") {
        assert.equal(pfs.status, value ? "met" : "finding");
        assert.equal(pfs.severity, value ? "info" : "medium");
        assert.equal(pfs.title, "Phase 2 Perfect Forward Secrecy " + (value ? "Enabled" : "Disabled"));
        assert.equal(pfs.technicalDetails, "ike-phase-2.ike-p2-use-pfs = " + value);
        assert.doesNotMatch(pfs.evidence, /ike-p2-use-pfs|ike-phase-2/);
      } else {
        assert.equal(pfs.status, "unknown", String(value));
        assert.match(pfs.recommendation, /SmartConsole/);
        assert.doesNotMatch(pfs.evidence, /PFS\) is (enabled|disabled)/);
        assert.doesNotMatch(pfs.technicalDetails || "", / = (true|false)/);
        assert.doesNotMatch(JSON.stringify(pfs), /private-value/);
      }
    }
  }
});

test("Q5 explains how PFS protects past traffic and gives guidance for each setting", () => {
  const {two, result} = fixture();
  const enabled = result("Q5");
  assert.match(enabled.evidence, /Perfect Forward Secrecy \(PFS\) is enabled/);
  assert.match(enabled.evidence, /fresh, independent key exchange.*previously recorded VPN traffic/);
  assert.match(enabled.recommendation, /Keep Perfect Forward Secrecy enabled.*Phase 2 Quantum Safe Key Exchange/);

  two["ike-p2-use-pfs"] = false;
  const disabled = result("Q5");
  assert.match(disabled.evidence, /Perfect Forward Secrecy \(PFS\) is disabled/);
  assert.match(disabled.evidence, /still encrypted.*Phase 1 key exchange.*previously recorded VPN traffic/);
  assert.match(disabled.recommendation, /Enable Perfect Forward Secrecy.*Diffie-Hellman group/);
  assert.match(disabled.recommendation, /SmartConsole.*VPN Communities.*Encryption.*Phase 2.*Use Perfect Forward Secrecy/);
});

test("Q4 names the passing check and explains both presets and custom choices without changing the score", () => {
  const {community, one, result} = fixture();
  for (const suite of ["suite-b-gcm-128", "suite-b-gcm-256", "custom"]) {
    community["encryption-suite"] = suite;
    const q4 = result("Q4");
    assert.equal(q4.title, "Tunnel cryptography meets baseline");
    assert.equal(q4.status, "met");
    assert.match(q4.recommendation, /Suite-B-GCM-128.*AES-GCM-128.*SHA-256.*DH group 19/);
    assert.match(q4.recommendation, /Suite-B-GCM-256.*AES-GCM-256.*SHA-384.*DH group 20/);
    assert.match(q4.recommendation, /Custom encryption.*AES-GCM-128 or AES-GCM-256.*Phase 1 and Phase 2/);
    assert.match(q4.recommendation, /Custom DH groups.*19 \(256-bit ECP\).*20 \(384-bit ECP\).*21 \(521-bit ECP\).*PFS/);
    assert.doesNotMatch(q4.recommendation, /group 24/);
  }
  one["use-standard-proposal"] = true;
  one["diffie-hellman-group"] = "group-24";
  assert.equal(result("Q4").status, "met");
  assert.match(result("Q4").recommendation, /Confirm that both gateways support group 24/);
  one["diffie-hellman-group"] = "group-18";
  assert.equal(result("Q4").status, "finding");
  assert.equal(result("Q4").title, "Tunnel Cryptography Requires Improvement");
  assert.match(result("Q4").evidence, /Diffie-Hellman Group 18 for Phase 1/);
  assert.match(result("Q4").technicalDetails, /Phase 1.*DH Group 18/);
  assert.match(result("Q4").recommendation, /select Diffie-Hellman Group 19 or higher/);
  assert.doesNotMatch(result("Q4").recommendation, /configure AES-GCM/);
  assert.match(result("Q4").recommendation, /Suite-B-GCM-128/);
});

test("Q4 accepts either AES-GCM size in each phase independently of the inactive integrity field", () => {
  const { one, two, result } = fixture();
  one["data-integrity"] = "sha256";
  delete two["data-integrity"];
  for (const first of [128, 256]) {
    for (const second of [128, 256]) {
      one["encryption-algorithm"] = "AES-GCM-" + first;
      two["encryption-algorithm"] = "aes-gcm-" + second;
      assert.equal(result("Q4").status, "met", first + "/" + second);
    }
  }
  for (const phase of [one, two]) {
    phase["data-integrity"] = "sha384";
    phase["encryption-algorithm"] = "aes-256";
    const q4 = result("Q4");
    assert.equal(q4.status, "finding");
    const affected = phase === one ? "Phase 1" : "Phase 2";
    assert.ok(q4.evidence.includes("AES-256 for " + affected));
    assert.ok(q4.recommendation.includes("configure AES-GCM-128 or AES-GCM-256 for " + affected));
    assert.doesNotMatch(q4.evidence, /both Phase|SHA384|MKE base|slot/);
    delete phase["encryption-algorithm"];
    assert.equal(result("Q4").status, "unknown");
    phase["encryption-algorithm"] = "aes-gcm-128";
  }
});

test("Q4 requires the community DH fields even with standard fallback disabled and a strong MKE profile", () => {
  const { one, two, result } = fixture();
  for (const [phase, field] of [[one, "diffie-hellman-group"], [two, "ike-p2-pfs-dh-grp"]]) {
    for (const standard of [true, false, undefined]) {
      phase["use-standard-proposal"] = standard;
      for (const n of [1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 24]) {
        phase[field] = "group-" + n;
        const q4 = result("Q4");
        assert.equal(q4.status, n < 19 ? "finding" : "met", field + " " + n);
        if (n < 19) assert.match(q4.recommendation, /\b19\b/);
      }
      for (const invalid of [undefined, "unknown", "group-99"]) {
        phase[field] = invalid;
        assert.equal(result("Q4").status, "unknown");
      }
    }
    phase[field] = "group-19";
  }
});

test("Q4 uses the custom phase groups independently of MKE base groups, slots and profile availability", () => {
  const { profile, one, two, result } = fixture();
  one["encryption-algorithm"] = "aes-gcm-128";
  two["ike-p2-pfs-dh-grp"] = "group-20";
  two["diffie-hellman-group"] = "group-2";
  one["ike-p2-pfs-dh-grp"] = "group-5";
  const expected = result("Q4");
  assert.equal(expected.status, "met");
  assert.match(expected.evidence, /Phase 1 AES-GCM-128.*DH 19.*Phase 2 AES-GCM-256.*DH 20/);
  profile["additional-key-exchange-1-methods"] = ["ml-kem-1024"];
  for (const base of [["group-15"], ["group-20", "group-18"]]) {
    profile["key-exchange-methods"] = base;
    assert.equal(result("Q2", "Phase 1").status, "met");
    assert.deepEqual(result("Q4"), expected);
  }
  profile["additional-key-exchange-7-methods"] = ["group-18", "none"];
  assert.deepEqual(result("Q4"), expected);
  delete profile["additional-key-exchange-7-methods"];
  delete profile["additional-key-exchange-1-methods"];
  assert.equal(result("Q2", "Phase 1").status, "unknown");
  assert.deepEqual(result("Q4"), expected);
});

test("Q4 grades the Phase 2 DH group only with explicit PFS and checks the cipher either way", () => {
  const { profile, two, result } = fixture();
  two["ike-p2-pfs-dh-grp"] = "group-18";
  two["multiple-key-exchanges"] = { ...profile, uid: "other", "key-exchange-methods": ["group-17"] };
  for (const value of [false, undefined, "true"]) {
    two["ike-p2-use-pfs"] = value;
    assert.equal(result("Q4").status, "met");
    assert.doesNotMatch(result("Q4").evidence, /Phase 2.*DH/);
    assert.equal(result("Q5").status, value === false ? "finding" : "unknown");
    two["encryption-algorithm"] = "aes-256";
    assert.equal(result("Q4").status, "finding");
    assert.match(result("Q4").evidence, /AES-256 for Phase 2/);
    assert.doesNotMatch(result("Q4").technicalDetails, /Phase 2.*DH/);
    two["encryption-algorithm"] = "aes-gcm-256";
  }
  two["ike-p2-use-pfs"] = true;
  assert.equal(result("Q4").status, "finding");
  assert.match(result("Q4").technicalDetails, /Phase 2.*DH Group 18/);
  assert.match(result("Q4").evidence, /Diffie-Hellman Group 18 for Phase 2/);
  assert.doesNotMatch(result("Q4").technicalDetails, /DH Group 17|MKE/);
  assert.match(result("Q4").recommendation, /Group 19 or higher/);
  assert.equal(result("Q5").status, "met");
  two["ike-p2-pfs-dh-grp"] = "group-19";
  assert.equal(result("Q4").status, "met");
});

test("gateways and cluster members keep their own diagnostic evidence outside VPN checks", () => {
  const { snapshot, gateways, community } = fixture();
  const original = assessQuantum(snapshot);
  Object.assign(snapshot.options, {gatewayCheck:true,versionCheck:true});
  Object.assign(gateways[0], {
    type:"simple-cluster", supportIkeV2:false, version:"R81.20",
    "cluster-members":[{uid:"member",name:"Member",version:"R82.10",installedRelease:"R82.20",jumboTake:24}],
    diagnostics:[{name:"Member",sic:"communicating",value:1,release:"R82.20",take:24}]
  });
  gateways[1].type = "interoperable-device";
  delete gateways[1].supportIkeV2;
  gateways[1]["network-security-blades"]["site-to-site-vpn"] = false;
  community["center-gateways"] = [gateways[0]];
  community["satellite-gateways"] = [gateways[1]];
  assert.deepEqual(assessQuantum(snapshot), original);
});

test("gateway release evidence distinguishes a valid installed release, conflicts and unverified Takes", () => {
  assert.deepEqual(versionEvidence("R82.10","R82.20",24),{configured:"R82.10",installed:"R82.20",mismatch:true});
  for (const [configured,installed] of [["82.20","R82.20"],["R82.00","R82"],["","R82.10"]]) {
    assert.deepEqual(versionEvidence(configured,installed,24),{configured,installed,mismatch:false});
  }
  for (const take of [0,10000,null,"24"]) {
    assert.deepEqual(versionEvidence("R82.10","R82.20",take),{configured:"R82.10",installed:"",mismatch:false});
  }
});

test("Q2 combines proposal evidence and fallback scoring for the selected goal", () => {
  const { snapshot, result, one, two } = fixture();
  one["use-standard-proposal"] = true;
  assert.match(result("Q2", "Phase 1").title, /optional/);
  assert.equal(result("Q2", "Phase 1").status, "met");
  snapshot.options.goal = "required";
  const first=result("Q2","Phase 1");
  assert.equal(first.status, "finding");
  assert.equal(first.severity, "high");
  assert.equal(first.exchange, "Standard fallback allowed");
  assert.match(first.evidence,/ML-KEM-768/);
  assert.match(first.recommendation,/fallback/i);
  assert.equal(result("Q2", "Phase 2").status, "met");
  two["ike-p2-use-pfs"] = false;
  assert.equal(result("Q2", "Phase 2").status, "na");
  assert.equal(result("Q2", "Phase 2").exchange, "N/A");
  assert.equal(result("Q4").status, "met");
  assert.equal(result("Q5").status, "finding");
  delete two["ike-p2-use-pfs"];
  assert.equal(result("Q2", "Phase 2").status, "unknown");
  assert.equal(result("Q2", "Phase 2").exchange, "Unknown");
  assert.equal(result("Q5").status, "unknown");
  one["use-multiple-key-exchanges"] = false;
  assert.equal(result("Q2", "Phase 1").status, "finding");
  one["use-standard-proposal"] = false;
  assert.equal(result("Q2", "Phase 1").status, "finding");
  assert.equal(result("Q2", "Phase 1").exchange, "Unknown");
});

test("A missing profile, unrecognized algorithm or hidden preset cannot prove readiness", () => {
  const { snapshot, profile, result, community } = fixture();
  snapshot.profiles = [];
  assert.equal(result("Q2", "Phase 1").status, "unknown");
  community["ike-phase-1"]["multiple-key-exchanges"] = profile;
  assert.equal(result("Q2", "Phase 1").status, "met");
  profile["additional-key-exchange-1-methods"] = ["unexpected-algorithm"];
  assert.equal(result("Q2", "Phase 1").status, "unknown");
  community["encryption-suite"] = "vpn b";
  assert.equal(result("Q2").status, "unknown");
  assert.deepEqual(assessQuantum(snapshot).map(r=>r.check).sort(), ["Q1","Q2","Q4","Q5","X1"]);
});

test("Incomplete community IKE and DH evidence never gives a positive result for the affected check", () => {
  const { snapshot, result, community, one } = fixture();
  delete community["encryption-method"];
  assert.equal(result("Q1").status, "unknown");
  for (const goal of ["readiness", "required"]) {
    snapshot.options.goal = goal;
    const q2=result("Q2", "Phase 1");
    assert.equal(q2.status, "unknown");
    assert.equal(q2.exchange, "Unknown");
    assert.equal(q2.technicalDetails,undefined);
    assert.match(q2.recommendation,/Confirm the IKE method/);
    assert.match(q2.evidence,/ML-KEM-768/);
  }
  one["use-standard-proposal"] = true;
  snapshot.profiles = [];
  assert.equal(result("Q4").status, "met");
  delete one["diffie-hellman-group"];
  assert.equal(result("Q4").status, "unknown");
});

test("Q2 evaluates all seven MKE slots, optional NONE, distinct algorithms and legacy Kyber", () => {
  const { result, profile } = fixture();
  const slot = "additional-key-exchange-1-methods";
  profile[slot] = ["kyber-768"];
  assert.match(result("Q2", "Phase 1").title, /Kyber/);
  assert.equal(result("Q2", "Phase 1").severity, "high");
  assert.equal(result("Q2", "Phase 1").status, "finding");
  assert.equal(result("Q2", "Phase 1").exchange, "PQC required");
  profile[slot] = ["group-20"];
  assert.equal(result("Q2", "Phase 1").status, "finding");
  profile["additional-key-exchange-7-methods"] = ["ML-KEM-768", "none"];
  assert.match(result("Q2", "Phase 1").title, /optional/);
  profile["additional-key-exchange-7-methods"] = ["ML-KEM-768", "group-20"];
  // Since group-20 is already mandatory in slot 1, ML-KEM is the only valid choice.
  assert.match(result("Q2", "Phase 1").title, /required/);
  profile[slot] = ["group-19"];
  assert.equal(result("Q2", "Phase 1").status, "unknown");
});

test("granular settings never replace the community method, suite or phase proposals", () => {
  const { community, one, result, snapshot } = fixture();
  const granular = { "internal-gateway":{name:"Any"}, "external-gateway":"branch",
    "encryption-method":"ikev1 only", "encryption-suite":"custom",
    "ike-phase-1":{...one,"use-standard-proposal":true}, "ike-phase-2":{"ike-p2-use-pfs":false} };
  community["granular-encryptions"] = [granular,{...granular,"internal-gateway":"hub"}];
  assert.equal(assessQuantum(snapshot).length,6);
  assert.equal(result("Q1").status,"met");
  assert.equal(result("Q2","Phase 1").exchange,"ML-KEM required");
  assert.equal(result("Q2","Phase 2").exchange,"ML-KEM required");
  assert.equal(result("Q4").status,"met");
  assert.equal(result("Q5").status,"met");
  community["encryption-suite"]="vpn b";
  assert.equal(result("Q2").status,"unknown");
});

test("star and mesh communities get one result per check and applicable phase regardless of membership", () => {
  const { community, snapshot } = fixture();
  const mesh = {...community,uid:"mesh",name:"A mesh",type:"vpn-community-meshed"};
  delete mesh["center-gateways"];
  delete mesh["satellite-gateways"];
  delete mesh["mesh-center-gateways"];
  snapshot.communities.push(mesh);
  const labels = ["Q1","Q2Phase 1","Q2Phase 2","Q4","Q5","X1"];
  for (const count of [0,1,2,11,60]) {
    mesh.gateways = Array.from({length:count}, (_,i)=>"gateway-"+i);
    community["center-gateways"] = mesh.gateways;
    community["satellite-gateways"] = count ? ["branch"] : [];
    community["mesh-center-gateways"] = true;
    const rows = assessQuantum(snapshot);
    assert.equal(rows.length,12);
    for (const c of snapshot.communities) {
      const findings = rows.filter(r=>r.communityUid===c.uid);
      assert.deepEqual(findings.map(r=>r.check+r.phase).sort(),labels);
      assert.ok(findings.every(r=>r.status==="met" && !("peer" in r)));
    }
  }
});

test("X1 explains explicit rules and inspection when all community access checks pass", () => {
  const row = fixture().result("X1");
  assert.equal(row.title, "VPN Community Requires Explicit Access Control Rules");
  assert.deepEqual([row.status, row.severity], ["met", "info"]);
  assert.match(row.evidence, /Accept all encrypted traffic.*disabled/i);
  assert.match(row.evidence, /explicit.*Access Control/i);
  assert.match(row.evidence, /Wire Mode is disabled.*inspection/i);
  assert.match(row.evidence, /no services.*excluded/i);
  assert.match(row.recommendation, /least privilege/i);
  assert.match(row.technicalDetails, /encrypted-traffic\.enabled = false/);
  assert.doesNotMatch(row.evidence, /encrypted-traffic\.|allow-uninspected-/);
});

test("X1 names the configured star or mesh scope without assuming missing star membership", () => {
  const { community, result } = fixture();
  const accept = community["encrypted-traffic"] = { enabled: true };
  const missing = result("X1");
  assert.equal(missing.status, "finding");
  assert.doesNotMatch(missing.evidence, /all gateways|satellite gateways only|both center and satellite gateways/i);
  assert.match(missing.evidence, /Unverified settings include gateway scope/);
  accept["community-members"]="unrecognized-private-value";
  assert.deepEqual(result("X1"),missing);
  for (const members of ["satellite gateways only", "both center and satellite gateways"]) {
    accept["community-members"] = members;
    const row = result("X1");
    assert.equal(row.title, "VPN Community Allows Implied Access");
    assert.deepEqual([row.status, row.severity], ["finding", "high"]);
    assert.ok(row.evidence.includes(members));
    assert.match(row.evidence, /implied.*rule/i);
    assert.match(row.recommendation, /explicit Access Control rules/i);
    assert.match(row.recommendation, /SmartConsole.*Encrypted Traffic/i);
    assert.ok(row.technicalDetails.includes("encrypted-traffic.community-members = " + members));
  }
  community.type = "vpn-community-meshed";
  delete community["center-gateways"];
  delete community["satellite-gateways"];
  const mesh = result("X1");
  assert.match(mesh.evidence, /all gateways in this mesh community/i);
  assert.doesNotMatch(mesh.evidence, /satellite gateways/i);
});

test("X1 treats either Wire Mode flag as a risk and never equates incomplete data with disabled", () => {
  const { community, result } = fixture();
  for (const [traffic, routing, status] of [
    [true, false, "finding"], [false, true, "finding"], [true, true, "finding"],
    [true, undefined, "finding"], [undefined, false, "unknown"], [false, "false", "unknown"]
  ]) {
    community["wire-mode"] = {
      "allow-uninspected-encrypted-traffic": traffic, "allow-uninspected-encrypted-routing": routing
    };
    const row = result("X1");
    assert.equal(row.status, status);
    assert.equal(row.severity, status === "finding" ? "high" : "medium");
    assert.doesNotMatch(row.evidence, /Wire Mode is disabled/i);
    if (traffic === true) assert.match(row.technicalDetails, /wire-mode\.allow-uninspected-encrypted-traffic = true/);
    if (routing === true) assert.match(row.technicalDetails, /wire-mode\.allow-uninspected-encrypted-routing = true/);
  }
});

test("X1 reports service exclusions independently and alongside implied access and Wire Mode", () => {
  const { community, result } = fixture();
  community["excluded-services"] = [{ name: "NTP" }];
  const exclusions = result("X1");
  assert.deepEqual([exclusions.status, exclusions.severity], ["finding", "medium"]);
  assert.match(exclusions.technicalDetails, /excluded-services.*NTP/);
  assert.doesNotMatch(exclusions.evidence, /no services.*excluded/i);
  community["encrypted-traffic"] = { enabled: true, "community-members": "satellite gateways only" };
  community["wire-mode"]["allow-uninspected-encrypted-routing"] = true;
  const row = result("X1");
  assert.equal(row.status, "finding");
  for (const item of [/satellite gateways only/, /NTP/, /routing/i]) assert.match(row.evidence, item);
  delete community["encrypted-traffic"];
  delete community["excluded-services"];
  delete community["wire-mode"];
  assert.equal(result("X1").status, "unknown");
});

test("unreadable communities retain one Unknown for each check", () => {
  const { community, snapshot } = fixture();
  community.complete = false;
  const rows = assessQuantum(snapshot);
  assert.deepEqual(rows.map(r=>r.check).sort(), ["Q1","Q2","Q4","Q5","X1"]);
  assert.ok(rows.every(row=>row.status==="unknown"));
});

test("Kyber in a community stays Kyber for every gateway override combination", () => {
  const {snapshot,gateways,profile,one,result}=fixture();
  snapshot.options.gatewayCheck=true;
  snapshot.options.goal="required";
  assert.equal(result("Q2","Phase 1").exchange,"ML-KEM required");
  profile["additional-key-exchange-1-methods"]=["kyber-768"];
  const baseline=assessQuantum(snapshot);
  assert.match(result("Q2","Phase 1").title,/Kyber/);
  assert.equal(result("Q2","Phase 1").exchange,"PQC required");
  assert.equal(result("Q2","Phase 1").status,"finding");
  for (const values of [[0,0],[1,1],[1,0],[1,null]]) {
    gateways.forEach((g,i)=>{
      const value=values[i%2];
      g.diagnostics=[{name:g.name,sic:value===null?"failed":"communicating",value}];
    });
    assert.deepEqual(assessQuantum(snapshot),baseline);
  }
  one["use-standard-proposal"]=true;
  assert.equal(result("Q2","Phase 1").title,"Legacy Kyber profile");
  assert.equal(result("Q2","Phase 1").exchange,"Standard fallback allowed");
  assert.equal(result("Q2","Phase 1").severity,"high");
  assert.equal(result("Q2","Phase 2").exchange,"PQC required");
  one["use-standard-proposal"]=false;
  profile["additional-key-exchange-1-methods"].push("none");
  assert.equal(result("Q2","Phase 1").exchange,"Standard fallback allowed");
});

test("a standard proposal does not hide an alternate profile path around ML-KEM",()=>{
  const {one,profile,result}=fixture();
  one["use-standard-proposal"]=true;
  assert.equal(result("Q2","Phase 1").alternateFallback,false);
  for (const alternative of ["none","group-20","kyber-768"]) {
    profile["additional-key-exchange-1-methods"]=["ML-KEM-768",alternative];
    const finding=result("Q2","Phase 1");
    assert.equal(finding.alternateFallback,true);
    assert.match(finding.recommendation,/Review the profile/);
    assert.doesNotMatch(finding.recommendation,/disable standard fallback/);
  }
});

test("Q2 labels account for alternate IKE paths, optional choices and PFS",()=>{
  const {community,profile,two,result}=fixture();
  community["encryption-method"]="prefer ikev2 but support ikev1";
  assert.equal(result("Q2","Phase 1").title,"ML-KEM required by proposal");
  assert.equal(result("Q2","Phase 1").exchange,"Standard fallback allowed");
  assert.equal(result("Q2","Phase 1").status,"finding");
  community["encryption-method"]="ikev2 only";
  profile["additional-key-exchange-1-methods"]=["ML-KEM-768","kyber-768"];
  assert.equal(result("Q2","Phase 1").title,"ML-KEM optional");
  assert.equal(result("Q2","Phase 1").exchange,"PQC required");
  profile["additional-key-exchange-1-methods"]=["ML-KEM-768","group-20"];
  const alternate=result("Q2","Phase 1");
  assert.equal(alternate.title,"ML-KEM optional: Standard Fallback Allowed");
  assert.equal(alternate.exchange,"Standard fallback allowed");
  assert.equal(alternate.status,"met");
  assert.doesNotMatch(alternate.evidence,/sending a PQC proposal and a standard proposal/);
  assert.doesNotMatch(alternate.recommendation,/disable standard fallback/);
  two["ike-p2-use-pfs"]=false;
  assert.equal(result("Q2","Phase 2").exchange,"N/A");
  delete two["ike-p2-use-pfs"];
  assert.equal(result("Q2","Phase 2").exchange,"Unknown");
});
