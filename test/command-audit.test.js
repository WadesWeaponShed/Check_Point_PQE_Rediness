import assert from "node:assert/strict";
import test from "node:test";
import {combinedCommand,overrideCommand} from "../src/workflows/pqe/gateway.js";
import {audit} from "../scripts/audit-pqe-commands.mjs";

const configCommands=new Set(["show-vpn-communities-star","show-vpn-communities-meshed",
  "show-vpn-community-star","show-vpn-community-meshed","show-multiple-key-exchanges",
  "show-gateways-and-servers","show-simple-cluster","show-interoperable-devices"]);
const commands=new Set([...configCommands,"test-sic-status","run-script","show-task"]);

for (const version of ["v2","v2.1","v2.2"]) {
  test(version+" keeps domain gateways independent of VPN selection and gates each fixed diagnostic on SIC", async()=>{
    const result=await audit(version);
    const {reads,warnings}=result;
    assert.equal(reads.length,23);
    assert.deepEqual(new Set(reads.map(r=>r.name)),commands);
    assert.equal(warnings.some(w=>w.includes("Wire Mode")),version==="v2");
    assert.match(warnings.join(" "),/Gateway override unverified for Depot-Edge/);
    assert.equal(warnings.length,version==="v2"?2:1);
    assert.deepEqual(reads.filter(r=>r.issues.length),[]);
    assert.ok(reads.every(r=>r.version===version && r.context==="primary"));
    assert.deepEqual(reads.filter(r=>r.name==="show-vpn-community-star").map(r=>r.body.uid).sort(),["logistics","partners"]);
    const profiles=reads.filter(r=>r.name==="show-multiple-key-exchanges");
    assert.equal(profiles.length,2);
    assert.ok(profiles.some(r=>r.body.uid==="mke-by-id"));
    assert.ok(profiles.some(r=>r.body.name==="Hybrid ML-KEM 768"));
    for(const read of reads.filter(r=>configCommands.has(r.name))) {
      const discovery=read.name.startsWith("show-vpn-communities-");
      assert.equal(read.body["details-level"],discovery?"standard":"full");
      if(discovery || read.name==="show-gateways-and-servers" || read.name==="show-interoperable-devices"){
        assert.equal(read.body.limit,500);
        assert.equal(read.body.offset,0);
      }
    }
    const sic=reads.filter(r=>r.name==="test-sic-status");
    const external=reads.filter(r=>r.name==="show-interoperable-devices");
    assert.equal(external.length,1);
    assert.ok(reads.indexOf(external[0])<reads.indexOf(sic[0]));
    const scripts=reads.filter(r=>r.name==="run-script");
    const polls=reads.filter(r=>r.name==="show-task");
    // The cluster UID, external peer and unreachable gateway must never receive scripts.
    const communicating=["east","hq","standalone","west-a"];
    assert.deepEqual(sic.map(r=>r.body.uid).sort(),["depot",...communicating]);
    assert.deepEqual(scripts.map(r=>r.body.targets[0]).sort(),communicating);
    assert.equal(polls.length,4);
    for(const {body} of sic) assert.deepEqual(Object.keys(body),["uid"]);
    for(const script of scripts) {
      const uid=script.body.targets[0];
      assert.deepEqual(script.body,{
        "script-name":"PQE ML-KEM and JHF",script:combinedCommand,
        targets:[uid],timeout:30
      });
      const probe=sic.find(r=>r.body.uid===uid);
      const task=polls.find(r=>r.body["task-id"]==="task-"+uid);
      assert.deepEqual(task?.body,{"task-id":"task-"+uid,"details-level":"full"});
      assert.ok(reads.indexOf(probe)<reads.indexOf(script) && reads.indexOf(script)<reads.indexOf(task),uid);
    }
    assert.doesNotMatch(JSON.stringify(result),/fixture-only|private-fixture|password|api-key|sid|responseMessage|sic-message/);
  });
  test(version+" adding release evidence does not add requests or change diagnostic targets",async()=>{
    const current=await audit(version), legacy=await audit(version,{versionCheck:false});
    assert.deepEqual(current.reads.map(r=>[r.name,r.body.targets]),legacy.reads.map(r=>[r.name,r.body.targets]));
    assert.ok(legacy.reads.filter(r=>r.name==="run-script").every(r=>r.body.script===overrideCommand));
  });
  test(version+" configuration-only audit reuses complete simple gateway inventory and excludes diagnostics",async()=>{
    const {reads,warnings}=await audit(version,{gatewayCheck:false});
    assert.equal(reads.length,9);
    assert.deepEqual(new Set(reads.map(r=>r.name)),new Set([...configCommands].filter(name=>name!=="show-simple-cluster")));
    assert.equal(warnings.length,version==="v2"?1:0);
    assert.ok(reads.every(r=>r.version===version && r.context==="primary" && !r.issues.length));
  });
}
