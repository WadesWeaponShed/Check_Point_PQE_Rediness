import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { checkGateway, overrideCommand, overrideValue, combinedCommand, hotfixValue } from "../src/workflows/pqe/gateway.js";

const target={name:"Member A",uid:"member-a"};
const response=(output, detail={}, task={})=>({taskSummary:[{
  status:"succeeded",executions:[{targetUid:target.uid,target:target.name,status:"succeeded",output,...detail}],...task
}]});
test("only the precise response from the requested gateway yields a kernel value",()=>{
  assert.equal(overrideCommand,"fw ctl get int use_mlkem_over_kyber");
  assert.equal(overrideValue(response("use_mlkem_over_kyber = 1\n"),target),1);
  assert.equal(overrideValue(response("use_mlkem_over_kyber=0"),target),0);
  const valid="use_mlkem_over_kyber = 1";
  for (const result of [
    response("1"), response(valid+"0"), response("other_" + valid), response("Get failed."),
    response("use_mlkem_over_kyber = 2"), response(valid+"\n"+valid), response(valid,{error:"failed"}),
    response(valid,{status:"failed"}),response(valid,{target:"Other"}),response(valid,{targetUid:"member-b"}),
    response(valid,{}, {status:"in progress"}),response(valid,{}, {status:"failed"}),
    response(valid,{}, {executions:[{output:valid},{output:valid}]}),
    {output:valid}, {taskSummary:[]}, {taskSummary:[{},{}]}
  ]) assert.equal(overrideValue(result,target),null);
});
test("a fresh communicating status is the only SIC result that permits a script",async()=>{
  for(const state of ["initialized","not communicating","uninitialized","unknown","failed","waiting_for_first_connection",
    "communicating with errors","untrusted message",["communicating"],null,undefined]){
    let runs=0;
    const api={command:async()=>({"sic-status":state,"sic-message":"communicating"}),runScript:async()=>runs++};
    const row=await checkGateway(api,"s","v2.1",target,()=>{},()=>{});
    assert.equal(runs,0);
    assert.equal(row.value,null);
    assert.match(row.reason,/skipped/);
    assert.doesNotMatch(JSON.stringify(row),/untrusted message/);
  }
});

const hotfix="HOTFIX_R82_10_JUMBO_HF_MAIN\tTake:  24";
const kernel="use_mlkem_over_kyber = 0";
const info="[unrelated]\nprivate-dump\n[CPshared]\n  "+hotfix+"\n[other]\nprivate-dump";
test("CPshared parsing preserves release digits and rejects ambiguous or incomplete evidence",()=>{
  assert.deepEqual(hotfixValue(hotfix),{release:"R82.10",take:24});
  assert.deepEqual(hotfixValue("HOTFIX_R82_JUMBO_HF_MAIN Take: 1"),{release:"R82",take:1});
  assert.deepEqual(hotfixValue(" HOTFIX_R81_20_JUMBO_HF_MAIN   Take:  108\r"),{release:"R81.20",take:108});
  for (const invalid of ["",null,"R82.10",hotfix+"\n"+hotfix,hotfix+"x",hotfix.replace("MAIN","BUNDLE"),
    "HOTFIX_R82_10_JUMBO_HF_MAIN Take: 0",hotfix.replace("24","-1"),hotfix.replace("24","99999")]){
    assert.equal(hotfixValue(invalid),null);
  }
});

// Execute only the fixed shell filter against synthetic data. These two shell
// functions replace appliance commands and validate their arguments.
function filterFixture({release=info,override=kernel,getStatus=0,infoStatus=0}={}) {
  const fake=["fw() { [ \"$*\" = 'ctl get int use_mlkem_over_kyber' ] || return 5; printf '%s\\n' \"$KERNEL\"; return \"$GET_RC\"; }",
    "cpinfo() { [ \"$*\" = '-y all' ] || return 5; printf '%s\\n' \"$PACKAGES\" >&2; return \"$INFO_RC\"; }"].join("\n");
  const result=spawnSync("/bin/sh",["-c",fake+"\n"+combinedCommand],{encoding:"utf8",env:{
    PATH:"/usr/bin:/bin",KERNEL:override,PACKAGES:release,GET_RC:String(getStatus),INFO_RC:String(infoStatus)
  }});
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stderr,"");
  assert.doesNotMatch(result.stdout,/private-dump/);
  return result.stdout;
}

async function readFixture(output, detail={}, state="communicating") {
  const issues=[],scripts=[];
  const api={command:async()=>({"sic-status":state}),runScript:async (id,body)=>{
    scripts.push(body);
    return response(output,detail);
  }};
  const row=await checkGateway(api,"session","v2.2",target,()=>{},assert.fail,(_,code)=>issues.push(code),true);
  assert.equal(scripts.length,state==="communicating"?1:0);
  if (scripts.length) assert.equal(scripts[0].script,combinedCommand);
  return {row,issues};
}

test("one read-only job filters CPshared and keeps the override independent", {skip:process.platform==="win32"},async()=>{
  const output=filterFixture();
  assert.equal(output,kernel+"\n"+hotfix+"\n");
  const {row,issues}=await readFixture(output);
  assert.deepEqual(issues,[]);
  assert.deepEqual(row,{name:"Member A",sic:"communicating",value:0,reason:"",release:"R82.10",take:24,versionReason:""});
  for (const [params,code] of [
    [{release:"[other]\n"+hotfix},"cpshared_missing"],
    [{release:info+"\n"+info},"cpshared_ambiguous"],
    [{release:"[CPshared]\nprivate-dump\n"+hotfix},"hotfix_unknown"],
    [{release:"[CPshared]"},"hotfix_unknown"],
    [{infoStatus:1},"cpinfo_failed"]
  ]) {
    const failed=await readFixture(filterFixture(params));
    assert.deepEqual(failed.issues,[code]);
    assert.equal(failed.row.value,0);
    assert.equal(failed.row.take,null);
    assert.equal(failed.row.release,"");
    assert.ok(failed.row.versionReason);
  }
  for (const params of [{getStatus:1},{override:"private-dump\n"+kernel}]) {
    const bad=await readFixture(filterFixture(params));
    assert.equal(bad.row.value,null);
    assert.equal(bad.row.release,"R82.10");
    assert.equal(bad.row.take,24);
    assert.ok(bad.row.reason);
  }
});

test("a different member, bad task, extra output or unconfirmed SIC cannot supply either reading",async()=>{
  for(const [detail,extra,state] of [[{targetUid:"unrelated"}],[{error:"failed"}],[{},"\n"+hotfix],[{},"","failed"]]){
    const {row}=await readFixture(kernel+"\n"+hotfix+(extra||""),detail,state);
    assert.equal(row.value,null);
    assert.equal(row.take,null);
    assert.equal(row.release,"");
  }
});
