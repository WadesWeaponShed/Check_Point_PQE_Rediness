// Offline request review. The transport below has no path to a real server.
// Exercise collector requests and gated diagnostics that the in-app sample skips.
import {randomUUID} from "node:crypto";
import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {CheckPointClient} from "../src/check-point-client.js";
import {SessionManager} from "../src/session-manager.js";
import {createApplication} from "../src/server.js";
import {sampleSnapshot} from "../src/workflows/pqe/sample.js";

const versions=["v2","v2.1","v2.2"];
const options={communityUids:["partners","branches","logistics"],goal:"readiness"};

function fixture(version,versionCheck) {
  const {gateways,communities,profiles}=sampleSnapshot(options);
  const list=(items,{offset,limit})=>{
    const objects=items.slice(offset,offset+limit);
    return {total:items.length,to:offset+objects.length,objects};
  };
  if(version==="v2") {
    for(const community of communities) {
      delete community["encrypted-traffic"];
      delete community["excluded-services"];
      delete community["wire-mode"];
    }
  }
  const mesh=communities.find(c=>c.uid==="branches");
  mesh["ike-phase-2"]["multiple-key-exchanges"]={name:"Hybrid ML-KEM 768"};
  // Keep one distinct name-only reference and one UID-only reference.
  mesh["ike-phase-1"]["multiple-key-exchanges"]={uid:"mke-by-id"};
  const cluster=gateways.find(g=>g.uid==="west");
  cluster.type="simple-cluster";
  // The audit replaces the sample branch with a cluster whose task returns R82.20.
  cluster.version="R82.20";
  cluster["cluster-members"]=[{uid:"west-a",name:"West A",version:cluster.version}];
  // Simulate an interoperable peer whose address is only in the full device list.
  const devices=gateways.filter(g=>g.type==="interoperable-device").map(g=>{
    const device={...g,"ipv4-address":g["ipv4-address"] || "192.0.2.15"};
    delete g["ipv4-address"];
    return device;
  });
  const jobs=new Map();
  return (name,body)=>{
    switch(name) {
      case "show-vpn-communities-star": return list(communities.filter(c=>c.type==="vpn-community-star"),body);
      case "show-vpn-communities-meshed": return list([mesh],body);
      case "show-vpn-community-star":
      case "show-vpn-community-meshed": return communities.find(c=>c.uid===body.uid);
      case "show-gateways-and-servers": return list(gateways,body);
      case "show-interoperable-devices": return list(devices,body);
      case "show-multiple-key-exchanges": return {...profiles[0],uid:body.uid||"named-profile"};
      case "show-simple-cluster": return gateways.find(g=>g.uid===body.uid);
      case "test-sic-status": return {
        "sic-status":body.uid==="depot"?"not communicating":"communicating",
        "sic-message":"private-fixture"
      };
      case "run-script": {
        const uid=body.targets[0], taskId="task-"+uid;
        jobs.set(taskId,uid);
        return {tasks:[taskId]};
      }
      case "show-task": {
        const taskId=body["task-id"], gatewayId=jobs.get(taskId);
        if (!gatewayId) throw new Error("Unknown offline task");
        const hotfix=gatewayId==="standalone"?"HOTFIX_R82_10_JUMBO_HF_MAIN  Take: 24":"HOTFIX_R82_20_JUMBO_HF_MAIN  Take: 12";
        const output="use_mlkem_over_kyber = "+(gatewayId==="hq"?1:0)+"\n"+(versionCheck?hotfix+"\n":"");
        return {tasks:[{"task-id":taskId,status:"succeeded","task-details":[{
          gatewayId,status:"success",statusDescription:"private-fixture",
          responseMessage:Buffer.from(output).toString("base64")
        }]}]};
      }
      default: throw new Error("Missing offline fixture for "+name);
    }
  };
}

function inspect(definition,body) {
  if(!definition) return ["Command absent from bundled catalog"];
  const names=f=>[f.name,...f.alternatives];
  const valid=new Set([...definition.requiredFields,...definition.optionalFields].flatMap(names));
  const warnings=Object.keys(body).filter(key=>!valid.has(key)).map(key=>"Undocumented field "+key);
  for(const field of definition.requiredFields) {
    if(!names(field).some(key=>Object.hasOwn(body,key))) warnings.push("Missing "+names(field).join(" or "));
  }
  return warnings;
}

export async function audit(version,{gatewayCheck=true,versionCheck=gatewayCheck}={}) {
  if(!versions.includes(version)) throw new Error("Choose v2, v2.1 or v2.2.");
  const path=new URL("../public/data/check-point-api-"+version+".json",import.meta.url);
  const catalog=JSON.parse(await readFile(path,"utf8"));
  const definitions=new Map(catalog.commands.map(c=>[c.name,c]));
  const reads=[], reply=fixture(version,versionCheck);
  const readOnly=!gatewayCheck;
  class OfflineClient extends CheckPointClient {
    withSid(sid){return new OfflineClient({...this,sid});}
    async command(name,body={},pin) {
      // Session IDs are simulated context labels. Never collect authentication bodies.
      if(name==="login") {
        if(body.domain!=="Lab" || body["read-only"]!==readOnly) throw new Error("Unexpected login context");
        return {sid:"primary"};
      }
      if(name==="logout") return {};
      if(name==="show-api-versions") return {"supported-versions":[version]};
      if(pin!==version) throw new Error("Unpinned call to "+name);
      const issues=inspect(definitions.get(name),body);
      reads.push({name,context:this.sid,version:pin,body:structuredClone(body),issues});
      return structuredClone(reply(name,body));
    }
  }
  const sessions=new SessionManager({clientFactory:opts=>new OfflineClient(opts)});
  const app=createApplication(sessions);
  try {
    const {sessionId}=await app.handle("/api/login",{managementType:"mds",domain:"Lab",host:"lab.invalid",
      username:"example",password:"fixture-only-"+randomUUID(),ignoreTls:false,gatewayCheck});
    const {report}=await app.handle("/api/scan",{sessionId,options:{...options,gatewayCheck,versionCheck}});
    return {version,reads,warnings:report.warnings};
  } finally {
    await app.shutdown();
  }
}

if(process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const results=[];
  for(const version of versions) results.push(await audit(version));
  if(process.argv.includes("--json")) console.log(JSON.stringify(results,null,2));
  else {
    console.log("Offline MDS example · top-level request fields only · no network requests");
    for(const {version,reads,warnings} of results) {
      console.log(version+" · "+new Set(reads.map(r=>r.name)).size+" distinct operations · "+reads.length+" simulated requests");
      for(const read of reads) for(const issue of read.issues) console.log("  "+read.context+" / "+read.name+" — "+issue);
      for(const warning of warnings) console.log("  Coverage — "+warning);
    }
  }
  if(results.some(r=>r.reads.some(read=>read.issues.length))) process.exitCode=1;
}
