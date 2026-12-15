import { createHash } from "node:crypto";
import { assessQuantum, communityEvidence, versionEvidence, q4Criteria } from "./quantum.js";
import { external, gatewayAddress } from "./gateway-types.js";

const text = v => typeof v === "string" || typeof v === "number" ? String(v) : "";
const hash = data => createHash("sha256").update(JSON.stringify(data)).digest("hex").slice(0,24);
const fields = ["check","status","severity","title","subject","communityUid",
  "phase","evidence","recommendation","validation","rollback","owner"];
const rank = {finding:0, unknown:1, met:2, na:3};
const weight = {high:0,medium:1,low:2,info:3};

// The collector resolves gateway types for the entire management domain.
// Community selection limits the VPN checks, never the gateway inventory.
function gatewayInventory(gateways, gatewayCheck, versionCheck) {
  const inventory = new Map();
  for (const g of gateways) {
    const uid=text(g?.uid), name=text(g?.name);
    if (!uid && !name) continue;
    const key=uid ? "uid:"+uid : "name:"+name;
    if (inventory.has(key)) continue;
    const entry={uid,name,version:text(g.version),type:text(g.type)};
    if (external(g)) {
      entry.externallyManaged=true;
      entry.ipAddress=gatewayAddress(g);
    }
    if (gatewayCheck) {
      entry.diagnostics=(Array.isArray(g.diagnostics)?g.diagnostics:[]).map(d=>({
        name:text(d?.name), sic:text(d?.sic), reason:text(d?.reason),
        value:d?.sic==="communicating" && (d.value===0 || d.value===1) ? d.value : null,
        ...(versionCheck ? versionReading(d) : {})
      }));
    }
    inventory.set(key,entry);
  }
  return [...inventory.values()];
}

function versionReading(d) {
  const verified=d?.sic==="communicating" && versionEvidence("",d.release,d.take).installed;
  return {release:verified?d.release:"",take:verified?d.take:null,
    versionReason:text(d?.versionReason) || (verified?"":d?.sic==="communicating"?"Version unverified.":"Version check skipped.")};
}

// Resolve each community's members against the normalized domain inventory.
// The external gateway list is available independently of gateway diagnostics.
function communityGateways(community, byUid, gatewayCheck) {
  const lists = community.type==="vpn-community-star"
    ? [community["center-gateways"],community["satellite-gateways"]] : [community.gateways];
  const members=[], externalGatewayUids=[], managedGatewayUids=[], seen=new Set();
  let incomplete=false, membershipIncomplete=false;
  for (const list of lists) {
    if (!Array.isArray(list)) {
      membershipIncomplete=true;
      incomplete=true;
      continue;
    }
    for (const ref of list) {
      const uid=typeof ref==="string" ? ref : ref?.uid;
      if (seen.has(uid)) continue;
      seen.add(uid);
      const gateway=byUid.get(uid);
      if (!gateway) membershipIncomplete=true;
      else if (gateway.externallyManaged) externalGatewayUids.push(uid);
      else managedGatewayUids.push(uid);
      if (!gatewayCheck) continue;
      if (!gateway?.diagnostics.length) {
        incomplete=true;
        continue;
      }
      const cluster=/cluster/i.test(gateway.type) ? gateway.name : "";
      for (const reading of gateway.diagnostics) {
        if (reading.value===null || !reading.name) incomplete=true;
        else if (reading.value===1) members.push({name:reading.name,cluster});
      }
    }
  }
  return {
    managedGatewayUids, membershipIncomplete,
    ...(externalGatewayUids.length ? {externalGatewayUids} : {}),
    ...(gatewayCheck ? {mlKemOverrides:{members,incomplete}} : {})
  };
}

export function reportFor(snapshot, connection, reads=[]) {
  const {gateways,options} = snapshot;
  const selected = new Set(options.communityUids);
  const communities = snapshot.communities.filter(c=>selected.has(c.uid));
  const warnings = new Set([...connection.inventory.warnings, ...snapshot.warnings].map(text).filter(Boolean));
  const quantum = assessQuantum({communities,profiles:snapshot.profiles,options:{goal:options.goal}});
  // Never forward a raw object or error. This is also the export boundary.
  const findings = quantum.map(row=>{
    const f = Object.fromEntries(fields.map(k=>[k,text(row[k])]));
    if (row.cause) f.cause=text(row.cause);
    if (f.check==="Q2") f.exchange=text(row.exchange)||"Unknown";
    if (row.exchangeMethods) f.exchangeMethods=text(row.exchangeMethods);
    if (typeof row.alternateFallback==="boolean") f.alternateFallback=row.alternateFallback;
    if (row.technicalDetails) f.technicalDetails=text(row.technicalDetails);
    if (!Object.hasOwn(rank,f.status)) f.status = "unknown";
    if (!Object.hasOwn(weight,f.severity)) f.severity = "info";
    return {...f,id:hash(["community",f.communityUid,f.check,f.phase])};
  }).sort((a,b)=>rank[a.status]-rank[b.status] || weight[a.severity]-weight[b.severity]);
  const scope = {
    source:connection.demo?"sample":"management", host:connection.label, domain:connection.domain,
    version:connection.version, communityUids:[...selected].sort(), goal:options.goal, gatewayScope:"domain",vpnScope:"community"
  };
  if (options.gatewayCheck) scope.gatewayCheck=true;
  if (scope.gatewayCheck && options.versionCheck===true) scope.versionCheck=true;
  const domainGateways=gatewayInventory(gateways,scope.gatewayCheck,scope.versionCheck);
  const byUid=new Map(domainGateways.filter(g=>g.uid).map(g=>[g.uid,g]));
  const details = new Map(communities.map(c=>[c.uid,c]));
  const catalog = new Map(connection.inventory.communities.map(c=>[c.uid,c]));
  const communitiesRead = scope.communityUids.map(uid=>{
    const c=details.get(uid);
    const summary = catalog.get(uid);
    const read=!!c && c.complete!==false;
    return {uid,name:text(c?.name||summary?.name),type:text(c?.type||summary?.type),read,
      ...(read?{evidence:communityEvidence(c),...communityGateways(c,byUid,scope.gatewayCheck)}:{})};
  });
  if (communitiesRead.some(c=>!c.read)) warnings.add("Some selected communities could not be evaluated.");
  return {
    format:"checkpoint-pqe/2",createdAt:new Date().toISOString(),scope,scopeId:hash(scope),criteria:{Q4:q4Criteria},
    negotiation:"Unverified",warnings:[...warnings],reads,findings,
    inventory:{communities:communitiesRead,gateways:domainGateways}
  };
}
