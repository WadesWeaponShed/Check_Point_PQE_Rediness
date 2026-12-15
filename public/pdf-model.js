import { externalGatewaysByCommunity } from "./groups.js";

// Keep the assessment's verdicts. Build the compact report from normalized
// settings rather than parsing the long-form evidence or any raw API fields.
const order = ["Q1","Q2","Q4","Q5","X1"];
const labels = {Q1:"IKE version",Q2:"Key exchange",Q4:"Encryption",Q5:"Phase 2 PFS",X1:"Access control"};
const byName = (a,b)=>a.name.localeCompare(b.name);
const unknown = (setting,action)=>({short:"Unverified",setting,action});
const reviewProfile = "Review the exchange profile and available methods before requiring ML-KEM.";

// A standard proposal can coexist with an alternate path through the profile.
// Show a change only when removing that phase's proposal would require ML-KEM.
function fallbackTargets(phases,ev,topology) {
  if (!topology || ev?.suite!=="Custom" || ev.method!=="IKEv2 only" || ev.supportIkeV2===false) return [];
  return phases.filter(f=>{
    const flags=f.phase==="Phase 1" ? ev.phase1Flags :
      f.phase==="Phase 2" && ev.phase2Flags?.pfs===true ? ev.phase2Flags : null;
    return flags?.multiple===true && flags.standard===true && f.alternateFallback===false &&
      (f.status==="met" || f.status==="finding") && f.exchange==="Standard fallback allowed" &&
      f.exchangeMethods?.includes("ML-KEM") && !f.exchangeMethods.includes("Kyber");
  });
}

function phaseEvidence(f,ev,canDisableFallback) {
  const phase=f.phase==="Phase 1" ? ev.phase1Flags : ev.phase2Flags;
  if (!f.phase) return unknown("Exchange settings unverified for this suite.","Verify the suite and both exchanges in SmartConsole.");
  if (f.status==="na") return {short:"Not applicable",setting:"No separate exchange because PFS is off.",
    action:"Review Phase 2 PFS with all members."};
  if (f.status==="unknown") return unknown(f.cause || "Exchange settings could not be verified.",
    "Verify the IKE method, exchange profile and fallback settings.");
  if (phase?.multiple===false) {
    const saved=phase.inactiveMethods?.join(", ");
    return {short:"Disabled",setting:(saved ? saved+" inactive. " : "")+"Quantum Safe Key Exchange is off.",
      action:"Confirm member support and enable Quantum Safe Key Exchange."};
  }
  if (ev.supportIkeV2===false || ev.method==="IKEv1 only") {
    return {short:"IKEv2 unavailable",setting:"The community does not allow IKEv2 for this exchange.",
      action:"Verify IKEv2 support and require IKEv2 only."};
  }
  const methods=f.exchangeMethods || "";
  if (!methods.includes("ML-KEM")) {
    const legacy=methods==="Kyber";
    return {short:legacy?"Legacy Kyber":"Standard only",
      setting:legacy ? "The profile offers Kyber without ML-KEM." : "No post-quantum method in the active profile.",
      action:"Confirm gateway compatibility and choose an ML-KEM profile."};
  }
  const required=f.exchange==="ML-KEM required";
  const fallback=f.exchange==="Standard fallback allowed";
  const short=required ? "ML-KEM required" : fallback ? "Fallback allowed" : "PQC required";
  const standard=phase.standard ? "Standard fallback is allowed." : "Standard fallback is off.";
  const setting=required ? methods+" required. "+standard :
    fallback && !phase.standard ? methods+" offered. Another path permits a standard exchange." :
    fallback ? methods+" optional. "+standard : methods+" offered. PQC is required.";
  const action=methods.includes("Kyber") ? "Check compatibility with Kyber and confirm ML-KEM support." :
    ev.method!=="IKEv2 only" ? "Require IKEv2 only after confirming member support." :
    required ? "Confirm the negotiated method during establishment and renewal." :
    canDisableFallback ? "Confirm all members support ML-KEM before disabling standard fallback." : reviewProfile;
  return {short,setting,action};
}

function tunnelEvidence(f,ev) {
  const setting=ev.tunnel?.map(({cipher,dh},i)=>{
    const needsGroup=i===0 || ev.phase2Flags?.pfs===true;
    return "Phase "+(i+1)+" uses "+cipher+(needsGroup ? ", DH "+(dh??"unverified") : "")+".";
  }).join(" ") || ev.suite+" preset";
  if (f.status==="unknown") return unknown(ev.tunnel ? setting : "Suite settings unverified.",
    "Verify the encryption suite, both ciphers and applicable DH groups.");
  if (f.status==="finding") return {short:"Below baseline",setting,
    action:"Use Suite-B-GCM-128 or 256, or AES-GCM-128 or 256 with DH Group 19 or higher."};
  return {short:"Meets baseline",setting,action:"Retain the current encryption suite."};
}

function accessEvidence(f,{access}) {
  if (!access || f.status==="unknown") return unknown("Access settings are incomplete.",
    "Verify implied access, Wire Mode and service exclusions.");
  const {implied,scope,traffic,routing,excluded}=access;
  const wire=traffic===true || routing===true;
  const short=implied ? "Implied access" : wire ? "Wire Mode on" : excluded ? "Excluded services" : "Explicit rules";
  const accept=implied ? "Implied access for "+(scope || "unverified scope")+"." :
    implied===false ? "Implied access off." : "Implied access unverified.";
  const inspection=wire ? "Wire Mode on." : traffic===false && routing===false ? "Wire Mode off." : "Wire Mode unverified.";
  const services=excluded===null ? "Exclusions unverified." : excluded===0 ? "No exclusions." :
    excluded+" excluded service"+(excluded===1?"":"s")+".";
  const actions=[];
  if (implied) actions.push("Test explicit access rules before turning off implied access.");
  if (wire) actions.push("Review trusted interfaces and routes before disabling Wire Mode.");
  if (excluded) actions.push("Review VPN encryption exceptions.");
  return {short,setting:[accept,inspection,services].join(" "),
    action:actions.join(" ") || "Retain explicit access rules and leave Wire Mode off."};
}

function checkEvidence(f,community,canDisableFallback) {
  const ev=community.evidence;
  if (!community.read || !ev) return unknown("Community details unavailable.","Check community read permissions and retry.");
  switch (f.check) {
    case "Q1":
      if (f.status==="unknown") return unknown("IKE method unverified.","Verify the community IKE method.");
      if (ev.supportIkeV2===false) return {short:"IKEv2 disabled",setting:"IKEv2 support is disabled.",
        action:"Confirm member compatibility and enable IKEv2 only."};
      return {short:f.status==="met" ? "IKEv2 only" : ev.method==="IKEv1 only" ? "IKEv1 only" : "IKEv1 allowed",
        setting:ev.method,action:f.status==="met" ? "Keep IKEv2 only." : "Confirm all members support IKEv2 and require IKEv2 only."};
    case "Q2": return phaseEvidence(f,ev,canDisableFallback);
    case "Q4": return tunnelEvidence(f,ev);
    case "Q5":
      if (f.status==="unknown") return unknown("Perfect Forward Secrecy unverified.","Verify the Phase 2 PFS setting.");
      return f.status==="met"
        ? {short:"Enabled",setting:"Perfect Forward Secrecy is enabled.",action:"Keep Perfect Forward Secrecy enabled."}
        : {short:"Disabled",setting:"Perfect Forward Secrecy is disabled.",action:"Confirm DH group support and enable Perfect Forward Secrecy."};
    case "X1": return accessEvidence(f,ev);
  }
}

// Only two affirmative phase results can establish a both-phase requirement.
// A gateway override never upgrades a community's configured exchange.
function exchangeState(phases,ev) {
  if (phases.length!==2 || phases.some(f=>f.status==="unknown")) return "unknown";
  const active=phases.filter(f=>f.status!=="na");
  if (active.length && active.every(f=>(f.phase==="Phase 1" ? ev.phase1Flags : ev.phase2Flags)?.multiple===false)) return "disabled";
  if (active.length!==2 || !active.every(f=>f.exchangeMethods?.includes("ML-KEM"))) return "other";
  if (active.every(f=>f.exchange==="ML-KEM required")) return "required";
  if (active.every(f=>f.exchange==="ML-KEM required" || f.exchange==="Standard fallback allowed")) return "optional";
  return "other";
}

function describe(c) {
  const {checks,members,external,exchange}=c;
  const review=checks.filter(check=>check.status==="finding");
  const high=review.find(check=>check.severity==="high");
  const missing=checks.find(check=>check.status==="unknown");
  const upgrade=members.find(g=>g.recommendation || g.pqeSupport==="No native VPN PQC");
  const failed=members.find(g=>g.sic==="not communicating");
  const statements={
    required:"Both phases require ML-KEM. Standard fallback is disabled.",
    optional:"Standard fallback allows a connection without post-quantum protection.",
    disabled:"Quantum Safe Key Exchange is off. The community cannot use saved post-quantum methods.",
    unknown:"The community’s key exchange settings could not be fully verified.",
    other:"Review the individual exchange settings for each phase."
  };
  if (!c.read) return {summary:"Community details could not be read.",priority:"Verify read permissions and repeat the assessment."};
  const note=high?.check==="X1" ? " The high-priority finding concerns access control." :
    upgrade ? " A managed member needs an upgrade." : review.length ? " "+review.length+(review.length===1?" check needs":" checks need")+" review." : "";
  const priority=high?.action || (failed && "Restore communication with "+failed.name+" and repeat diagnostics.") ||
    (upgrade && "Upgrade "+upgrade.name+" and verify ML-KEM support.") ||
    review[0]?.action || missing?.action ||
    (external.length && "Confirm ML-KEM support with the external administrator.") ||
    (c.membershipIncomplete && "Verify the full membership and gateway capabilities.") ||
    (c.fallbackPhases.length ? "Confirm member support before disabling standard fallback." :
      exchange==="optional" ? reviewProfile : "Confirm negotiated ML-KEM during tunnel establishment and renewal.");
  return {summary:statements[exchange]+note,priority};
}

function groupBy(rows,field) {
  const groups=new Map();
  for (const row of rows) {
    if (!groups.has(row[field])) groups.set(row[field],[]);
    groups.get(row[field]).push(row);
  }
  return groups;
}

export function pdfModel(report,gatewayRows) {
  const counts={met:0,finding:0,unknown:0,na:0};
  for (const f of report.findings) counts[f.status]++;
  const findings=groupBy(report.findings,"communityUid");
  const managed=groupBy(gatewayRows,"uid");
  const peers=externalGatewaysByCommunity(report);
  const communities=report.inventory.communities.map(c=>{
    const rows=findings.get(c.uid)||[];
    const type=c.type==="vpn-community-star" ? "Star" : c.type==="vpn-community-meshed" ? "Mesh" : "VPN";
    const topology=type==="Star" ? "star" : type==="Mesh" ? "meshed" : "";
    const ev=c.evidence;
    const phases=rows.filter(f=>f.check==="Q2");
    const targets=c.read ? fallbackTargets(phases,ev,topology) : [];
    const checks=rows.map(f=>({
      label:f.phase || labels[f.check],check:f.check,phase:f.phase,status:f.status,severity:f.severity,
      ...checkEvidence(f,c,targets.includes(f))
    })).sort((a,b)=>order.indexOf(a.check)-order.indexOf(b.check) || a.phase.localeCompare(b.phase));
    const members=(c.managedGatewayUids||[]).flatMap(uid=>managed.get(uid)||[]);
    const external=(peers.get(c.uid)?.rows||[]).map(g=>({name:g.name||"Unnamed gateway",ipAddress:g.ipAddress||"Not reported"}));
    const memberCount=type==="Star" ? (Number.isInteger(ev?.centers) && Number.isInteger(ev?.satellites) ? ev.centers+ev.satellites : null) : ev?.members??null;
    const community={uid:c.uid,name:c.name||"Unnamed community",type,topology,read:c.read,members,external,memberCount,
      membershipIncomplete:!c.read || c.membershipIncomplete!==false,checks,
      fallbackPhases:targets.map(f=>f.phase==="Phase 1"?1:2).sort(),
      exchange:exchangeState(phases,ev)};
    return {...community,...describe(community)};
  }).sort(byName);
  return {communities,gateways:gatewayRows,counts};
}
