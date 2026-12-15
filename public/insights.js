// The first line is specific to the finding. The remaining Q4 lines describe
// the same suite options for every community and should not affect searches.
export function recommendationAction(row) {
  return row.check==="Q4" ? row.recommendation?.split("\n",1)[0] : row.recommendation;
}

// Group shared evidence gaps without hiding a separate missing PFS flag.
export function unknownReasons(report) {
  const groups=new Map();
  for (const f of report.findings) {
    if (f.status!=="unknown") continue;
    const cause=f.cause||f.title;
    const next=recommendationAction(f);
    const key=JSON.stringify([f.communityUid,cause,next,f.cause?"":f.check]);
    if (!groups.has(key)) groups.set(key,{subject:f.subject,communityUid:f.communityUid,cause,
      next,checks:new Set(),results:0});
    const group=groups.get(key);
    group.results++;
    group.checks.add(f.check);
  }
  return [...groups.values()].map(g=>({...g,checks:[...g.checks].sort().join(", ")}))
    .sort((a,b)=>b.results-a.results);
}

export function requestStats(report) {
  const requests=report.debug?.requests||[];
  const phases={discovery:0,assessment:0};
  let failed=0;
  for (const request of requests) {
    phases[request.phase]+=request.count;
    failed+=request.failed;
  }
  return {...phases,failed,commands:new Set(requests.map(r=>r.name)).size,
    total:phases.discovery+phases.assessment,known:!!report.debug||report.scope.source==="sample"};
}

export const versionEnabled=scope=>scope?.gatewayCheck===true && scope.versionCheck===true;

// Keep the evidence as plain text for exports and comparisons. Only the
// displayed values are emphasized, including IKE methods that allow IKEv1.
const evidenceValues={
  Q1: /(?<=Community encryption-method is |encryption-method = )[^.\n]+|(?<=supportIkeV2 = )(?:true|false)|Prefer IKEv2, allow IKEv1|IKEv2 Only|VPN Communities → Select Community → Encryption → Encryption Method/g,
  Q2: /\b(?:true|false|enabled|disabled|inactive|DH \d+|(?:ML-KEM|Kyber)[ -]\d+|Suite-B-GCM-\d+|VPN Communities → Select Community → Encryption|Use Perfect Forward Secrecy|(?<=select |^)Quantum Safe Key Exchange(?=\.|$))\b/gi,
  Q4: /\b(?:Suite-B-GCM-\d+|AES(?:-GCM)?-\d+|3DES|DES|SHA-?\d+|DH (?:group )?\d+|Diffie-Hellman Group \d+(?: or higher)?|VPN Communities → Select Community → Encryption)\b/gi,
  Q5: /\b(?:enabled|disabled|true|false|VPN Communities → Select Community → Encryption → Phase 2|Use Perfect Forward Secrecy)\b/g,
  X1: new RegExp([
    /Accept all encrypted traffic|VPN Communities → Select Community → Encrypted Traffic/,
    /Wire Mode(?: routing)? is (?:enabled|disabled)|Wire Mode(?: routing)?(?! is off| allows )/,
    /satellite gateways only|both center and satellite gateways|all gateways in this mesh community/,
    /No services are excluded from VPN encryption\.|(?<=Services excluded from VPN encryption include ).+(?=\.$)/,
    /(?<= = )(?:true|false|unverified)|(?<= is )(?:enabled|disabled)\b/,
    // Inline evidence in reports created before the access rewrite.
    /(?<=Implied acceptance is |Wire Mode is )off|(?<=Implied acceptance applies to )[^.]+/,
    /(?<=Wire Mode allows )uninspected (?:traffic and routing|traffic|routing)/,
    /(?<=Excluded from encryption — ).+?(?=\. (?:Wire Mode|Unverified settings)|\.$)/
  ].map(pattern=>pattern.source).join("|"),"g")
};

export function evidenceParts({check,evidence}) {
  const values=evidenceValues[check];
  if (!values) return [evidence];
  const parts=[];
  let start=0;
  for (const match of evidence.matchAll(values)) {
    if (match.index>start) parts.push(evidence.slice(start,match.index));
    parts.push({value:match[0]});
    start=match.index+match[0].length;
  }
  if (start<evidence.length) parts.push(evidence.slice(start));
  return parts;
}

// Take numbers only compare within a release. The R82 threshold comes from
// Check Point's R82 Quantum Safe Key Exchange guide, linked in the digest.
const r82MlKemTake=41;
export const gatewayReleases=[
  {version:"R81.20 and earlier", matches:release=>Number(release.slice(1,3))<82,
    pqeSupport:"No native VPN PQC", capability:"No native post-quantum key exchange for site-to-site VPNs."},
  {version:"R82 before Take "+r82MlKemTake, matches:(release,take)=>release==="R82" && take<r82MlKemTake,
    pqeSupport:"Hybrid Kyber", capability:"Hybrid VPN key exchange uses Kyber.",
    recommendation:"Upgrade to R82 JHF Take "+r82MlKemTake+" or higher for standard ML-KEM."},
  {version:"R82 Take "+r82MlKemTake+" and higher", matches:(release,take)=>release==="R82" && take>=r82MlKemTake,
    pqeSupport:"ML-KEM supported", capability:"Adds standardized ML-KEM (FIPS 203) for site-to-site VPNs."},
  {version:"R82.10 and above", matches:release=>release==="R82.10" || release==="R82.20",
    pqeSupport:"ML-KEM supported", capability:"Includes standard ML-KEM for VPNs and hybrid X25519MLKEM768 for HTTPS Inspection."}
];

// Use only the member's validated CPshared reading. A configured cluster
// version or a kernel override cannot establish the installed capability.
export function installedEvidence(member) {
  const communicating=member.sic==="communicating";
  const confirmed=communicating && typeof member.release==="string" && /^R\d{2}(?:\.\d{1,2})?$/.test(member.release) &&
    Number.isInteger(member.take) && member.take>=1 && member.take<=9999;
  const release=confirmed?member.release:"", take=confirmed?member.take:null;
  const family=release.replace(/\.00?$/,"");
  const rule=confirmed && gatewayReleases.find(entry=>entry.matches(family,take));
  return {release,take,
    versionReason:!communicating?"Not run":member.versionReason || (confirmed?"":"No verified release and take."),
    pqeSupport:rule?.pqeSupport || (confirmed?"Unknown":"Unverified"),
    recommendation:rule?.recommendation || ""};
}

function communityMethod(evidence) {
  const method=evidence?.method||"Unknown";
  const flag=evidence?.supportIkeV2;
  return typeof flag==="boolean" ? [method,"supportIkeV2 = "+flag,flag?"":"community-ike-disabled"] : method;
}

const flagState = flag => flag === true ? "On" : flag === false ? "Off" : "Unknown";
function inactiveNote(flags) {
  if (flags?.multiple !== false || !flags.inactiveMethods?.length) return "";
  return flags.inactiveMethods.join(", ")+" configured but inactive";
}

// Custom and Suite-B return a Q2 result per phase. Other suites and
// unavailable communities have a single unresolved result.
export function communityExchanges(report) {
  const evidence=new Map(report.inventory.communities.map(c=>[c.uid,c.evidence]));
  const communities=new Map();
  for (const row of report.findings) {
    if (row.check!=="Q2") continue;
    const uid=row.communityUid;
    if (!communities.has(uid)) {
      const ev=evidence.get(uid);
      const first=inactiveNote(ev?.phase1Flags), second=inactiveNote(ev?.phase2Flags);
      communities.set(uid,{
        name:row.subject,method:communityMethod(ev),suite:ev?.suite||"Unknown",
        phase1:"Unknown",phase2:"Unknown",pfs:flagState(ev?.phase2Flags?.pfs),
        ...(first?{phase1Note:first}:{}),...(second?{phase2Note:second}:{})
      });
    }
    const result=communities.get(uid);
    if (row.phase==="Phase 1") result.phase1=row.exchange||"Unknown";
    if (row.phase==="Phase 2") result.phase2=row.exchange||"Unknown";
  }
  return [...communities.values()].sort((a,b)=>a.name.localeCompare(b.name));
}

export function communityFields(c) {
  const ev=c.evidence;
  if (!ev) return [c.name,c.type==="vpn-community-star"?"Star":"Mesh",c.read?"Read":"Unavailable","","",""];
  const value=n=>n??"missing";
  const members="centers" in ev
    ? "Centers "+value(ev.centers)+" · Satellites "+value(ev.satellites)+" · Center mesh "+value(ev.centerMesh)
    : "Mesh members "+value(ev.members);
  return [c.name,ev.command,members,ev.suite,ev.phase1+" / "+ev.phase2,value(ev.overrides)];
}

export function communityProposals(c) {
  const ev=c.evidence;
  if (!ev?.phase1Flags || !ev?.phase2Flags) return [];
  return [ev.phase1Flags,ev.phase2Flags].map((flags,i)=>{
    const note=inactiveNote(flags);
    return [c.name,communityMethod(ev),"Phase "+(i+1),note?["Off",note]:flagState(flags.multiple),
      flagState(flags.standard),i?flagState(flags.pfs):"—"];
  });
}

// Build from an explicit list of safe fields. A debug file is separate from the
// full report. Omit endpoint, timestamp and actual object labels/UIDs.
export function debugExport(report) {
  const labels=new Map();
  const alias=name=>{
    if (!name) return "";
    if (!labels.has(name)) labels.set(name,"Object "+(labels.size+1));
    return labels.get(name);
  };
  const communities=report.inventory.communities.map(c=>{
    const ev=c.evidence;
    const fields=ev?{command:ev.command,suite:ev.suite,method:ev.method,phase1:ev.phase1,phase2:ev.phase2,
      ...(typeof ev.supportIkeV2==="boolean"?{supportIkeV2:ev.supportIkeV2}:{}),
      phase1Flags:{multiple:ev.phase1Flags?.multiple,standard:ev.phase1Flags?.standard},
      phase2Flags:{multiple:ev.phase2Flags?.multiple,standard:ev.phase2Flags?.standard,pfs:ev.phase2Flags?.pfs},
      overrides:ev.overrides,centers:ev.centers,satellites:ev.satellites,centerMesh:ev.centerMesh,members:ev.members}:{};
    const target=alias(c.name||c.uid);
    if (c.uid) labels.set(c.uid,target);
    return {target,read:c.read,...fields};
  });
  const issues=(report.debug?.issues||[]).map(({phase,name,target,status,code,reason,next})=>
    ({phase,name,target:alias(target),status,code,reason,next}));
  const requests=(report.debug?.requests||[]).map(({phase,name,count,failed})=>({phase,name,count,failed}));
  return {format:"checkpoint-pqe-debug/1",apiVersion:report.scope.version,source:report.scope.source,
    vpnScope:report.scope.vpnScope,
    gatewayCheck:!!report.scope.gatewayCheck,...(versionEnabled(report.scope)?{versionCheck:true}:{}),
    gateways:report.inventory.gateways.length,communities,
    requests,issues,results:report.findings.length,unknown:unknownReasons(report).map(g=>({
      target:alias(g.communityUid),checks:g.checks,results:g.results,cause:g.cause}))};
}
