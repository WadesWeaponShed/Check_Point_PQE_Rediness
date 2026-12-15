import {workbench,el,checkTitle,statuses,priorities} from "./workbench.js";
import {categories,gatewayStatusTitle,matchingGateways,externalGatewayTitle,externalGatewaysByCommunity} from "./groups.js";
import {communityExchanges,unknownReasons,requestStats,communityFields,communityProposals,debugExport,
  versionEnabled,installedEvidence,gatewayReleases,evidenceParts,recommendationAction} from "./insights.js";
export {statuses,priorities};
const $=id=>document.getElementById(id);
const badge=(label,state)=>el("span","badge "+state,label);
const qty=(n,label)=>n+" "+label+(n===1?"":"s");
const prettyDate=iso=>new Date(iso).toLocaleString();
const count=(rows,key)=>rows.reduce((n,row)=>n+Number(row.status===key),0);
const labels=Object.keys(statuses);
const parts=(report)=>[report.scope.company,report.scope.source==="sample"?"Sample data":report.scope.host,report.scope.domain,
  "API "+report.scope.version,prettyDate(report.createdAt)].filter(Boolean).join(" · ");
const goalLabel=scope=>scope.communityUids?.length===0?"Gateway inventory only":scope.goal==="required"?"Post-quantum exchange required":"Migration readiness";
const diagnosticLabel=scope=>!scope.gatewayCheck?"Configuration only":
  (scope.source==="sample"?"Simulated gateway diagnostics":"Gateway diagnostics enabled")+
    (versionEnabled(scope)?" · Installed release and JHF take":"");
function coverageLabel({inventory}) {
  const total=inventory.communities.length, read=inventory.communities.filter(c=>c.read).length;
  const vpn=total ? read+" of "+total+" VPN "+(total===1?"community":"communities")+" read · " : "";
  return vpn+qty(inventory.gateways.length,"gateway")+" in scope";
}
function requireVpnReport(report, {allowLegacyFallback=false}={}) {
  if (report?.format==="checkpoint-pqe/1") {
    throw new Error("Older combined reports are incompatible with this VPN assessment. Choose a valid VPN-only report saved in PQE format 2.");
  }
  if (report?.format!=="checkpoint-pqe/2" || !Array.isArray(report.findings) ||
      report.findings.some(f=>!Object.hasOwn(categories,f?.check) && !(allowLegacyFallback && f?.check==="Q3"))) {
    throw new Error("Choose a valid VPN assessment saved in PQE JSON format 2.");
  }
}

// Compare gateways by identity. A cluster counts once even if multiple members
// change, and a different API ordering alone does not count as a change.
function gatewayComparison(current,previous) {
  function inventory(report) {
    if (!Array.isArray(report.inventory?.gateways)) throw new Error("Choose a PQE report with a gateway inventory.");
    const result=new Map();
    for(const g of report.inventory.gateways) {
      if (!(g?.uid || g?.name) || (g.diagnostics!=null && !Array.isArray(g.diagnostics))) {
        throw new Error("The gateway inventory is invalid.");
      }
      const members=(g.diagnostics||[]).map(d=>JSON.stringify([d?.name,d?.sic,d?.value,d?.reason,
        ...(versionEnabled(report.scope)?[d?.release,d?.take,d?.versionReason]:[])])).sort();
      result.set(g.uid?"uid:"+g.uid:"name:"+g.name,JSON.stringify([g.name,g.type,g.version,g.externallyManaged,g.ipAddress,members]));
    }
    return result;
  }
  const prior=inventory(previous);
  let added=0, changed=0;
  for(const [key,value] of inventory(current)) {
    if (!prior.has(key)) added++;
    else if (prior.get(key)!==value) changed++;
    prior.delete(key);
  }
  return "Gateways · "+added+" new · "+changed+" changed · "+prior.size+" missing (unverified)";
}

// Older reports put the X1 settings in the evidence sentence. Preserve the
// distinction between an explicit off value and an unreported setting.
function priorAccessDetails(value) {
  const scope=value.match(/^Implied acceptance applies to ([^.]+)\./)?.[1];
  const enabled=scope ? "true" : value.startsWith("Implied acceptance is off.") ? "false" : "unverified";
  const details=["encrypted-traffic.enabled = "+enabled];
  if (scope && scope!=="mesh members") {
    details.push("encrypted-traffic.community-members = "+(scope==="unspecified star members"?"unverified":scope));
  }
  const bypass=value.match(/Wire Mode allows uninspected (traffic and routing|traffic|routing) where applicable\./)?.[1];
  const otherFlag=value.includes("Wire Mode is off.") || (bypass && !value.includes("Wire Mode details")) ? "false" : "unverified";
  for (const option of ["traffic","routing"]) {
    details.push("wire-mode.allow-uninspected-encrypted-"+option+" = "+(bypass?.includes(option)?"true":otherFlag));
  }
  const excluded=value.match(/Excluded from encryption — (.+?)\.(?= Wire Mode| Unverified settings|$)/)?.[1];
  details.push("excluded-services = "+(excluded ?? (value.includes("No excluded services.")?"[]":"unverified")));
  return details.join("\n");
}

function comparableEvidence(row,other) {
  // Compare only the shared fields when one report predates Technical Details.
  // Two new reports still compare every slot, proposal switch and PFS value.
  const value=row.technicalDetails || row.evidence;
  if (Boolean(row.technicalDetails)!==Boolean(other.technicalDetails) && typeof value==="string") {
    if (row.check==="X1" && !row.technicalDetails && /^(Implied acceptance |Excluded from encryption |No excluded services\.|Wire Mode |Unverified settings include )/.test(value)) {
      return priorAccessDetails(value);
    }
    if (row.check==="Q2" && (row.exchange==="N/A" || row.exchange==="Standard only") &&
        /ike-p2-use-pfs = false|use-multiple-key-exchanges = false/.test(value)) {
      const fields=value.toLowerCase().match(/suite-b-gcm-\d+|(?:ml-kem|kyber)-\d+|ike-p2-use-pfs = false|use-multiple-key-exchanges = false|use-standard-proposal = true/g);
      return [...new Set(fields)].sort().join("\n");
    }
    if (row.check==="Q4" && row.status==="finding") {
      return value.replace(/\nPerfect Forward Secrecy — \w+$/, "").replaceAll("\n",". ")
        .replaceAll(" — "," ").replaceAll(", "," ").replaceAll("DH Group ","DH ").replaceAll("SHA-","SHA");
    }
  }
  // Earlier Q1 reports displayed the method name and optional support flag inline.
  if (row.check==="Q1" && typeof row.evidence==="string") {
    const prior=row.evidence.match(/^Community encryption-method is (IKEv2 only|Prefer IKEv2, allow IKEv1)\.( Community supportIkeV2 = true\.)?$/);
    if (prior) {
      const method=prior[1]==="IKEv2 only"?"ikev2 only":"prefer ikev2 but support ikev1";
      return "encryption-method = "+method+(prior[2]?". supportIkeV2 = true":"");
    }
  }
  if (row.technicalDetails) return row.technicalDetails;
  // Older Q5 results included an explanation after the reported flag.
  if (row.check==="Q5" && typeof row.evidence==="string") {
    return row.evidence.match(/^ike-phase-2\.ike-p2-use-pfs = (?:true|false)\b/)?.[0] ?? row.evidence;
  }
  return row.evidence;
}

export function compare(current,previous) {
  requireVpnReport(current);
  requireVpnReport(previous,{allowLegacyFallback:true});
  if (!previous.scopeId || previous.scopeId!==current.scopeId || previous.scope?.vpnScope!==current.scope?.vpnScope ||
      versionEnabled(previous.scope)!==versionEnabled(current.scope) ||
      !Number.isFinite(Date.parse(previous.createdAt)) || previous.findings.some(f=>typeof f?.id!=="string" || !Object.hasOwn(statuses,f.status))) {
    throw new Error("Choose a valid PQE JSON report from the same network, scope and settings.");
  }
  if (Date.parse(previous.createdAt)>Date.parse(current.createdAt)) throw new Error("Choose an earlier assessment.");
  // Older reports counted standard fallback separately for each phase.
  const prior=new Map(previous.findings.filter(f=>f.check!=="Q3").map(f=>[f.id,f]));
  const priorSplit=previous.findings.some(f=>f.check==="Q3");
  // Never count a scoring change as remediation.
  const q4Changed=!previous.criteria?.Q4 || previous.criteria.Q4!==current.criteria?.Q4;
  const priorPfs=new Set(previous.findings.filter(f=>f.check==="Q5").map(f=>f.communityUid));
  const changes=new Map();
  let confirmed=0;
  for (const row of current.findings) {
    const before=prior.get(row.id);
    prior.delete(row.id);
    if (!before) changes.set(row.id,"New result");
    else if (row.check==="Q2" && priorSplit) changes.set(row.id,"Criteria changed · review Q2");
    else if (row.check==="Q4" && (q4Changed || !priorPfs.has(row.communityUid))) {
      changes.set(row.id,priorPfs.has(row.communityUid)?"Criteria changed · review Q4":"Criteria changed · review Q4 and Q5");
    }
    else if (before.status!==row.status) {
      if (before.status==="finding" && row.status==="met" && !current.warnings.length) {
        confirmed++;
        changes.set(row.id,"Now meets goal");
      } else changes.set(row.id,"Previously "+statuses[before.status].toLowerCase());
    } else if (before.severity!==row.severity || before.exchange!==row.exchange ||
        comparableEvidence(before,row)!==comparableEvidence(row,before)) {
      changes.set(row.id,"Evidence changed");
    }
  }
  const summary=["Compared with "+prettyDate(previous.createdAt),gatewayComparison(current,previous)];
  if (current.findings.length || previous.findings.length) summary.push("VPN checks · "+changes.size+
    " new or changed · "+confirmed+" confirmed improvements · "+prior.size+" missing from this run (unverified)");
  return {changes,summary:summary.join(" · ")};
}

const csvValue = value=>{
  let s=String(value??"");
  if (/^(?:[\t\r\n]|\s*[=+\-@])/u.test(s)) s="'"+s;
  return '"'+s.replaceAll('"','""')+'"';
};
export function asCsv(report) {
  requireVpnReport(report);
  const base={createdAt:report.createdAt,source:report.scope.source,management:report.scope.host,company:report.scope.company,domain:report.scope.domain,
    apiVersion:report.scope.version,goal:report.scope.goal,vpnScope:report.scope.vpnScope,gatewayCheck:report.scope.gatewayCheck===true,
    ...(versionEnabled(report.scope)?{versionCheck:true}:{}),
    negotiation:report.negotiation,coverageWarnings:report.warnings.join(" | ")};
  const methods=new Map(report.inventory.communities.map(c=>[c.uid,c.evidence?.method]));
  const keys=["check","status","severity","title","subject","phase","exchange","evidence","recommendation","technicalDetails"];
  return [[...Object.keys(base),"ikeMethod",...keys].join(","),...report.findings.map(f=>[
    ...Object.values(base),methods.get(f.communityUid)||"Unknown",
    ...keys.map(k=>["recommendation","evidence","technicalDetails"].includes(k) ? f[k]?.replace(/[\r\n]+/g," ") : f[k])
  ].map(csvValue).join(","))].join("\r\n");
}

export function gatewayCsv(report) {
  requireVpnReport(report);
  const {scope}=report;
  const versions=versionEnabled(scope);
  const header=["createdAt","source","management","domain","gatewayUid","gatewayType","externallyManaged","ipAddress","gatewayOrMember",
    versions?"configuredVersion":"gatewayVersion","sic","commandOutput","details"];
  if(versions) header.push("installedRelease","jumboHotfixTake","versionReason","pqeSupport","recommendation");
  const rows=gatewayView(report,false).rows.map(row=>[
    report.createdAt,scope.source,scope.host,scope.domain,row.uid,row.type,row.externallyManaged,row.ipAddress,
    row.name,row.version,row.sic,row.output,row.reason,
    ...(versions?[row.release,row.take,row.versionReason,row.pqeSupport,row.recommendation]:[])
  ].map(csvValue).join(","));
  return [header.join(","),...rows].join("\r\n");
}

function download(report,type) {
  const json=type==="json"||type==="debug";
  const file=new Blob([json?JSON.stringify(type==="debug"?debugExport(report):report,null,2):"\ufeff"+(type==="gatewayCsv"?gatewayCsv(report):asCsv(report))],
    {type:json?"application/json":"text/csv;charset=utf-8"});
  const url=URL.createObjectURL(file);
  const link=el("a");
  link.href=url;
  link.download="PQE-"+(type==="gatewayCsv"?"gateways-":type==="debug"?"debug-":"")+report.scope.source+"-"+report.createdAt.replace(/[:.]/g,"-")+"."+(json?"json":"csv");
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

function evidenceText(value,check,evidence) {
  for (const part of evidenceParts({check,evidence})) {
    value.append(typeof part==="string"?part:el("strong","",part.value));
  }
  return value;
}

// Keep the report plain text, including the SmartConsole steps and option lists.
function appendGuidance(node,check,text) {
  for (const paragraph of text.split("\n\n")) {
    const [intro,...items]=paragraph.split("\n- ");
    node.append(evidenceText(el("p","guidance"),check,intro));
    if (items.length) {
      const list=el("ul","guidance-options");
      for (const item of items) list.append(evidenceText(el("li"),check,item));
      node.append(list);
    }
  }
}

function detailList(row,printing=false) {
  const content=document.createDocumentFragment();
  const node=el("dl","check-details");
  content.append(node);
  if (row.check==="Q1") node.classList.add("ike-details");
  if (row.check==="X1") {
    node.classList.add("access-details");
    node.append(el("dt","access-context","Why This Matters"),
      el("dd","","Although these settings are outside the scope of Post-Quantum Encryption (PQE), they are important to the overall security of your VPN community. " +
        "Encryption protects communications between VPN members, while Access Control determines which systems and services are permitted to communicate."));
  }
  const showFallback=row.check==="Q2" && row.exchange==="Standard fallback allowed" && row.technicalDetails;
  if (row.evidence) {
    const label=el("dt","","Evidence");
    if (!row.technicalDetails && row.exchange && row.status!=="na" && row.status!=="unknown") {
      label.append(" · ",el("strong","",row.exchange));
    }
    const value=el("dd","evidence");
    if (row.check==="X1") appendGuidance(value,row.check,row.evidence);
    else evidenceText(value,row.check,row.evidence);
    node.append(label,value);
  }
  let ciphers;
  if (row.recommendation) {
    const value=el("dd","recommendation");
    // Only the suite reference rows belong in the table, even for multi-paragraph guidance.
    const [action,reference]=row.check==="Q4"
      ? row.recommendation.split(/\n(?=Suite-B-GCM-128 — )/) : [row.recommendation];
    if (row.check==="Q1") evidenceText(value,row.check,action);
    else if (row.check==="X1" || action.includes("\n\n")) appendGuidance(value,row.check,action);
    else value.textContent=action;
    if (showFallback) value.append($("standardFallbackExamples").content.cloneNode(true));
    if (row.check==="Q5" && row.recommendation.includes("\n")) {
      const [action,steps]=row.recommendation.split("\n");
      value.replaceChildren(action,evidenceText(el("p","pfs-steps"),row.check,steps));
    }
    ciphers=reference;
    node.append(el("dt","","Recommendation"),value);
  }
  if (row.technicalDetails) {
    const details=el("details","technical-details");
    details.open=printing;
    details.append(el("summary","","Technical Details"),evidenceText(el("p"),row.check,row.technicalDetails));
    content.append(details);
  }
  if (ciphers) {
    const options=el("ul","tunnel-options");
    for (const line of ciphers.split("\n")) {
      const [label,description]=line.split(" — ");
      const item=el("li");
      item.append(el("strong","",label),el("span","",description));
      options.append(item);
    }
    content.append(el("h5","tunnel-options-title","Supported PQE Ciphers"),options);
  }
  return content;
}

function appendTable(node,label,heading,rows,showHeading=true) {
  if (!rows.length) return;
  const wrap=el("div","table-wrap"),table=el("table");
  function tr(fields,tag) {
    const row=el("tr");
    fields.forEach((value,i)=>{
      const [main,detail,style]=Array.isArray(value)?value:[value];
      const cell=el(tag);
      cell.append(main||main===0?main:"—");
      if (detail) cell.append(el("small",style?"cell-detail "+style:"cell-detail",detail));
      if (tag==="td") cell.dataset.label=heading[i];
      row.append(cell);
    });
    return row;
  }
  wrap.tabIndex=0;
  wrap.setAttribute("role","region");
  wrap.setAttribute("aria-label",label);
  table.createTHead().append(tr(heading,"th"));
  const body=table.createTBody();
  for(const row of rows) body.append(tr(row,"td"));
  wrap.append(table);
  if (showHeading) node.append(el("h3","",label));
  node.append(wrap);
  return wrap;
}

function appendCommunityOverrides(node,community,scope) {
  const title="Community ML-KEM overrides";
  const section=el("section","community-overrides");
  section.append(el("h5","",title));
  node.append(section);
  const result=community?.mlKemOverrides;
  const note=message=>section.append(el("p","",message));
  if (!scope.gatewayCheck) return note("Gateway diagnostics were off for this assessment.");
  if (!result) return note("Community membership was unavailable.");
  if (result.members.length) {
    const output=scope.source==="sample"?"Simulated output":"Gateway output";
    appendTable(section,title,["Gateway or member",output],
      result.members.map(({name,cluster})=>[[name,cluster],"use_mlkem_over_kyber = 1"]),false);
    note("These members use ML-KEM in place of Kyber when a Kyber proposal is active. The override does not enable Quantum Safe Key Exchange.");
  } else if (!result.incomplete) {
    return note("No members of this community have the override enabled.");
  }
  if (result.incomplete) {
    const prefix=result.members.length?"":"No enabled overrides were confirmed. ";
    note(prefix+"Some members could not be verified. See Gateway PQE Support Status.");
  }
}

function renderExternal(report,{name,rows,total}) {
  const node=el("section","gateway-status external-gateways");
  const count=rows.length===total?qty(total,"gateway"):"Showing "+rows.length+" of "+qty(total,"gateway");
  node.append(el("h2","",externalGatewayTitle),
    el("p","gateway-counts",(report.scope.source==="sample"?"Sample data · ":"")+name+" · "+count),
    el("h3","gateway-info-title","Before Enabling PQE"),
    el("p","external-guidance","Work with each external gateway’s administrator to confirm that the gateway supports post-quantum encryption (PQE). Make sure both sides are configured for IKEv2 and the same ML-KEM method. Agree on whether to allow standard fallback, then test the tunnel together before requiring PQE."));
  if (report.warnings.some(w=>/^(External gateway inventory|Gateway inventory) is incomplete|^An external gateway is missing/.test(w))) {
    node.append(el("p","notice","The gateway inventory is incomplete. Review the warnings and failed requests in API Collection."));
  }
  appendTable(node,externalGatewayTitle+" · "+name,["Name","IP Address"],
    rows.map(g=>[g.name||g.uid,g.ipAddress||"Not reported"]),false);
  node.append(el("p","diagnostic-hint","Addresses come from management. This assessment skips diagnostics on externally managed gateways."));
  if (rows.some(g=>!g.ipAddress)) {
    node.append(el("p","diagnostic-hint","For addresses marked “Not reported”, check the gateway object in SmartConsole or ask its administrator."));
  }
  return node;
}

export function gatewayView(report,canCheck,query="") {
  const enabled=report.scope.gatewayCheck===true;
  const versions=versionEnabled(report.scope);
  const sample=report.scope.source==="sample";
  const gateways=matchingGateways(report,query);
  const total=report.inventory.gateways.length;
  const filtered=gateways.length<total;
  const summaryPrefix=(sample?"Simulated · ":"")+(filtered?"Showing "+gateways.length+" of "+total+" gateways · ":"");
  if (!gateways.length && filtered) return {rows:[],summary:"No matching gateways",hint:"Clear the search to see all gateways."};
  if (!gateways.length) {
    return {rows:[],summary:summaryPrefix+"No gateways found",
      hint:"Check gateway inventory permissions and the selected management domain. See API Collection for failed requests."};
  }
  const identity=g=>({uid:g.uid,type:g.type,version:g.version,
    ...(g.externallyManaged ? {externallyManaged:true,ipAddress:g.ipAddress} : {})});
  if (!enabled) {
    const hint=canCheck
      ? "In Assessment scope, select “Check the gateway ML-KEM override” and run again for SIC and command output."
      : "For SIC and command output, log out, then log in with “Enable gateway diagnostics” selected and run the assessment.";
    const rows=gateways.map(g=>({...identity(g),name:g.name||g.uid,
      sic:"Not tested",output:"Not run",reason:"Configuration only"}));
    return {rows,summary:summaryPrefix+(filtered?"":qty(rows.length,"gateway")+" · ")+"Configuration only",hint};
  }
  let verified=0, skipped=0, installed=0, upgrades=0;
  const rows=gateways.flatMap(g=>{
    const checks=g.diagnostics?.length ? g.diagnostics :
      [{sic:"unavailable",reason:"No diagnostic evidence for this gateway."}];
    return checks.map(d=>{
      const parent=g.name||g.uid;
      const name=d.name && d.name!==parent ? d.name+" ("+parent+")" : parent;
      let output="Unknown",reason=d.reason;
      if (d.sic!=="communicating") {
        output="Not run";
        skipped++;
      } else if (d.value===0 || d.value===1) {
        // Only the normalized assignment is shown. No raw task logs are retained.
        output="use_mlkem_over_kyber = "+d.value;
        reason=d.value===1?"Kyber override on":"Kyber override off";
        verified++;
      }
      const row={...identity(g),name,sic:d.sic,output,reason};
      if (versions) {
        Object.assign(row,installedEvidence(d));
        if (row.release) installed++;
        if (row.recommendation) upgrades++;
      }
      return row;
    });
  });
  const unknown=rows.length-verified-skipped;
  const summary=summaryPrefix+[verified+" of "+qty(rows.length,versions?"override":"reading")+" verified",
    versions?installed+" of "+rows.length+(rows.length===1?" release and take verified":" releases and takes verified"):"",
    upgrades?qty(upgrades,"upgrade")+" recommended":"",
    skipped?skipped+" not run":"",unknown?(versions?qty(unknown,"unknown override"):unknown+" unknown"):""].filter(Boolean).join(" · ");
  const hint="1 replaces configured Kyber with ML-KEM. 0 leaves the override off. Check Q2 to see whether the community allows a standard exchange.";
  return {summary,hint,rows};
}

function appendDiagnostics(node,report,{canCheck=false,query="",showReference=false}={}) {
  const view=gatewayView(report,canCheck,query);
  node.append(el("h2","",gatewayStatusTitle),el("p","gateway-counts",view.summary));
  if (showReference) appendGatewayReference(node);
  const enabled=report.scope.gatewayCheck, versions=versionEnabled(report.scope);
  if (view.rows.length) {
    if (enabled) node.append($("gatewayOverrideNote").content.cloneNode(true));
    node.append(el("h3","gateway-info-title","Gateway Information"));
  }
  if (view.rows.some(row=>row.sic==="communicating")) {
    const label=report.scope.source==="sample"?"Simulated command":"Command";
    const command=el("p","gateway-command",label+(versions?"s · ":" · "));
    command.append(el("code","","fw ctl get int use_mlkem_over_kyber"));
    if (versions) command.append(" · ",el("code","","cpinfo -y all")," (CPshared)");
    node.append(command);
  } else if (view.rows.length) {
    node.append(el("p","gateway-command",enabled?"No diagnostic commands ran on the gateways shown.":"Configuration only. No gateway commands ran."));
  }
  const columns=versions ? ["Gateway or member","Configured","SIC status","ML-KEM output","Installed / JHF","PQE support"] :
    enabled ? ["Gateway or member","Gateway / cluster version","SIC status",report.scope.source==="sample"?"Simulated output":"Command output","Details"] :
      ["Gateway","Configured version","Object type"];
  const rows=view.rows.map(row=>{
    if (!enabled) return [row.name,row.version,row.externallyManaged?[row.type,"Externally managed"]:row.type];
    const cells=[row.name,row.version,row.sic];
    if (!versions) return [...cells,row.output,row.reason];
    const installed=row.release?row.release+" · Take "+row.take:row.sic==="communicating"?"Unknown":"Not run";
    return [...cells,[row.output,row.reason],[installed,row.sic==="communicating"?row.versionReason:""],
      [row.pqeSupport,row.recommendation,"gateway-upgrade"]];
  });
  const table=appendTable(node,gatewayStatusTitle,columns,rows,false);
  if (enabled) table?.classList.add("gateway-evidence");
  node.append(el("p","diagnostic-hint",view.hint));
  if (versions) {
    node.append(el("p","diagnostic-hint","Configured comes from management. PQE support uses each gateway or member’s installed release and Jumbo Hotfix take. Live tunnel negotiation remains unverified."));
  }
  if (enabled && report.inventory.gateways.some(g=>/cluster/i.test(g.type))) {
    node.append(el("p","diagnostic-hint","Cluster rows show each member’s SIC status, override and any installed release alongside the parent cluster’s configured version."));
  }
}

function appendGatewayReference(node) {
  const guide=el("details","gateway-reference");
  guide.open=true;
  const title="PQE support by version";
  guide.append(el("summary","",title));
  appendTable(guide,title,["Software version","Available capabilities"],
    gatewayReleases.map(entry=>[entry.version,entry.capability]),false);
  node.append(guide);
}

function renderExchangeSummary(report) {
  const panel=$("exchangePanel"), container=$("exchangeTable");
  const communities=communityExchanges(report);
  const standardOnly=communities.filter(c=>[c.phase1,c.phase2].includes("Standard only")).length;
  const fallback=communities.filter(c=>[c.phase1,c.phase2].includes("Standard fallback allowed")).length;
  const unresolved=communities.filter(c=>[c.phase1,c.phase2].includes("Unknown")).length;
  const pfsOff=communities.filter(c=>c.pfs==="Off").length;
  const pfsUnknown=communities.filter(c=>c.pfs==="Unknown").length;
  panel.open=false;
  panel.hidden=!communities.length;
  container.replaceChildren();
  $("exchangeCounts").textContent=[communities.length+(communities.length===1?" community":" communities"),
    standardOnly?standardOnly+" with a standard-only phase":"",fallback?fallback+" with standard fallback":"",
    unresolved?unresolved+" with unknown proposals":"",
    pfsOff?pfsOff+" with PFS off":"",pfsUnknown?pfsUnknown+" with PFS unverified":""].filter(Boolean).join(" · ");
}

function appendExchangeTable(node,report,showHeading=false) {
  if (!showHeading) node.append(el("p","subtle","Q2 shows enabled exchange options for each phase. A saved ML-KEM profile can be inactive. “PQC required” can include Kyber. Q4 reviews the suite and Q5 checks PFS separately. Live negotiation remains unverified."));
  appendTable(node,"Key exchange by community",["VPN community","IKE method","Encryption suite","Phase 1","Phase 2","Phase 2 PFS"],
    communityExchanges(report).map(c=>[c.name,c.method,c.suite,[c.phase1,c.phase1Note],[c.phase2,c.phase2Note],c.pfs]),showHeading);
}

function debugLabel(report) {
  const {total,failed,commands,known}=requestStats(report);
  if (!known) return "Request counts unavailable";
  if (report.scope.source==="sample") return "Offline sample · 0 API requests";
  return [qty(total,"API request"),qty(commands,"distinct command"),failed+" failed"].join(" · ");
}

function appendCollection(node,report) {
  const stats=requestStats(report);
  const requests=report.debug?.requests||[], issues=report.debug?.issues||[];
  const causes=unknownReasons(report);
  const {communities}=report.inventory;
  node.append(el("h3","",debugLabel(report)));
  if (report.scope.source==="sample") {
    node.append(el("p","subtle","Fictional data. The sample simulates gateway readings locally."));
  } else if (stats.known) {
    node.append(el("p","subtle",stats.discovery+" discovery requests at sign-in · "+stats.assessment+
      " assessment requests this run. Each page and task poll counts separately. Login and logout are excluded."));
  }
  appendTable(node,"Request and validation issues",["Command and stage","Target","HTTP / code","Reason","Next step"],
    issues.map(i=>[i.name+" · "+i.phase,i.target,[i.status,i.code].filter(Boolean).join(" · "),i.reason,i.next]));
  if (report.findings.length) {
    node.append(el("p","subtle",qty(report.findings.length,"VPN check")+" calculated locally. A successful API reply can still leave a check unknown."));
  }
  appendTable(node,"Why checks are unknown",["Community","Evidence gap","Checks","Results","Next step"],
    causes.map(g=>[g.subject,g.cause,g.checks,g.results,g.next]));
  appendTable(node,"Community evidence",["Community","Detail command","Membership","Encryption suite","Phase 1 / 2","Overrides"],
    communities.map(communityFields));
  if (communities.length) node.append(el("p","subtle","Membership shows returned list sizes. Missing means the field was unavailable. Phase columns show whether ike-phase-1 and ike-phase-2 contained settings."));
  const proposals=communities.flatMap(communityProposals);
  if (proposals.length) {
    appendTable(node,"Community IKE settings",["Community","IKE method","Phase","Multiple key exchanges","Standard proposal","PFS"],proposals);
    node.append(el("p","subtle","If Multiple key exchanges is Off, open the VPN community in SmartConsole and enable “Quantum Safe Key Exchange” under Encryption. Q5 checks PFS separately. Verify missing flags and granular overrides in SmartConsole."));
  }
  appendTable(node,"API requests",["Stage","Command","Requests","Failed"],
    requests.map(r=>[r.phase,r.name,r.count,r.failed]));
}

function printReport(report,fullDetails=false) {
  const view=$("printView");
  view.replaceChildren(el("h1","","Check Point PQE"),el("p","",parts(report)),
    el("p","",goalLabel(report.scope)+" · "+coverageLabel(report)),
    el("p","",diagnosticLabel(report.scope)+" · Negotiation unverified."));
  if (report.findings.length) view.append(el("p","",labels.map(k=>count(report.findings,k)+" "+statuses[k]).join(" · ")));
  for(const warning of report.warnings) view.append(el("p","notice",warning));
  appendExchangeTable(view,report,true);
  appendDiagnostics(view,report);
  view.append(el("h2","","API Collection"));
  appendCollection(view,report);
  const external=externalGatewaysByCommunity(report);
  const byCommunity=new Map(report.inventory.communities.map(c=>[c.uid,[]]));
  for (const row of report.findings) byCommunity.get(row.communityUid)?.push(row);
  for (const community of report.inventory.communities) {
    const rows=byCommunity.get(community.uid);
    const section=el("section","printed-community");
    const name=community.name||community.uid;
    section.append(el("h2","",name));
    if (!fullDetails) {
      appendTable(section,"VPN outcomes · "+name,["Check","Outcome","Status","Recommendation"],
        rows.map(row=>[[row.check,row.phase].filter(Boolean).join(" · "),row.cause||checkTitle("span",row.title),
          statuses[row.status]+" · "+priorities[row.severity],recommendationAction(row)]),false);
    } else {
      const firstProposal=rows.find(row=>row.check==="Q2");
      for (const row of rows) {
        const article=el("article");
        article.append(checkTitle("h3",row.check+" · "+row.title),
          el("strong","",[row.subject,row.phase,statuses[row.status],priorities[row.severity]].filter(Boolean).join(" · ")),
          detailList(row,true));
        if (row===firstProposal) appendCommunityOverrides(article,community,report.scope);
        section.append(article);
      }
    }
    if (external.has(community.uid)) section.append(renderExternal(report,external.get(community.uid)));
    view.append(section);
  }
  view.hidden=false;
  window.addEventListener("afterprint",()=>{view.hidden=true;view.replaceChildren();},{once:true});
  window.print();
}

function renderInventory(report) {
  const node=$("inventory");
  node.replaceChildren(el("p","",parts(report)+" · "+goalLabel(report.scope)));
  appendCollection(node,report);
  appendTable(node,"Gateway inventory",["Name","Gateway / cluster version","Type","UID"],
    report.inventory.gateways.map(g=>[g.name,g.version,g.type,g.uid]));
  const save=el("button","","Save redacted debug JSON");
  save.type="button";
  save.onclick=()=>download(report,"debug");
  node.append(save,el("p","subtle","The debug file replaces object names with aliases and excludes credentials, server addresses, UIDs and raw responses. Review before sharing."));
}

export function reportController() {
  let report, comparison, inventoryReady=false;
  let gatewayChecksAllowed=false;
  const bench=workbench(rowView,renderGateways,renderExternal), menu=$("exportMenu");
  function renderGateways(current,query) {
    const node=el("section","gateway-status");
    appendDiagnostics(node,current,{canCheck:gatewayChecksAllowed,query,showReference:true});
    return node;
  }

  function rowView(row) {
    const node=el("details","check-card"),summary=el("summary","check-card-summary");
    const head=el("div","check-card-head"),title=el("div","check-card-title-wrap");
    title.append(el("p","check-id",[row.check,row.subject,row.phase].filter(Boolean).join(" · ")),
      checkTitle("h4",row.title));
    const badges=el("div","badge-stack");
    const delta=comparison?.changes.get(row.id);
    const state={finding:"needs-review",met:"pass",unknown:"unknown",na:"informational"};
    badges.append(badge(statuses[row.status],state[row.status]));
    if(row.severity!=="info") badges.append(badge(priorities[row.severity],"severity-"+row.severity));
    if(delta) badges.append(badge(delta,"manual"));
    head.append(title,badges);
    summary.append(head);
    const content=el("div","check-card-body");
    content.append(detailList(row));
    if (row.check==="Q2") {
      const community=report.inventory.communities.find(c=>c.uid===row.communityUid);
      appendCommunityOverrides(content,community,report.scope);
    }
    node.append(summary,content);
    node.open=true;
    return node;
  }

  function showComparison(){
    $("comparison").hidden=!comparison;
    $("comparison").textContent=comparison?.summary||"";
  }

  function show(next,canCheck) {
    requireVpnReport(next);
    const previous=report;
    comparison=undefined;
    report=next;
    if(previous?.scopeId===report.scopeId) {
      comparison=compare(report,previous);
    }
    const {warnings}=report;
    $("evidence").open=false;
    $("inventory").replaceChildren();
    inventoryReady=false;
    $("resultScope").textContent=goalLabel(report.scope)+" · "+coverageLabel(report)+" · "+diagnosticLabel(report.scope)+" · Negotiation unverified.";
    gatewayChecksAllowed=canCheck;
    const reasons=unknownReasons(report).length;
    const issues=report.debug?.issues.length||0;
    $("debugSummary").textContent=["API Collection",debugLabel(report),issues?qty(issues,"diagnostic issue"):"",
      reasons?qty(reasons,"reason")+" for unknown checks":"","View details ↓"].filter(Boolean).join(" · ");
    $("csv").disabled=$("printAll").disabled=!report.findings.length;
    $("gatewayCsv").disabled=!report.inventory.gateways.length;
    renderExchangeSummary(report);
    $("coverage").hidden=!warnings.length;
    $("coverage").replaceChildren();
    if (warnings.length) {
      const list=el("ul");
      for(const warning of warnings) list.append(el("li","",warning));
      $("coverage").append(el("strong","","Partial coverage"),list);
    }
    $("results").hidden=false;
    $("reportButton").disabled=false;
    bench.show(report);
    showComparison();
  }

  function clear() {
    report=comparison=undefined;
    bench.clear();
    $("results").hidden=true;
    menu.open=false;
    menu.inert=$("reportButton").disabled=true;
    $("reports").close();
    for(const id of ["inventory","debugSummary","coverage","printView","reportContext","resultScope","comparison","importStatus","exchangeTable","exchangeCounts"]) $(id).replaceChildren();
    $("import").value="";
  }
  function showInventory() {
    if (report && !inventoryReady) {
      renderInventory(report);
      inventoryReady=true;
    }
  }
  $("evidence").addEventListener("toggle",()=>{if ($("evidence").open) showInventory();});
  $("apiLink").onclick=$("debugSummary").onclick=()=>{
    // The inventory needs its final height before calculating the scroll target.
    showInventory();
    $("evidence").open=true;
    $("commandPanel").scrollIntoView({block:"start"});
    $("evidence").querySelector("summary").focus({preventScroll:true});
  };
  $("exchangePanel").addEventListener("toggle",()=>{
    const node=$("exchangeTable");
    if ($("exchangePanel").open && report && !node.childElementCount) appendExchangeTable(node,report);
  });

  document.addEventListener("click",event=>{
    if(!menu.contains(event.target) || event.target.closest("button")) menu.open=false;
  });
  document.addEventListener("keydown",event=>{
    if(event.key==="Escape" && menu.open) {
      menu.open=false;
      menu.querySelector("summary").focus();
    }
  });
  $("reportButton").onclick=()=>{
    $("reportContext").textContent=parts(report)+" · "+goalLabel(report.scope)+" · "+diagnosticLabel(report.scope)+" · "+coverageLabel(report)+" · "+qty(report.findings.length,"VPN check");
    $("importStatus").textContent="";$("import").value="";$("forget").hidden=!comparison;
    $("reports").showModal();
  };
  for(const type of ["json","csv","gatewayCsv","debug"]) $(type).onclick=()=>download(report,type);
  $("print").onclick=()=>printReport(report);
  $("printAll").onclick=()=>printReport(report,true);
  $("forget").onclick=()=>{comparison=undefined;showComparison();bench.draw();$("reports").close();};
  $("import").onchange=async()=>{
    const file=$("import").files[0], active=report;
    if(!file) return;
    try {
      if(file.size>100_000_000) throw new Error("Choose a report smaller than 100 MB.");
      const old=JSON.parse(await file.text());
      if(!report || active!==report) return;
      comparison=compare(report,old);
      showComparison();bench.draw();$("reports").close();
    } catch(error) {
      $("importStatus").textContent=error instanceof SyntaxError?"This file is not valid JSON.":error.message;
    }
  };
  return {show,clear,current:()=>report};
}
