import {workbench,el,checkTitle,statuses,priorities} from "./workbench.js";
import {categories,gatewayStatusTitle,matchingGateways,externalGatewayTitle} from "./groups.js";
import {communityExchanges,unknownReasons,requestStats,communityFields,communityProposals,debugExport,
  versionEnabled,installedEvidence,gatewayReleases,evidenceParts} from "./insights.js";
export {statuses,priorities};
const $=id=>document.getElementById(id);
const badge=(label,state)=>el("span","badge "+state,label);
const qty=(n,label)=>n+" "+label+(n===1?"":"s");
const prettyDate=iso=>new Date(iso).toLocaleString();
const parts=(report)=>[report.scope.company,report.scope.source==="sample"?"Sample data":report.scope.host,report.scope.domain,
  "API "+report.scope.version,prettyDate(report.createdAt)].filter(Boolean).join(" · ");
const diagnosticLabel=scope=>!scope.gatewayCheck?"Configuration only":
  (scope.source==="sample"?"Simulated gateway diagnostics":"Gateway diagnostics enabled")+
    (versionEnabled(scope)?" · Installed release and JHF take":"");
function coverageLabel({inventory}) {
  const total=inventory.communities.length, read=inventory.communities.filter(c=>c.read).length;
  const vpn=total ? read+" of "+total+" VPN "+(total===1?"community":"communities")+" read · " : "Gateway inventory only · ";
  return vpn+qty(inventory.gateways.length,"gateway")+" in scope";
}
function requireVpnReport(report) {
  if (report?.format!=="checkpoint-pqe/2" || !Array.isArray(report.findings) ||
      report.findings.some(f=>!Object.hasOwn(categories,f?.check))) {
    throw new Error("The assessment returned an unsupported report format.");
  }
}

function downloadFile(report,file,prefix,extension) {
  const url=URL.createObjectURL(file);
  const link=el("a");
  link.href=url;
  link.download="PQE-"+prefix+report.scope.source+"-"+report.createdAt.replace(/[:.]/g,"-")+"."+extension;
  try {
    document.body.append(link);
    link.click();
  } finally {
    link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
}

function downloadJson(report,redacted=false) {
  const data=redacted?debugExport(report):report;
  const file=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});
  downloadFile(report,file,redacted?"debug-":"","json");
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

function detailList(row) {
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
  const showFallback=row.check==="Q2" && row.exchange==="Standard fallback allowed" && row.technicalDetails && !row.alternateFallback;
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

function gatewayReadings(scope,gateways) {
  const versions=versionEnabled(scope);
  const identity=g=>({uid:g.uid,type:g.type,version:g.version});
  if (scope.gatewayCheck!==true) {
    const rows=gateways.map(g=>({...identity(g),name:g.name||g.uid,
      sic:"Not tested",output:"Not run",reason:"Configuration only"}));
    return {rows};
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
  return {rows,verified,skipped,installed,upgrades};
}

export function gatewayView(report,canCheck,query="") {
  const gateways=matchingGateways(report,query);
  const total=query.trim()?matchingGateways(report).length:gateways.length;
  const filtered=gateways.length<total;
  const summaryPrefix=(report.scope.source==="sample"?"Simulated · ":"")+(filtered?"Showing "+gateways.length+" of "+total+" gateways · ":"");
  if (!gateways.length && filtered) return {rows:[],summary:"No matching gateways",hint:"Clear the search to see all managed gateways."};
  if (!gateways.length) {
    return {rows:[],summary:summaryPrefix+"No managed gateways found",
      hint:report.inventory.gateways.length
        ? "The inventory contains only externally managed gateways. Look for them under their VPN communities."
        : "Check gateway inventory permissions and the selected management domain. See API Collection for failed requests."};
  }
  const {rows,verified,skipped,installed,upgrades}=gatewayReadings(report.scope,gateways);
  if (report.scope.gatewayCheck!==true) {
    const hint=canCheck
      ? "In Assessment scope, select “Check the gateway ML-KEM override” and run again for SIC and command output."
      : "For SIC and command output, log out, then log in with “Enable gateway diagnostics” selected and run the assessment.";
    return {rows,summary:summaryPrefix+(filtered?"":qty(rows.length,"gateway")+" · ")+"Configuration only",hint};
  }
  const versions=versionEnabled(report.scope);
  const unknown=rows.length-verified-skipped;
  const summary=summaryPrefix+[verified+" of "+qty(rows.length,versions?"override":"reading")+" verified",
    versions?installed+" of "+rows.length+(rows.length===1?" release and take verified":" releases and takes verified"):"",
    upgrades?qty(upgrades,"upgrade")+" recommended":"",
    skipped?skipped+" not run":"",unknown?(versions?qty(unknown,"unknown override"):unknown+" unknown"):""].filter(Boolean).join(" · ");
  const hint="1 replaces configured Kyber with ML-KEM. 0 leaves the override off. Check Q2 to see whether the community allows a standard exchange.";
  return {summary,hint,rows};
}

function appendDiagnostics(node,report,canCheck,query) {
  const view=gatewayView(report,canCheck,query);
  node.append(el("h2","",gatewayStatusTitle),el("p","gateway-counts",view.summary));
  appendGatewayReference(node);
  const enabled=report.scope.gatewayCheck, versions=versionEnabled(report.scope);
  if (view.rows.length) {
    if (enabled) node.append($("gatewayOverrideNote").content.cloneNode(true));
    node.append(el("h3","gateway-info-title","Managed Gateway Information"));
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
    if (!enabled) return [row.name,row.version,row.type];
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
  if (enabled && view.rows.some(row=>/cluster/i.test(row.type))) {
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

function appendExchangeTable(node,report) {
  node.append(el("p","subtle","Q2 shows enabled exchange options for each phase. A saved ML-KEM profile can be inactive. “PQC required” can include Kyber. Q4 reviews the suite and Q5 checks PFS separately. Live negotiation remains unverified."));
  appendTable(node,"Key exchange by community",["VPN community","IKE method","Encryption suite","Phase 1","Phase 2","Phase 2 PFS"],
    communityExchanges(report).map(c=>[c.name,c.method,c.suite,[c.phase1,c.phase1Note],[c.phase2,c.phase2Note],c.pfs]),false);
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

function renderInventory(report) {
  const node=$("inventory");
  node.replaceChildren(el("p","",parts(report)));
  appendCollection(node,report);
  appendTable(node,"Gateway inventory",["Name","Gateway / cluster version","Type","UID"],
    report.inventory.gateways.map(g=>[g.name,g.version,g.type,g.uid]));
  const save=el("button","","Save redacted debug JSON");
  save.type="button";
  save.onclick=()=>downloadJson(report,true);
  node.append(save,el("p","subtle","The debug file replaces object names with aliases and excludes credentials, server addresses, UIDs and raw responses. Review before sharing."));
}

export function reportController() {
  let report, inventoryReady=false;
  let gatewayChecksAllowed=false;
  const bench=workbench(rowView,renderGateways,renderExternal), menu=$("exportMenu");
  const pdf=$("pdf"), pdfStatus=$("pdfStatus");
  let exportGeneration=0;

  // A scan or logout can begin while the PDF module or artwork is loading.
  function pauseExports() {
    exportGeneration++;
    menu.open=false;
    menu.inert=true;
    pdf.disabled=false;
    pdfStatus.textContent="";
  }
  pdf.onclick=async()=>{
    if (!report || menu.inert || pdf.disabled) return;
    const current=report, generation=exportGeneration;
    const stale=()=>generation!==exportGeneration || current!==report;
    pdf.disabled=true;
    menu.querySelector("summary").focus({preventScroll:true});
    pdfStatus.className="status-card connecting";
    pdfStatus.textContent="Preparing PDF report…";
    try {
      const {createReportPdf}=await import("./pdf-report.js");
      if (stale()) return;
      const bytes=await createReportPdf(current,gatewayView(current,true).rows);
      if (stale()) return;
      downloadFile(current,new Blob([bytes],{type:"application/pdf"}),"Readiness-","pdf");
      pdfStatus.className="status-card connected";
      pdfStatus.textContent="PDF download started.";
    } catch {
      if (stale()) return;
      pdfStatus.className="status-card error";
      pdfStatus.textContent="Could not create the PDF. Check that the local app is running and try again.";
    } finally {
      if (!stale()) pdf.disabled=false;
    }
  };

  function renderGateways(current,query) {
    const node=el("section","gateway-status");
    appendDiagnostics(node,current,gatewayChecksAllowed,query);
    return node;
  }

  function rowView(row) {
    const node=el("details","check-card"),summary=el("summary","check-card-summary");
    const head=el("div","check-card-head"),title=el("div","check-card-title-wrap");
    title.append(el("p","check-id",[row.check,row.subject,row.phase].filter(Boolean).join(" · ")),
      checkTitle("h4",row.title));
    const badges=el("div","badge-stack");
    const state={finding:"needs-review",met:"pass",unknown:"unknown",na:"informational"};
    badges.append(badge(statuses[row.status],state[row.status]));
    if(row.severity!=="info") badges.append(badge(priorities[row.severity],"severity-"+row.severity));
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

  function show(next,canCheck) {
    requireVpnReport(next);
    report=next;
    const {warnings}=report;
    $("evidence").open=false;
    $("inventory").replaceChildren();
    inventoryReady=false;
    $("resultScope").textContent=coverageLabel(report)+" · "+diagnosticLabel(report.scope)+" · Negotiation unverified.";
    gatewayChecksAllowed=canCheck;
    const reasons=unknownReasons(report).length;
    const issues=report.debug?.issues.length||0;
    $("debugSummary").textContent=["API Collection",debugLabel(report),issues?qty(issues,"diagnostic issue"):"",
      reasons?qty(reasons,"reason")+" for unknown checks":"","View details ↓"].filter(Boolean).join(" · ");
    renderExchangeSummary(report);
    $("coverage").hidden=!warnings.length;
    $("coverage").replaceChildren();
    if (warnings.length) {
      const list=el("ul");
      for(const warning of warnings) list.append(el("li","",warning));
      $("coverage").append(el("strong","","Partial coverage"),list);
    }
    $("results").hidden=false;
    bench.show(report);
  }

  function clear() {
    pauseExports();
    report=undefined;
    bench.clear();
    $("results").hidden=true;
    for(const id of ["inventory","debugSummary","coverage","resultScope","exchangeTable","exchangeCounts"]) $(id).replaceChildren();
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
  $("json").onclick=()=>downloadJson(report);
  $("debug").onclick=()=>downloadJson(report,true);
  return {show,clear,pauseExports,current:()=>report};
}
