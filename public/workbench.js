import {categories, gatewayMatches, gatewayStatusTitle, externalGatewayTitle, groupFindings} from "./groups.js";

export const statuses = {finding:"Review recommended",unknown:"Unknown",met:"Meets goal",na:"Not applicable"};
export const priorities = {high:"High",medium:"Medium",info:"Information"};
const $ = id=>document.getElementById(id);
export const el = (tag,cls="",content="")=>{
  const node=document.createElement(tag);
  if (cls) node.className=cls;
  node.textContent=content;
  return node;
};
// Keep titles plain in exported data and emphasize the qualifier in the UI.
export function checkTitle(tag,title) {
  const split=title.indexOf(": ");
  if(split<0) return el(tag,"",title);
  const node=el(tag,"",title.slice(0,split+2));
  node.append(el("strong","check-qualifier",title.slice(split+2)));
  return node;
}
export const button=(label,fn,cls="")=>{
  const node=el("button",cls,label);
  node.type="button";
  node.addEventListener("click",fn);
  return node;
};

const states={finding:"review",unknown:"unknown",met:"pass",na:"informational"};

// Local icons from the Hardening Review workbench.
function icon(kind) {
  const paths = {
    external: '<circle cx="12" cy="12" r="10"/><ellipse cx="12" cy="12" rx="4" ry="10"/><path d="M2 12h20M4 6h16M4 18h16"/>',
    information: '<circle cx="12" cy="12" r="9"/><path d="M12 7v6"/><circle cx="12" cy="17" r=".7"/>',
    review: '<path d="M13 21H5a2 2 0 0 1-2-2V3a2 2 0 0 1 2-2h8l5 5v4M13 1v5h5"/><circle cx="16" cy="15" r="5"/><path d="m20 19 3 3"/>',
    left: '<path d="M20 12H4m6-6-6 6 6 6"/>',
    gateway: '<rect x="2" y="4" width="20" height="16" rx="1"/><path d="M2 9h20M2 15h20M8 4v5m8-5v5m-4 0v6m-4 0v5m8-5v5"/>',
    cluster: '<rect x="6" y="3" width="16" height="14" rx="1"/><path d="M6 8h16M6 12h16M14 3v5m-4 0v4m8-4v4m-4 0v5M2 7v14h16"/>',
    api: '<path d="m7 7-5 5 5 5m10-10 5 5-5 5m-3-13-4 20"/>',
    guide: '<path d="M12 5C9 3 5 3 2 4v15c3-1 7-1 10 1 3-2 7-2 10-1V4c-3-1-7-1-10 1Zm0 0v15"/>'
  };
  const node = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  node.setAttribute('viewBox', '0 0 24 24'); node.setAttribute('aria-hidden', 'true');
  node.setAttribute('class', 'wb-icon'); node.setAttribute('fill', 'none');
  node.setAttribute('stroke', 'currentColor'); node.setAttribute('stroke-width', '1.5');
  node.setAttribute('stroke-linecap', 'round'); node.setAttribute('stroke-linejoin', 'round');
  node.innerHTML = paths[kind] || paths.gateway;
  return node;
}


function welcome() {
  const start=el("div","wb-review-start");
  const hint=el("p","wb-review-start-hint");
  hint.append(icon("left"),el("span","","You can also search for a gateway, community or check."));
  start.append(icon("review"),el("h2","","Select a check to begin your review"),
    el("p","","Expand a VPN community, then choose a check to view its evidence and recommended actions."),hint);
  return start;
}

export function workbench(renderCard,renderGateways,renderExternal) {
  const host=$("checksList"), nav=$("navList"), detail=$("selectedCheckEvidence");
  const search=$("search"), status=$("status"), severity=$("severity");
  const content=$("checkContent"), expanded=new Set();
  const mobile=matchMedia("(max-width: 760px)");
  let report, selectedId, selectedIndex=-1, selectedButton, entries=[];

  function mark(node,selected) {
    if(!node) return;
    node.classList.toggle("selected",selected);
    node.setAttribute("aria-current",String(selected));
  }

  function select(index, navigate=false) {
    const entry=entries[index];
    mark(selectedButton,false);
    selectedButton=null;
    selectedIndex=index;
    selectedId=entry?.id;
    $("toolbar").hidden=!entry;
    $("previous").disabled=index<=0;
    $("next").disabled=index<0 || index>=entries.length-1;
    $("position").textContent=entry ? (index+1)+" of "+entries.length : "";
    $("checkContext").textContent=entry?.context||"";
    if(!entry) {
      host.classList.remove("show-evidence");
      content.replaceChildren(entries.length ? welcome() : el("p","wb-empty","No checks to display."));
      return;
    }
    selectedButton=entry.reveal();
    mark(selectedButton,true);
    content.replaceChildren(entry.render ? entry.render(report, search.value) : renderCard(entry.row));
    if(navigate) {
      if(mobile.matches) {
        host.classList.add("show-evidence");
        detail.focus({preventScroll:true});
      }
      detail.scrollIntoView({block:"start"});
    }
  }

  function addGatewayReport() {
    const index=entries.length;
    const node=button("",()=>select(index,true),"wb-tree-check wb-direct-check");
    node.id="gatewayStatus";
    node.setAttribute("aria-controls",detail.id);
    node.append(icon("gateway"),el("span","",gatewayStatusTitle));
    nav.append(node);
    entries.push({id:node.id,context:"All gateways",render:renderGateways,reveal:()=>node});
  }

  function treeButton(index,row,communityTitle) {
    const title=row.title.replace(/(?:^|[\s-])[a-z]/g,part=>part.toUpperCase());
    // When a community cannot be read, several checks share the same title.
    const sharedTitle=row.status==="unknown" && row.cause;
    const subtitle=row.phase || (sharedTitle ? categories[row.check] : "");
    const meta=[row.subject===communityTitle?"":row.subject,subtitle].filter(Boolean).join(" · ");
    const node=button("",()=>select(index,true),"wb-tree-check wb-community-check");
    node.setAttribute("aria-controls",detail.id);
    node.setAttribute("aria-label",[title,meta,statuses[row.status],priorities[row.severity]].filter(Boolean).join(", "));
    node.title=statuses[row.status];
    const mark=el("span","wb-state-mark "+states[row.status]);
    mark.setAttribute("aria-hidden","true");
    const label=checkTitle("span",title);
    if(meta) label.append(el("small","",meta));
    node.append(mark,label);
    return node;
  }

  function addCommunity(item,filtering) {
    const node=el("details","wb-tree-branch");
    const summary=el("summary");
    summary.append(icon(item.icon),el("span","",item.title));
    node.append(summary);
    node.open=filtering || expanded.has(item.key);
    node.addEventListener("toggle",()=>{
      if(!filtering && node.isConnected) {
        if(node.open) expanded.add(item.key);
        else expanded.delete(item.key);
      }
    });
    function addEntry(check,entry) {
      node.append(check);
      entries.push({...entry,context:item.title,reveal(){
        node.open=true;
        return check;
      }});
    }
    for(const branch of item.branches) {
      for(const row of branch.rows) {
        addEntry(treeButton(entries.length,row,item.title),{id:row.id,row});
      }
    }
    if(item.externalGateways) {
      const index=entries.length;
      const link=button("",()=>select(index,true),"wb-tree-check wb-community-check wb-external-gateways");
      link.setAttribute("aria-controls",detail.id);
      link.setAttribute("aria-label",externalGatewayTitle+", "+item.title);
      link.append(icon("external"),el("span","",externalGatewayTitle));
      addEntry(link,{id:item.key+":external",render:current=>renderExternal(current,item.externalGateways)});
    }
    nav.append(node);
  }

  function resetFilters() {
    search.value=status.value=severity.value="";
    draw();
  }

  function draw() {
    if(!report) return;
    const query=search.value.trim();
    const filtering=Boolean(query||status.value||severity.value);
    const filters={query,status:status.value,severity:severity.value};
    const sections=groupFindings(report,filters);
    entries=[];
    nav.replaceChildren();
    const showGateways=gatewayMatches(report,filters);
    if(showGateways) addGatewayReport();
    for(const section of sections) {
      nav.append(el("h3","wb-nav-section",section.title));
      for(const community of section.objects) addCommunity(community,filtering);
    }
    const checks=entries.filter(entry=>entry.row).length;
    const checkCount=checks+" VPN check"+(checks===1?"":"s");
    const matches=sections[0]?.objects.length||0;
    $("resultCount").textContent=!checks && matches ? matches+" "+(matches===1?"community":"communities") :
      (showGateways?"1 gateway report · ":"")+checkCount;
    if(!entries.length) {
      nav.append(el("p","wb-empty","No matching results."));
      if(filtering) nav.append(button("Clear filters",()=>{resetFilters();search.focus();}));
    }
    for(const card of $("summaryGrid").children) card.setAttribute("aria-pressed",String(card.dataset.state===status.value));
    let index=entries.findIndex(item=>item.id===selectedId);
    if(!checks && matches && (index<0 || selectedId==="gatewayStatus")) index=showGateways?1:0;
    else if(index<0 && showGateways) index=0;
    select(index);
  }

  function show(next) {
    const changed=!report || report.scopeId!==next.scopeId;
    if(changed) clear();
    report=next;
    const grid=$("summaryGrid");
    const gatewayOnly=!report.findings.length;
    grid.hidden=status.hidden=severity.hidden=gatewayOnly;
    if(gatewayOnly) status.value=severity.value="";
    grid.replaceChildren();
    for(const key of ["",...Object.keys(statuses)]) {
      const total=key?report.findings.filter(row=>row.status===key).length:report.findings.length;
      const card=button("",()=>{
        if(!key) return resetFilters();
        status.value=status.value===key?"":key;
        draw();
      },"summary-card "+(states[key]||"total"));
      card.dataset.state=key;
      card.append(el("span","summary-value",total),el("span","summary-label",statuses[key]||"VPN checks"));
      grid.append(card);
    }
    draw();
    if(changed && gatewayOnly && mobile.matches) host.classList.add("show-evidence");
  }

  function clear() {
    report=selectedId=selectedButton=undefined;
    entries=[];
    selectedIndex=-1;
    expanded.clear();
    search.value=status.value=severity.value="";
    host.classList.remove("show-evidence");
    $("toolbar").hidden=true;
    for(const node of [nav,content,$("summaryGrid"),$("position"),$("checkContext"),$("resultCount")]) node.replaceChildren();
  }

  for(const input of [search,status,severity]) input.addEventListener("input",draw);
  $("previous").onclick=()=>select(selectedIndex-1,true);
  $("next").onclick=()=>select(selectedIndex+1,true);
  $("back").onclick=()=>{
    host.classList.remove("show-evidence");
    selectedButton?.focus({preventScroll:true});
    selectedButton?.scrollIntoView({block:"nearest"});
  };
  $("apiLink").prepend(icon("api"));
  $("digestLink").prepend(icon("information"));
  $("vpnGuide").prepend(icon("guide"));
  $("vpnGuide").href=$("guideLink").href;
  return {show,draw,clear};
}
