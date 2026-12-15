// The reference is static and offline. Editing a selector never dispatches a command.
const byId=id=>document.getElementById(id);
const sections=[...document.querySelectorAll("main section")];
const links=[...byId("links").querySelectorAll("a")];
const query=byId("query"), chapters=byId("chapters");
const index=sections.map(section=>section.textContent.toLowerCase());
let all=false, current=0, visible=[];

function render(target) {
  const term=query.value.trim().toLowerCase();
  visible=[];
  sections.forEach((section,i)=>{
    links[i].hidden=!!term && !index[i].includes(term);
    if(!links[i].hidden) visible.push(i);
  });
  const byTitle=term && visible.find(i=>links[i].textContent.toLowerCase().startsWith(term));
  const active=visible.includes(target)?target:(typeof byTitle==="number"?byTitle:visible[0]);
  const pos=visible.indexOf(active);
  current=active;
  byId("reset").hidden=!term;
  byId("mode").hidden=visible.length<2;
  byId("mode").textContent=all?"One section":"Read all";
  byId("count").textContent=term?visible.length+" matching section"+(visible.length===1?"":"s"):
    all?visible.length+" sections":"Section "+(pos+1)+" of "+sections.length;
  byId("empty").hidden=visible.length!==0;
  byId("footer").hidden=all || !visible.length;
  chapters.replaceChildren(...visible.map(i=>new Option(links[i].textContent,sections[i].id)));
  if(current!=null) chapters.value=sections[current].id;
  sections.forEach((section,i)=>{
    section.hidden=all?links[i].hidden:i!==current;
    if(i===current && !all) links[i].setAttribute("aria-current","page");
    else links[i].removeAttribute("aria-current");
  });
  for(const heading of byId("links").querySelectorAll("h3")) {
    let node=heading.nextElementSibling;
    while(node?.tagName==="A" && node.hidden) node=node.nextElementSibling;
    heading.hidden=node?.tagName!=="A";
  }
  for(const [name,direction] of [["prev",-1],["next",1]]) {
    const a=byId(name), i=visible[pos+direction];
    a.hidden=i==null;
    if(i!=null) {
      a.href=links[i].hash;
      a.textContent=(direction<0?"← ":"")+links[i].textContent+(direction>0?" →":"");
    }
  }
}
function navigate(hash,focus=true) {
  let target=links.findIndex(a=>a.hash===hash);
  if(target<0) target=0;
  if(!visible.includes(target)) query.value="";
  render(target);
  if(focus) {
    sections[current].querySelector("h2").focus({preventScroll:true});
    const at=all?sections[current]:document.querySelector(".layout");
    if(all || at.getBoundingClientRect().top<0) at.scrollIntoView({block:"start"});
    const link=links[current], nav=link.closest("nav");
    if(link.offsetTop<nav.scrollTop || link.offsetTop+link.offsetHeight>nav.scrollTop+nav.clientHeight) {
      nav.scrollTop=link.offsetTop-nav.clientHeight/2;
    }
  }
}
function go(hash) {
  if(hash!==location.hash) history.pushState(null,"",hash);
  navigate(hash);
}
document.addEventListener("click",event=>{
  const a=event.target.closest('a[href^="#"]');
  if(!a || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  go(a.hash);
});
window.addEventListener("popstate",()=>navigate(location.hash));
chapters.onchange=()=>go("#"+chapters.value);
query.oninput=()=>{
  const term=query.value.trim().toLowerCase();
  const exact=[...request.options].find(option=>option.textContent.split(" · ")[0]===term);
  if(exact) {
    request.value=exact.value;
    showRequest();
  }
  render();
  if(document.querySelector(".layout").getBoundingClientRect().top<0) document.querySelector(".layout").scrollIntoView();
};
byId("reset").onclick=()=>{query.value="";render(current);query.focus();};
byId("mode").onclick=()=>{all=!all;navigate(links[current].hash);};
byId("print").onclick=()=>window.print();
navigate(location.hash,false);

const trace=JSON.parse(byId("trace").content.textContent);
const version=byId("version"), request=byId("request"), payload=byId("payload");
function showRequest() {
  const item=trace[version.value][Number(request.value)];
  payload.textContent=JSON.stringify(item.body,null,2);
  byId("copy").textContent="Copy JSON";
  const detail=item.name.startsWith("show-vpn-community-");
  byId("hint").textContent=detail
    ? version.value==="v2"?"The v2 response lacks encrypted traffic acceptance, service exclusions and Wire Mode. Check these in SmartConsole."
      :"For Suite-B and Custom, check both phases. If use-multiple-key-exchanges is false, open the community’s Encryption page in SmartConsole and enable “Quantum Safe Key Exchange”. Q5 checks PFS separately."
    : item.name.startsWith("show-vpn-communities-")?"Discovery runs once per session. Each page counts as one API request. An unavailable list can still allow a gateway-only assessment."
    : item.name==="test-sic-status"?"Only a fresh communicating status permits a script. A successful request can still produce a sic_unconfirmed issue."
    : item.name==="run-script"?"Each communicating target receives one fixed script. The combined mode adds a filtered CPshared release and Jumbo Hotfix read to the override check."
    : item.name==="show-task"?"Each poll counts as a request. PQE verifies the task and target, then checks the override and optional CPshared package record independently."
    : item.name==="show-multiple-key-exchanges"?"Match the returned profile to this selector and check the base group and additional exchanges."
    : item.name==="show-gateways-and-servers"?"Every run lists gateways across the domain, even outside a VPN. The inventory supplies each gateway’s identity and configured version."
    : item.name==="show-interoperable-devices"?"Match external gateways by UID to find their configured IPv4 and IPv6 addresses. The app never runs gateway diagnostics on these devices."
    : item.name==="show-simple-cluster"?"Diagnostics use member UIDs from this response. Each verified member must pass SIC before its script runs."
      :"This example uses the selected primary management domain.";
}
function listRequests() {
  const reads=trace[version.value];
  const previous=request.selectedOptions[0]?.textContent;
  const seen=new Set();
  request.replaceChildren();
  reads.forEach((item,i)=>{
    const selector=item.body.uid||item.body.name||item.body.targets?.[0]||item.body["task-id"]||"";
    const label=[item.name,item.context,selector].filter(Boolean).join(" · ");
    if(seen.has(label)) return;
    seen.add(label);
    request.add(new Option(label,String(i)));
  });
  const options=[...request.options];
  const selected=options.find(o=>o.textContent===previous) ||
    options.find(o=>o.textContent.startsWith("show-vpn-community-star · ")) || options[0];
  request.value=selected.value;
  showRequest();
}
// Let a command search find the request viewer as well as the written reference.
index[sections.indexOf(byId("request-examples"))]+=" "+trace.v2.map(read=>read.name).join(" ");
version.onchange=listRequests;
request.onchange=showRequest;
byId("copy").onclick=async()=>{
  try {
    await navigator.clipboard.writeText(payload.textContent);
    byId("copy").textContent="Copied";
  } catch {
    const range=document.createRange();
    range.selectNodeContents(payload);
    const selection=window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    byId("copy").textContent="Selected for copying";
  }
};
listRequests();
