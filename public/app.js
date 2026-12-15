import {reportController} from "./report-ui.js";
const $=id=>document.getElementById(id);
const login=$("loginForm"), fields=login.elements, scope=$("scopeForm");
const results=reportController();
let session, running=false, lastOptions;
const requestPolicy={cache:"no-store",credentials:"omit",redirect:"error"};
function status(id,message,state="") {
  const item=$(id);
  item.className="status-card "+state;
  item.textContent=message;
}
async function api(route,body) {
  const response=await fetch("/api/"+route,body?{...requestPolicy,method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify(body)}:requestPolicy);
  const data=await response.json();
  if(!response.ok) throw Object.assign(new Error(data.error||"Local request failed."),{status:response.status});
  return data;
}
function auth(){
  const mds=fields.managementType.value==="mds", key=fields.authMode.value==="api-key";
  const cloud=fields.managementType.value==="smart1-cloud";
  fields.host.placeholder=cloud?"https://tenant.maas.checkpoint.com/context/web_api":"mgmt.example.com";
  for(const [field,on] of [["domain",mds],["managementObjectName",mds],["username",!key],["password",!key],["apiKey",key]]) {
    const control=fields[field];
    control.parentElement.hidden=!on;
    control.disabled=!on;
    control.required=on&&field!=="managementObjectName";
    if(!on)control.value="";
  }
}
function options(){
  const gatewayCheck=session?.gatewayCheck===true && $("gatewayCheck").checked;
  return {communityUids:Array.from($("communityList").querySelectorAll("input:checked"),box=>box.value),
    goal:$("goal").value,gatewayCheck,...(gatewayCheck && $("versionCheck").checked?{versionCheck:true}:{})};
}
function showMessage(message,state){
  $("runState").hidden=!message;
  status("runMessage",message,state);
}
function selection(){
  const opts=options();
  const count=opts.communityUids.length, total=session.inventory.communities.length;
  const goal=opts.goal==="required"?"Post-quantum required":"Migration readiness";
  const diagnostics=opts.gatewayCheck?(session.demo?"Simulated diagnostics":"Gateway diagnostics on")+
    (opts.versionCheck?" · Installed release and JHF take":""):"Configuration only";
  const vpn=count?count+" of "+total+" VPN "+(total===1?"community":"communities")+" · "+goal:"No VPN communities selected";
  $("selection").textContent="All gateways · "+vpn+" · "+diagnostics;
  $("scopeHelp").textContent=!count?"Gateway inventory and optional diagnostics only. Select a VPN community to review its IKE method and exchange settings.":
    opts.goal==="required"?"Flag any community proposal that allows an exchange without ML-KEM.":
    "Check each community for ML-KEM and allow standard fallback during migration.";
  $("goal").disabled=!count;
  $("versionCheck").disabled=!opts.gatewayCheck;
  $("scanButton").disabled=running;
  $("emptyTitle").textContent=count?"Ready to assess":"Ready to assess all gateways";
  $("emptyHelp").textContent="Gateway versions and optional diagnostics cover the entire domain. IKE and proposal checks use the selected VPN communities.";
  const changed=lastOptions && JSON.stringify(opts)!==lastOptions;
  if (!running) showMessage(changed?"The results below reflect your previous selection.":"");
}
function showSession(s) {
  session=s;
  lastOptions=undefined;
  scope.reset();
  const diagnostics=s.gatewayCheck===true;
  $("gatewayCheck").checked=diagnostics;
  $("gatewayCheck").disabled=!diagnostics;
  $("versionCheck").checked=diagnostics;
  $("gatewayChoice").hidden=!diagnostics;
  $("gatewayReconnect").hidden=diagnostics;
  $("communityList").replaceChildren();
  for (const c of s.inventory.communities) {
    const label=document.createElement("label"),box=document.createElement("input"),type=document.createElement("span");
    label.className="check-row";
    type.textContent=c.type==="vpn-community-star"?"Star":"Mesh";
    box.type="checkbox";box.value=c.uid;box.checked=true;
    label.append(box,c.name,type);
    $("communityList").append(label);
  }
  if(!s.inventory.communities.length) $("communityList").textContent="No accessible VPN communities. Gateway checks are still available.";
  $("none").disabled=$("all").disabled=!s.inventory.communities.length;
  $("discoveryWarnings").hidden=!s.inventory.warnings.length;
  $("discoveryWarnings").textContent=s.inventory.warnings.join(" ");
  const mode=s.demo?"Offline sample":diagnostics?"VPN + gateway checks":"Read-only";
  $("connectionLabel").textContent=[s.company,s.managementObjectName,s.label,s.domain,"API "+s.version,mode].filter(Boolean).join(" · ");
  $("connectionInfo").textContent=s.demo?"Fictional data only. No management server is connected.":
    "Reviewing VPN configuration from the primary management session. Live key negotiation remains unverified.";
  $("logoutButton").textContent=s.demo?"Exit sample":"Log out";
  $("scanButton").textContent="Run assessment";
  $("scopeDetails").open=true;
  $("workspace").classList.remove("hidden");
  $("workspace").hidden=false;
  $("loginPanel").hidden=true;
  $("emptyState").hidden=false;
  $("pageTitle").focus({preventScroll:true});
  window.scrollTo(0,0);
  selection();
}
function clearCredentials() {
  fields.password.value=fields.apiKey.value="";
}
function loginRequest(demo) {
  // Neither secret is a named form field. Only the selected one goes into
  // the JSON login request, and neither can enter a native form submission.
  const body={};
  try {
    if(!demo) {
      Object.assign(body,Object.fromEntries(new FormData(login)),{
        ignoreTls:fields.ignoreTls.checked,largeEnvironmentMode:fields.largeEnvironmentMode.checked,
        gatewayCheck:fields.gatewayCheck.checked
      });
      const key=fields.authMode.value==="api-key"?"apiKey":"password";
      body[key]=fields[key].value;
    }
    return api(demo?"demo":"login",body);
  } finally {
    // api serializes synchronously. Drop the references before awaiting the server.
    clearCredentials();
    delete body.password;
    delete body.apiKey;
  }
}
async function start(demo) {
  $("loginButton").disabled=$("demoButton").disabled=true;
  status("loginStatus",demo?"Loading sample…":"Connecting and reading VPN communities…","connecting");
  try {
    const company=demo?"":$("customerName").value.trim();
    const connection=await loginRequest(demo);
    showSession({...connection,company});
    if(demo) await scan();
  } catch(err) {
    status("loginStatus",err.message,"error");
  } finally {
    clearCredentials();
    $("loginButton").disabled=$("demoButton").disabled=false;
  }
}
function leave(message,state="") {
  session=null;
  clearCredentials();
  fields.gatewayCheck.checked=fields.gatewayCheck.defaultChecked;
  lastOptions=undefined;
  results.clear();
  $("workspace").classList.add("hidden");
  $("workspace").hidden=true;
  $("loginPanel").hidden=false;
  for(const id of ["connectionInfo","connectionLabel","selection","communityList","discoveryWarnings","runMessage"])$(id).replaceChildren();
  status("loginStatus",message,state);
  fields.host.focus({preventScroll:true});
  window.scrollTo(0,0);
}
async function scan(){
  if(running||!session)return;
  const sessionId=session.sessionId, chosen=options();
  running=true;
  $("exportMenu").open=false;
  $("exportMenu").inert=$("results").inert=true;
  $("scanButton").disabled=$("logoutButton").disabled=$("scopeFields").disabled=$("reportButton").disabled=true;
  $("cancelScanButton").hidden=session.demo;
  $("cancelScanButton").disabled=false;
  $("scanButton").textContent="Assessing…";
  showMessage("Reading the selected scope…","connecting");
  let polling=false;
  const poll=setInterval(async()=>{
    if (polling||$("cancelScanButton").disabled)return;
    polling=true;
    try {
      const progress=await api("progress",{sessionId});
      if(progress.busy&&running&&session?.sessionId===sessionId&&!$("cancelScanButton").disabled)
        showMessage(progress.message,"connecting");
    } catch { /* The scan request reports any failure. */ }
    finally {polling=false;}
  },1100);
  try {
    const {report}=await api("scan",{sessionId,options:chosen});
    if(session.company) report.scope.company=session.company;
    results.show(report,session.gatewayCheck===true);
    lastOptions=JSON.stringify(chosen);
    $("scopeDetails").open=false;
    $("emptyState").hidden=true;
    showMessage("");
  } catch(err){
    if(err.status===401) {
      void api("logout",{sessionId}).catch(()=>{});
      leave(err.message,"error");
    } else showMessage(err.message+(results.current()?" Previous results remain below.":""),"error");
  } finally {
    clearInterval(poll);
    running=false;
    $("cancelScanButton").hidden=true;
    $("logoutButton").disabled=$("scopeFields").disabled=false;
    $("scanButton").disabled=!session;
    $("scanButton").textContent=results.current()?"Run again":"Run assessment";
    $("results").inert=false;
    $("exportMenu").inert=$("reportButton").disabled=!results.current();
  }
}
$("cancelScanButton").onclick=async()=>{
  $("cancelScanButton").disabled=true;
  showMessage("Stopping after the current request…","connecting");
  try{await api("cancel",{sessionId:session.sessionId});}
  catch {if(running) showMessage("Unable to request a stop. Waiting for the assessment.","error");}
};
$("logoutButton").onclick=async()=>{
  const current=session;
  $("logoutButton").disabled=true;
  try {
    const {failures}=await api("logout",{sessionId:current.sessionId});
    leave(current.demo?"Sample closed.":failures?"Local session closed. Remote logout could not be confirmed.":"Logged out.");
  } catch {
    leave("Disconnected. Remote logout could not be confirmed.","error");
  } finally { $("logoutButton").disabled=false; }
};
window.addEventListener("pagehide",()=>{
  clearCredentials();
  if (!session) return;
  const sessionId=session.sessionId;
  void fetch("/api/logout",{...requestPolicy,method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sessionId}),keepalive:true}).catch(()=>{});
  leave("Disconnected.");
});
window.addEventListener("pageshow",clearCredentials);
login.addEventListener("invalid",clearCredentials,true);
login.addEventListener("change",auth);
login.onsubmit=e=>{e.preventDefault();void start(false);};
$("demoButton").onclick=()=>void start(true);
scope.onchange=selection;
scope.onsubmit=e=>{e.preventDefault();void scan();};
for(const id of ["all","none"]) $(id).onclick=()=>{
  $("communityList").querySelectorAll("input").forEach(box=>box.checked=id==="all");
  selection();
};
auth();

async function checkBackend() {
  const start=performance.now();
  const diagnostics=$("loginDiagnostics");
  const add=(label,value)=>{
    const dt=document.createElement("dt"), dd=document.createElement("dd");
    dt.textContent=label;
    dd.textContent=value;
    diagnostics.append(dt,dd);
  };
  diagnostics.replaceChildren();
  add("Local server",location.origin);
  try {
    const health=await api("health");
    if (!health.ok) throw new Error("Unavailable");
    status("backendStatus","Local server ready","connected");
    add("Health check","Passed in "+Math.round(performance.now()-start)+" ms");
  } catch {
    status("backendStatus","Local server unavailable. Start the app and reload.","error");
    add("Health check","Failed");
  }
  add("Checked",new Date().toLocaleTimeString());
  add("Management API","Checked at login only");
}
checkBackend();
