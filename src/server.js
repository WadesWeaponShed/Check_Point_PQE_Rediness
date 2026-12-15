import {createServer} from "node:http";
import {randomUUID} from "node:crypto";
import {readFile} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import {SessionManager} from "./session-manager.js";
import {CatalogManager} from "./catalog-manager.js";
import {normalizeBaseUrl} from "./check-point-client.js";
import {collect, discover} from "./workflows/pqe/collect.js";
import {sampleScope,sampleSnapshot} from "./workflows/pqe/sample.js";
import {checkGateway} from "./workflows/pqe/gateway.js";
import {tracePhase} from "./workflows/pqe/debug.js";
import {reportFor} from "./workflows/pqe/report.js";

const catalogs = await new CatalogManager().init();
const versions = ["v2.2","v2.1","v2"].filter(v=>catalogs.catalogs.has(v));
const allowed = new Set([
  "show-gateways-and-servers","show-simple-cluster","show-interoperable-devices",
  "show-vpn-communities-star","show-vpn-communities-meshed","show-vpn-community-star","show-vpn-community-meshed",
  "show-multiple-key-exchanges"
]);
const supportedReads = new Map(versions.map(v=>[v,new Set(catalogs.catalogs.get(v).commands
  .filter(c=>c.readOnly && allowed.has(c.name)).map(c=>c.name))]));

// Keep the diagnostic commands out of the generic configuration reader.
const diagnostics = new Set(["test-sic-status","run-script","show-task"]);
const diagnosticVersions = new Set(versions.filter(version=>[...diagnostics].every(name=>
  catalogs.catalogs.get(version).commands.some(command=>command.name===name))));

class PublicError extends Error {
  constructor(message, status=400) { super(message); this.status=this.statusCode=status; }
}
const str = val => typeof val === "string" ? val.trim() : "";
function validateOptions(input, {inventory,gatewayCheck}) {
  const {communityUids,goal}=input??{};
  const known = new Set(inventory.communities.map(c=>c.uid));
  if (!Array.isArray(communityUids) || communityUids.some(uid=>!known.has(uid))) {
    throw new PublicError("VPN selections must come from this session.");
  }
  if (!["readiness","required"].includes(goal)) {
    throw new PublicError("Choose a post-quantum exchange goal.");
  }
  if (input.gatewayCheck === true && !gatewayCheck) {
    throw new PublicError("Reconnect with gateway checks enabled before requesting diagnostics.");
  }
  if (input.versionCheck===true && input.gatewayCheck!==true) {
    throw new PublicError("Version checks require gateway diagnostics for this run.");
  }
  return {communityUids:[...new Set(communityUids)],goal,
    ...(input.gatewayCheck===true?{gatewayCheck:true}:{}),
    ...(input.versionCheck===true?{versionCheck:true}:{})};
}

function reader(sessions,connection,trace,options={}) {
  const {id}=connection;
  function ensureActive() {
    if (connection.cancelled) throw new PublicError("Assessment stopped.");
    if (connection.expired) throw new PublicError("Management session expired. Log in again.",401);
  }
  function count(name) {
    ensureActive();
    const key=[connection.version,"primary",name].join("/");
    if (!connection.reads.has(key)) connection.reads.set(key,{name,version:connection.version,context:"primary",count:0,failed:0});
    const read=connection.reads.get(key);
    read.count++;
    trace.request(name);
    return read;
  }
  function failure(read, error, target) {
    if (error.statusCode===401) connection.expired=true;
    ensureActive();
    if (read) {
      read.failed++;
      trace.failure(read.name,target,error);
    }
  }
  async function run(method,sessionId,name,body,context="primary",version) {
    if (sessionId!==id || context!=="primary" || version!==connection.version || !supportedReads.get(version)?.has(name)) {
      throw new PublicError("This read is outside the assessment scope.");
    }
    const read=count(name);
    let target=body?.uid || body?.name || "";
    function beforePage(offset) {
      ensureActive();
      if (offset>0) trace.request(name); // count() already recorded the first page.
      target="List offset "+offset;
    }
    try {
      if (method==="list") return await sessions.list(id,name,body,context,version,{beforePage});
      return await sessions.command(id,name,body,context,version);
    } catch (e) {
      failure(read,e,target);
      throw new PublicError("Management could not complete "+name+". Check permissions and API support.",e.statusCode||400);
    }
  }
  return {
    issue:(name,target,code)=>{
      if (allowed.has(name) || diagnostics.has(name)) trace.issue(name,target,code);
    },
    command:(...args)=>run("command",...args),
    list:(...args)=>run("list",...args),
    checkGateway:target=>{
      if (!options.gatewayCheck || !connection.gatewayCheck || !diagnosticVersions.has(connection.version)) {
        throw new PublicError("Gateway checks are unavailable for this session.");
      }
      const label=target.name || target.uid;
      return checkGateway(sessions,id,connection.version,target,name=>{
        if (!diagnostics.has(name)) throw new PublicError("Unsupported diagnostic.");
        return count(name);
      },(read,error)=>failure(read,error,label),(read,code)=>trace.issue(read.name,label,code),options.versionCheck===true);
    }
  };
}

async function connect(body,sessions) {
  const smart1Cloud = body.managementType==="smart1-cloud";
  const mdsMode = body.managementType==="mds";
  const domain=mdsMode?str(body.domain):"";
  const host=str(body.host), port=str(body.port);
  if (!["sms","smart1-cloud","mds"].includes(body.managementType) || !host || (port && !/^[1-9]\d{0,4}$/.test(port))) {
    throw new PublicError("Enter the management host and a valid port.");
  }
  if (mdsMode && !domain) throw new PublicError("Select an MDS domain or CMA.");
  if (body.authMode==="api-key" ? !str(body.apiKey) : !str(body.username)||!str(body.password)) {
    throw new PublicError("Complete the selected authentication fields.");
  }
  let base;
  try { base = new URL(normalizeBaseUrl(host,port,{smart1Cloud})); }
  catch { throw new PublicError("Check the HTTPS host, port and management type. Only Smart-1 Cloud accepts a tenant path."); }
  const label = base.host+(smart1Cloud?base.pathname.replace(/\/web_api$/i,""):"");
  const requested = body.gatewayCheck===true;
  const credentials={host,port,domain,smart1Cloud,mdsMode,primaryOnly:true,gatewayCheck:requested,
    managementObjectName:mdsMode?str(body.managementObjectName):"",
    ...(body.authMode==="api-key" ? {authMode:"api-key",apiKey:body.apiKey} :
      {authMode:"password",username:str(body.username),password:body.password}),
    ignoreTls:body.ignoreTls!==false,largeEnvironmentMode:body.largeEnvironmentMode===true};
  body=undefined;
  let login;
  try {
    login=await sessions.login(credentials);
  } catch (err) {
    const denied=err.statusCode===401||err.statusCode===403;
    throw new PublicError(denied?"Login denied. Check credentials, domain and API permissions.":
      "Connection failed. Check the host, port, certificate and API access.");
  } finally {
    // Discovery and subsequent operations only use the live session.
    delete credentials.password;
    delete credentials.apiKey;
  }
  const id = login.sessionId;
  try {
    const trace=tracePhase("discovery");
    trace.request("show-api-versions");
    const caps = await sessions.capabilities(id,"primary");
    const version=versions.find(v=>caps.supported.includes(v));
    if (!version) throw new PublicError("Could not verify a supported Management API. PQE requires v2, v2.1 or v2.2.");
    const contexts={primary:{available:true}};
    const gatewayCheck=requested && !login.readOnly && diagnosticVersions.has(version);
    const conn={id,version,label,domain,managementObjectName:credentials.managementObjectName,contexts,reads:new Map(),demo:false,gatewayCheck};
    conn.inventory=await discover(reader(sessions,conn,trace),id,version);
    conn.discovery=trace.snapshot();
    if (requested && !gatewayCheck) {
      conn.inventory.warnings.push("Gateway diagnostics unavailable for this login or API version. Only inventory and VPN configuration will be assessed.");
    }
    if (conn.expired) throw new PublicError("Management session expired during VPN discovery. Log in again.",401);
    return conn;
  } catch(e) {
    await sessions.logout(id).catch(()=>{});
    throw e;
  }
}

export function createApplication(sessions=new SessionManager({largeEnvironmentApiConcurrency:3})) {
  const active=new Map();
  async function close(c) {
    c.cancelled=true;
    active.delete(c.id);
    if (!c.demo) return sessions.logout(c.id);
    return {ok:true,failures:0};
  }
  const reap=setInterval(()=>{
    for (const c of active.values()) if (!c.busy && Date.now()-c.touched>30*60_000) void close(c).catch(()=>{});
  },60_000);
  reap.unref();

  async function handle(route,body) {
    if (route==="/api/login" || route==="/api/demo") {
      const pending=route==="/api/demo" ? {id:randomUUID(),version:"v2.2",label:"Sample network",
        domain:"",demo:true,gatewayCheck:true,contexts:{},inventory:sampleScope(),reads:new Map()} : connect(body,sessions);
      body=undefined;
      const c=await pending;
      c.touched=Date.now();
      active.set(c.id,c);
      return {sessionId:c.id,version:c.version,label:c.label,domain:c.domain,demo:c.demo,gatewayCheck:c.gatewayCheck,contexts:c.contexts,
        managementObjectName:c.managementObjectName||"",
        inventory:c.inventory};
    }
    if (!["/api/scan","/api/progress","/api/cancel","/api/logout"].includes(route)) throw new PublicError("Unknown route.",404);
    const c=active.get(body.sessionId);
    if (!c) throw new PublicError("Session expired. Log in again.",401);
    c.touched=Date.now();
    if (route==="/api/logout") return close(c);
    if (route==="/api/progress") return {busy:!!c.busy,message:c.message||""};
    if (route==="/api/cancel") { c.cancelled=true; return {ok:true}; }
    if (c.busy) throw new PublicError("An assessment is already running.",409);
    const options=validateOptions(body.options,c);
    c.cancelled=false;
    c.busy=true;
    c.reads.clear();
    c.message=options.communityUids.length?"Reading the selected VPN communities…":"Reading the gateway inventory…";
    try {
      const trace=tracePhase("assessment");
      const snapshot=c.demo?sampleSnapshot(options):await collect(reader(sessions,c,trace,options),c.id,c.version,options,
        message=>{c.message=message;},c.inventory);
      if (c.expired) throw new PublicError("Management session expired. Log in again.",401);
      if (c.cancelled) throw new PublicError("Assessment stopped. No report was saved.");
      const report=reportFor(snapshot,c,[...c.reads.values()]);
      if (!c.demo) {
        const assessment=trace.snapshot();
        report.debug={requests:[...c.discovery.requests,...assessment.requests],issues:[...c.discovery.issues,...assessment.issues]};
      }
      return {report};
    } catch(error) {
      if (c.expired) throw new PublicError("Management session expired. Log in again.",401);
      if (c.cancelled) throw new PublicError("Assessment stopped. No report was saved.");
      throw error;
    } finally {
      c.touched=Date.now();
      c.busy=false;
      if (c.expired && active.has(c.id)) void close(c).catch(()=>{});
    }
  }
  return {handle,shutdown:async()=>{clearInterval(reap);await Promise.allSettled([...active.values()].map(close));}};
}

const files = new Map([["/","index.html"],["/index.html","index.html"],["/hardening.css","hardening.css"],
  ["/digest.html","digest.html"],["/digest.css","digest.css"],["/digest.js","digest.js"],
  ["/login.css","login.css"],["/workbench.css","workbench.css"],["/workbench.js","workbench.js"],
  ["/creator-avatar.png","creator-avatar.png"],["/groups.js","groups.js"],["/insights.js","insights.js"],
  ["/pdf-report.js","pdf-report.js"],["/pdf-layout.js","pdf-layout.js"],["/pdf-model.js","pdf-model.js"],
  ["/vendor/pdf-lib.js","vendor/pdf-lib.js"],["/pdf-cover.png","pdf-cover.png"],["/pdf-brand.png","pdf-brand.png"],
  ["/styles.css","styles.css"],["/app.js","app.js"],["/report-ui.js","report-ui.js"],["/favicon.svg","favicon.svg"]]);
const types={
  html:"text/html; charset=utf-8",
  css:"text/css; charset=utf-8",
  js:"text/javascript; charset=utf-8",
  svg:"image/svg+xml; charset=utf-8",
  png:"image/png"
};
export function makeServer(app=createApplication()) {
  const server=createServer(async(req,res)=>{
    const json=(code,value)=>{
      res.writeHead(code,{"Content-Type":"application/json; charset=utf-8"});res.end(JSON.stringify(value));
    };
    res.setHeader("Cache-Control","no-store");
    res.setHeader("X-Content-Type-Options","nosniff");
    res.setHeader("Referrer-Policy","no-referrer");
    res.setHeader("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
    try {
      const host=req.headers.host;
      if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/i.test(host) ||
          (req.headers.origin && req.headers.origin!=="http://"+host)) throw new PublicError("Local requests only.",403);
      if (req.method==="GET") {
        if (req.url==="/api/health") return json(200,{ok:true});
        const file=files.get(req.url.split("?")[0]);
        if (!file) throw new PublicError("Not found.",404);
        const data=await readFile(new URL("../public/"+file,import.meta.url));
        res.writeHead(200,{"Content-Type":types[file.split(".").pop()]});
        return res.end(data);
      }
      if (req.method!=="POST" || !/^application\/json\b/i.test(req.headers["content-type"]||"")) {
        throw new PublicError("JSON POST required.",405);
      }
      let data="";
      req.setEncoding("utf8");
      for await (const chunk of req) {
        data+=chunk;
        if (data.length>1_000_000) throw new PublicError("Request too large.",413);
      }
      let body;
      try {body=JSON.parse(data);} catch {throw new PublicError("Invalid request.");} finally {data="";}
      if (!body || typeof body!=="object") throw new PublicError("Invalid request.");
      const response=app.handle(req.url,body);
      body=undefined;
      json(200,await response);
    } catch (error) {
      if (error instanceof PublicError) return json(error.status,{error:error.message});
      json(400,{error:"Assessment could not complete. Verify the selected scope and read permissions, then try again."});
    }
  });
  server.on("close",()=>void app.shutdown());
  return server;
}
if (process.argv[1]===fileURLToPath(import.meta.url)) {
  const app=createApplication(), server=makeServer(app);
  server.listen(Number(process.env.PORT||3182),"127.0.0.1",()=>{
    console.log("Check Point PQE at http://127.0.0.1:"+server.address().port);
  });
  const stop=()=>{server.close();void app.shutdown();};
  process.once("SIGTERM",stop);
  process.once("SIGINT",stop);
}
