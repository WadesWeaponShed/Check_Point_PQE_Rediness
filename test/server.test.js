import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { randomUUID } from "node:crypto";
import { createApplication, makeServer } from "../src/server.js";
import { SessionManager } from "../src/session-manager.js";
import { combinedCommand } from "../src/workflows/pqe/gateway.js";
import { CheckPointClient } from "../src/check-point-client.js";

const privateMarker = "hidden-credential-material-" + randomUUID();
const denied = statusCode => { throw Object.assign(new Error(privateMarker), { statusCode, response: { sid: privateMarker } }); };
const login = { managementType: "sms", host: "management.invalid", username: "review", password: privateMarker };
const options = { communityUids: ["star"], goal: "required" };
const object = (uid, name, type) => ({ uid, name, type });
const star = object("star", "Partner", "vpn-community-star");
const peers = ["West", "East"].map(name => ({
  ...object(name.toLowerCase(), name, "simple-gateway"), version: "R82.20",
  "vpn-settings": {certificates:[{o:{uid:name.toLowerCase(),supportIkeV2:true,private:privateMarker}}]},
  "network-security-blades": { "site-to-site-vpn": true },
  policy: { "access-policy-name": privateMarker }
}));
const phase = {
  "use-standard-proposal": true, "use-multiple-key-exchanges": true,
  "multiple-key-exchanges": { uid: "profile" }, "encryption-algorithm": "aes-gcm-256",
  "data-integrity": "sha384", "diffie-hellman-group": "group-19"
};

function fixtures() {
  return {
    login: ({ domain }) => ({ sid: privateMarker + (domain || "base") }),
    logout: {},
    "show-api-versions": { "supported-versions": ["2.1", "2.2"] },
    "show-vpn-communities-star": { objects: [{ ...star, "shared-secrets": [privateMarker] }], total: 1 },
    "show-vpn-communities-meshed": { objects: [], total: 0 },
    // Simulate an appliance that caps returned inventory pages below the requested size.
    "show-gateways-and-servers": ({ offset }) => ({ objects: [peers[offset]], total: peers.length, to: offset + 1 }),
    "show-interoperable-devices": { objects: [], total: 0 },
    "show-vpn-community-star": {
      ...star, "center-gateways": [peers[0]], "satellite-gateways": [peers[1]],
      "encryption-method": "ikev2 only", "encryption-suite": "custom", "granular-encryptions": [],
      "ike-phase-1": phase, "ike-phase-2": { ...phase, "ike-p2-use-pfs": true, "ike-p2-pfs-dh-grp": "group-19" },
      "encrypted-traffic": { enabled: true, "community-members": "satellite gateways only" },
      "excluded-services": [], "shared-secrets": [{ secret: privateMarker }],
      "wire-mode": { "allow-uninspected-encrypted-traffic": false, "allow-uninspected-encrypted-routing": false }
    },
    "show-multiple-key-exchanges": {
      uid: "profile", name: "Hybrid", "key-exchange-methods": ["group-19"], "additional-key-exchange-1-methods": ["ML-KEM-768"]
    },
  };
}

// Exercise the actual session manager, paged client, server routes, collectors,
// evaluators and report serializer. Only the outbound HTTPS transport is replaced.
function setup(t, overrides = {}) {
  const calls = [];
  const responses = { ...fixtures(), ...overrides };
  class FixtureClient extends CheckPointClient {
    withSid(sid) { return new FixtureClient({ ...this, sid }); }
    async command(command, body = {}, version) {
      calls.push({ command, body, version, sid: this.sid, baseUrl: this.baseUrl, verify: this.rejectUnauthorized });
      if (!Object.hasOwn(responses, command)) throw new Error("Unexpected read: " + command);
      const reply = responses[command];
      return structuredClone(typeof reply === "function" ? await reply(body, this.sid) : reply);
    }
  }
  const sessions = new SessionManager({ clientFactory: settings => new FixtureClient(settings) });
  const app = createApplication(sessions);
  t.after(() => app.shutdown());
  return { app, calls, sessions };
}

test("only the selected credential is sent and both login request objects are cleared before discovery or after failure",async t=>{
  for (const authMode of ["password","api-key"]) for (const success of [true,false]) {
    const password=randomUUID(), apiKey=randomUUID();
    let input, request;
    const {app,sessions}=setup(t,{
      login:body=>{
        request=body;
        assert.equal(body.password,authMode==="password"?password:undefined);
        assert.equal(body["api-key"],authMode==="api-key"?apiKey:undefined);
        if (!success) throw Object.assign(new Error(password+apiKey),{statusCode:403});
        return {sid:randomUUID(),password,apiKey};
      },
      "show-api-versions":()=>{
        assertCleared();
        return {"supported-versions":["2.2"]};
      }
    });
    const authenticate=sessions.login.bind(sessions);
    sessions.login=payload=>{input=payload;return authenticate(payload);};
    function assertCleared(){
      assert.ok(input && request);
      for(const body of [input,request]) for (const field of ["password","apiKey","api-key"]) {
        assert.ok(!Object.hasOwn(body,field));
      }
    }
    const attempt=app.handle("/api/login",{...login,authMode,password,apiKey});
    if (success) {
      const result=await attempt;
      const session=sessions.get(result.sessionId);
      const {report}=await app.handle("/api/scan",{sessionId:result.sessionId,options});
      const retained=JSON.stringify([result,session,report]);
      assert.ok(!retained.includes(password) && !retained.includes(apiKey));
      await app.handle("/api/logout",{sessionId:result.sessionId});
      assert.ok(Object.values(session.sids).every(sid=>!sid));
    } else {
      await assert.rejects(attempt,{status:400,message:"Login denied. Check credentials, domain and API permissions."});
    }
    assertCleared();
    assert.equal(sessions.sessions.size,0);
  }
});

test("a VPN-only account can assess without a package, policy data or auxiliary logins", async t => {
  const { app, calls, sessions } = setup(t);
  const result = await app.handle("/api/login", { ...login, "read-only": false, "continue-last-session": true });
  const { sessionId } = result;
  assert.equal(result.demo, false);
  assert.equal(result.version, "v2.2");
  assert.deepEqual(result.inventory, { communities: [star], warnings: [] });
  const { report } = await app.handle("/api/scan", { sessionId, options });
  assert.equal(report.scope.source, "management");
  assert.equal(report.negotiation, "Unverified");
  assert.deepEqual(report.warnings, []);
  assert.deepEqual(Object.keys(report.inventory).sort(),["communities","gateways"]);
  assert.deepEqual(Object.keys(report.scope).sort(),["communityUids","domain","gatewayScope","goal","host","source","version","vpnScope"]);
  assert.equal(report.scope.vpnScope,"community");
  assert.equal(report.format,"checkpoint-pqe/2");
  assert.equal(report.inventory.communities[0].read, true);
  assert.equal(report.inventory.gateways.length, 2);
  assert.deepEqual(calls.filter(c => c.command === "show-gateways-and-servers").map(c => c.body.offset), [0, 1]);
  assert.equal(report.findings.length,6);
  assert.deepEqual(new Set(report.findings.map(f => f.check)), new Set(["Q1", "Q2", "Q4", "Q5", "X1"]));
  assert.equal(report.findings.find(f => f.check === "Q5").status, "met");
  assert.ok(report.findings.some(f => f.check === "Q1" && f.status === "met"));
  assert.deepEqual(new Set(calls.map(call=>call.command)),new Set([
    "login","show-api-versions","show-vpn-communities-star","show-vpn-communities-meshed",
    "show-vpn-community-star","show-multiple-key-exchanges","show-gateways-and-servers","show-interoperable-devices"
  ]));
  const proposals=report.findings.filter(f=>f.check==="Q2");
  assert.equal(proposals.length,2);
  assert.ok(proposals.every(f=>f.exchange==="Standard fallback allowed" && f.status==="finding" && f.severity==="high"));
  assert.ok(report.findings.some(f => f.check === "X1" && f.status === "finding"));
  const again = await app.handle("/api/scan", { sessionId, options });
  assert.equal(again.report.scopeId, report.scopeId);
  assert.deepEqual(again.report.findings.map(f => f.id), report.findings.map(f => f.id));
  assert.equal(JSON.stringify([result, report]).includes(privateMarker), false);
  const logout = await app.handle("/api/logout", { sessionId });
  assert.equal(logout.closedContexts, 1);
  assert.equal(sessions.sessions.size, 0);
  await assert.rejects(app.handle("/api/progress", { sessionId }), { status: 401 });
  assert.ok(calls.every(c => c.command === "login" || c.command === "logout" || c.command.startsWith("show-")));
  assert.ok(calls.filter(c => c.command === "login").every(c => c.body["read-only"] && !c.body["continue-last-session"]));
  assert.ok(calls.filter(c => c.command.startsWith("show-") && c.command !== "show-api-versions").every(c => c.version === "v2.2"));
});

test("sample data is offline and cannot invoke generic routes or select unknown objects", async t => {
  const { app, calls } = setup(t);
  const { inventory, sessionId } = await app.handle("/api/demo", {});
  const sampleOptions = { ...options, communityUids: inventory.communities.map(c => c.uid) };
  const { report } = await app.handle("/api/scan", { sessionId, options: sampleOptions });
  assert.equal(report.scope.source, "sample");
  assert.deepEqual(report.reads, []);
  assert.equal(report.debug, undefined);
  assert.equal(report.findings.length,18);
  for (const endpoint of ["command", "list", "run-script", "example", "catalog/update", "password-hash"]) {
    await assert.rejects(app.handle("/api/" + endpoint, { sessionId }), { status: 404 });
  }
  for (const invalid of [{ communityUids: undefined }, { communityUids: ["missing"] }, { communityUids: null }, { goal: "anything" }]) {
    await assert.rejects(app.handle("/api/scan", { sessionId, options: { ...sampleOptions, ...invalid } }), { status: 400 });
  }
  assert.deepEqual(calls, []);
});

test("MDS reads only the selected CMA and reports unavailable VPN evidence", async t => {
  const { app, calls } = setup(t, {
    login: ({ domain }) => domain === "CMA" ? { sid: privateMarker+"CMA" } : denied(403),
    "show-vpn-community-star": () => denied(403)
  });
  const result = await app.handle("/api/login", { ...login, managementType: "mds", domain: "CMA", ignoreTls: false });
  assert.deepEqual(result.contexts,{primary:{available:true}});
  const { report } = await app.handle("/api/scan", { sessionId: result.sessionId, options });
  assert.equal(report.inventory.communities[0].read, false);
  assert.equal(report.findings.length,5);
  assert.ok(report.findings.every(f => f.status === "unknown"));
  assert.ok(report.reads.every(r => r.context === "primary"));
  assert.ok(report.reads.some(r => r.name === "show-vpn-community-star" && r.failed === 1));
  assert.ok(calls.every(c => c.verify));
  assert.deepEqual(calls.filter(c => c.command === "login").map(c=>c.body.domain),["CMA"]);
  assert.equal(JSON.stringify([result, report]).includes(privateMarker), false);
});

test("empty VPN discovery allows domain inventory without gateway diagnostics", async t=>{
  const { app, calls }=setup(t,{"show-vpn-communities-star":{objects:[],total:0}});
  const { sessionId, inventory }=await app.handle("/api/login",login);
  assert.deepEqual(inventory.communities,[]);
  const { report }=await app.handle("/api/scan",{sessionId,options:{...options,communityUids:[]}});
  assert.deepEqual(report.inventory.gateways.map(g=>g.uid).sort(),["east","west"]);
  assert.equal(report.scope.gatewayScope,"domain");
  assert.deepEqual(report.findings,[]);
  assert.deepEqual(calls.filter(c=>c.command==="show-interoperable-devices").map(c=>c.body),
    [{"details-level":"full",limit:500,offset:0}]);
  assert.deepEqual(diagnosticsOnly(calls),[]);
  assert.ok(calls.every(c=>c.command==="login" || c.command.startsWith("show-")));
});

test("partial discovery permits available communities and stale client fields never expand the scope",async t=>{
  const { app,calls }=setup(t,{"show-vpn-communities-meshed":()=>denied(403)});
  const {sessionId,inventory}=await app.handle("/api/login",login);
  assert.equal(inventory.warnings.length,1);
  const {report}=await app.handle("/api/scan",{sessionId,options:{...options,communityUids:["star","star"],packageUid:"ignored",months:6,expiryDays:30}});
  assert.deepEqual(report.scope.communityUids,["star"]);
  assert.ok(report.warnings.length);
  assert.ok(!("packageUid" in report.scope));
  assert.equal(calls.filter(c=>c.command==="show-vpn-community-star").length,1);
  assert.ok(!calls.some(c=>/package|access-|global-|show-objects/.test(c.command)));
});

test("Smart-1 Cloud login with no usable API versions closes all sessions before discovery", async t => {
  const { app, sessions, calls } = setup(t, { "show-api-versions": { "supported-versions": ["1.9"] } });
  await assert.rejects(app.handle("/api/login", {
    managementType: "smart1-cloud", host: "https://tenant.invalid/customer/demo", authMode: "api-key", apiKey: privateMarker
  }), { status: 400 });
  assert.ok(calls.every(c => c.baseUrl === "https://tenant.invalid/customer/demo/web_api"));
  assert.equal(calls.filter(c => c.command === "logout").length, 1);
  assert.equal(calls.some(c => c.command === "show-vpn-communities-star"), false);
  assert.equal(sessions.sessions.size, 0);
});

test("HTTP handler rejects non-local hosts, foreign origins, unsafe methods and unexpected routes without listening", async t => {
  const { app, calls } = setup(t);
  const server = makeServer(app);
  assert.equal(server.listening, false);
  const [handle] = server.listeners("request");
  async function send(headers, url = "/api/login", method = "POST") {
    const req = Object.assign(Readable.from([JSON.stringify(login)]), {
      method, url, headers: { host: "127.0.0.1:3182", "content-type": "application/json", ...headers }
    });
    const res = { setHeader() {}, writeHead(status) { this.status = status; }, end(body) { this.body = body; } };
    await handle(req, res);
    assert.equal(res.body.includes(privateMarker), false);
    return res.status;
  }
  assert.equal(await send({ host: "example.invalid" }), 403);
  assert.equal(await send({ origin: "http://example.invalid" }), 403);
  assert.equal(await send({ "content-type": "text/plain" }), 405);
  assert.equal(await send({}, "/api/login", "PUT"), 405);
  assert.equal(await send({}, "/api/command"), 404);
  assert.deepEqual(calls, []);
});

test("a running scan reports progress, rejects duplicates and discards partial results after cancellation", async t => {
  let startRead, releaseRead;
  const started = new Promise(resolve => { startRead = resolve; });
  const hold = new Promise(resolve => { releaseRead = resolve; });
  const { app, calls } = setup(t, {
    "show-vpn-community-star": async () => {
      startRead();
      await hold;
      return fixtures()["show-vpn-community-star"];
    }
  });
  const { sessionId } = await app.handle("/api/login", login);
  const pending = app.handle("/api/scan", { sessionId, options });
  await started;
  const status = await app.handle("/api/progress", { sessionId });
  assert.equal(status.busy, true);
  assert.ok(status.message);
  await assert.rejects(app.handle("/api/scan", { sessionId, options }), { status: 409 });
  await app.handle("/api/cancel", { sessionId });
  const atStop = calls.length;
  releaseRead();
  await assert.rejects(pending, /stopped/i);
  assert.equal((await app.handle("/api/progress", { sessionId })).busy, false);
  assert.equal(calls.length, atStop);
});

test("expired primary credentials cannot produce a successful partial scan", async t => {
  const { app } = setup(t, { "show-vpn-community-star": () => denied(401) });
  const { sessionId } = await app.handle("/api/login", login);
  await assert.rejects(app.handle("/api/scan", { sessionId, options }),
    err => err.status === 401 && !String(err.message).includes(privateMarker));
});

const diagnosticLogin = { ...login, gatewayCheck: true };
const diagnosticOptions = { ...options, gatewayCheck: true };
const diagnosticCommands = ["test-sic-status", "run-script", "show-task"];
const diagnosticsOnly = calls => calls.filter(c => diagnosticCommands.includes(c.command));
const communicating = { "sic-status": "communicating", "sic-message": privateMarker };
const gatewayReplies = {
  "test-sic-status": communicating,
  "run-script": ({ targets }) => ({ tasks: ["diagnostic-" + targets[0]] }),
  "show-task": ({ "task-id": taskId }) => {
    const uid = taskId.slice("diagnostic-".length);
    const responseMessage = Buffer.from("use_mlkem_over_kyber = " + (uid === "west" ? 0 : 1)).toString("base64");
    return { tasks: [{ "task-id": taskId, status: "succeeded", "task-details": [
      { gatewayUid: uid, statusDescription: privateMarker, responseMessage }
    ] }] };
  }
};

test("external device pages resolve VPN references by UID and never authorize gateway diagnostics",async t=>{
  const partner=object("00000000-0000-4000-8000-000000000015","sample-partner","interoperable-device");
  const devices=[
    {...partner,"ipv4-address":"192.0.2.15",comments:privateMarker},
    {...object("second-partner","Another partner","interoperable-device"),"ipv6-address":"2001:db8::8"}
  ];
  const {app,calls}=setup(t,{
    ...gatewayReplies,
    "show-vpn-community-star":{...fixtures()["show-vpn-community-star"],"satellite-gateways":[partner]},
    "show-interoperable-devices":({offset})=>({objects:[devices[offset]],total:devices.length,to:offset+1})
  });
  const {sessionId}=await app.handle("/api/login",diagnosticLogin);
  const {report}=await app.handle("/api/scan",{sessionId,options:diagnosticOptions});
  const pages=calls.filter(c=>c.command==="show-interoperable-devices");
  assert.deepEqual(pages.map(c=>c.body),[0,1].map(offset=>({"details-level":"full",limit:500,offset})));
  assert.equal(report.reads.find(r=>r.name==="show-interoperable-devices").count,1);
  assert.equal(report.debug.requests.find(r=>r.name==="show-interoperable-devices").count,2);
  const external=report.inventory.gateways.filter(g=>g.externallyManaged);
  assert.deepEqual(external.map(g=>[g.uid,g.name,g.ipAddress]).sort(),[
    [partner.uid,"sample-partner","192.0.2.15"],["second-partner","Another partner","2001:db8::8"]
  ]);
  assert.deepEqual(report.inventory.communities[0].externalGatewayUids,[partner.uid]);
  assert.deepEqual(calls.filter(c=>c.command==="test-sic-status").map(c=>c.body.uid).sort(),["east","west"]);
  assert.deepEqual(calls.filter(c=>c.command==="run-script").map(c=>c.body.targets).sort(),[["east"],["west"]]);
  assert.ok(!JSON.stringify(report).includes(privateMarker));
  assert.doesNotMatch(JSON.stringify(report.debug),/sample-partner|192\.0\.2\.15|2001:db8/);
});

test("a denied interoperable-device inventory keeps the community peer visible with an unknown address",async t=>{
  const partner=object("partner-uid","Partner gateway","interoperable-device");
  const {app,calls}=setup(t,{
    "show-vpn-community-star":{...fixtures()["show-vpn-community-star"],"satellite-gateways":[partner]},
    "show-interoperable-devices":()=>denied(403)
  });
  const {sessionId}=await app.handle("/api/login",login);
  const {report}=await app.handle("/api/scan",{sessionId,options});
  const item=report.inventory.gateways.find(g=>g.uid===partner.uid);
  assert.equal(item.externallyManaged,true);
  assert.equal(item.name,partner.name);
  assert.equal(item.ipAddress,"");
  assert.deepEqual(report.inventory.communities[0].externalGatewayUids,[partner.uid]);
  assert.equal(report.debug.requests.find(r=>r.name==="show-interoperable-devices").failed,1);
  assert.ok(report.warnings.length);
  assert.equal(report.findings.length,6);
  assert.deepEqual(diagnosticsOnly(calls),[]);
  assert.ok(!JSON.stringify(report).includes(privateMarker));
});

test("diagnostics include all domain gateways with empty, inaccessible or memberless communities", async t => {
  for (const [communityUids, overrides] of [
    [[], {}],
    [[], {"show-vpn-communities-star":{objects:[],total:0}}],
    [[], {"show-vpn-communities-star":()=>denied(403), "show-vpn-communities-meshed":()=>denied(403)}],
    [["star"], {"show-vpn-community-star":{...star, name:"MyIntranet", "center-gateways":[], "satellite-gateways":[]}}],
    [["star"], {"show-vpn-community-star":()=>denied(403)}]
  ]) {
    const { app, calls } = setup(t, {...gatewayReplies, ...overrides});
    const { sessionId } = await app.handle("/api/login", diagnosticLogin);
    const { report } = await app.handle("/api/scan", {sessionId, options:{...diagnosticOptions,communityUids}});
    assert.equal(report.scope.gatewayScope,"domain");
    assert.deepEqual(report.inventory.gateways.map(g=>g.uid).sort(),["east","west"]);
    assert.deepEqual(report.inventory.gateways.map(g=>g.diagnostics[0].value).sort(),[0,1]);
    assert.deepEqual(calls.filter(c=>c.command==="test-sic-status").map(c=>c.body.uid).sort(),["east","west"]);
    assert.deepEqual(calls.filter(c=>c.command==="run-script").map(c=>c.body.targets[0]).sort(),["east","west"]);
    if (!communityUids.length) {
      assert.deepEqual(report.findings,[]);
      assert.deepEqual(report.inventory.communities,[]);
      assert.ok(!calls.some(c=>c.command.startsWith("show-vpn-community-") || c.command==="show-multiple-key-exchanges"));
    }
    assert.equal(JSON.stringify(report).includes(privateMarker),false);
  }
});

test("gateway diagnostics require true at login and scan, and honor a read-only login reply", async t => {
  for (const gatewayCheck of [undefined, false, "true", true]) {
    const { app, calls } = setup(t, { login: { sid: privateMarker, "read-only": true } });
    const result = await app.handle("/api/login", { ...login, gatewayCheck, "read-only": false });
    assert.equal(result.gatewayCheck, false);
    assert.deepEqual(calls.filter(c => c.command === "login").map(c => c.body["read-only"]), [gatewayCheck !== true]);
    if (gatewayCheck === true) assert.match(result.inventory.warnings.join(" "), /diagnostics unavailable/i);
    const { sessionId } = result;
    const before = calls.length;
    await assert.rejects(app.handle("/api/scan", { sessionId, options: diagnosticOptions }), { status: 400 });
    assert.equal(calls.length, before);
    const { report } = await app.handle("/api/scan", { sessionId, options });
    assert.ok(report.findings.length);
    assert.deepEqual(diagnosticsOnly(calls), []);
  }
  const { app, calls } = setup(t, gatewayReplies);
  const { sessionId, gatewayCheck } = await app.handle("/api/login", diagnosticLogin);
  assert.equal(gatewayCheck, true);
  for (const flag of [undefined, false, "true"]) {
    const { report } = await app.handle("/api/scan", { sessionId, options: { ...options, gatewayCheck: flag } });
    assert.equal(report.scope.gatewayCheck, undefined);
    assert.ok(report.inventory.gateways.every(g => !g.diagnostics));
  }
  assert.deepEqual(diagnosticsOnly(calls), []);
});

test("diagnostics pin the script, timeout, targets, task IDs and management context despite caller input", async t => {
  const { app, calls } = setup(t, gatewayReplies);
  const forged = { script: "untrusted", "script-name": "untrusted", targets: ["unselected"], timeout: 999,
    args: "untrusted", context: "global", uid: "unselected", "task-id": "untrusted", version: "v2" };
  const result = await app.handle("/api/login", { ...diagnosticLogin, managementType: "mds", domain: "CMA", ...forged });
  const { sessionId } = result;
  assert.equal(result.gatewayCheck, true);
  assert.deepEqual(calls.filter(c => c.command === "login").map(c => c.body), [
    { "read-only": false, user: login.username, domain: "CMA" }
  ]);
  for (const route of [...diagnosticCommands, "command", "list"]) {
    await assert.rejects(app.handle("/api/" + route, { sessionId, ...forged }), { status: 404 });
  }
  assert.deepEqual(diagnosticsOnly(calls), []);
  const { report } = await app.handle("/api/scan", { sessionId, ...forged, options: { ...diagnosticOptions, ...forged } });
  assert.equal(report.scope.gatewayCheck, true);
  const trace = diagnosticsOnly(calls);
  assert.equal(trace.length, 6);
  assert.ok(trace.every(c => c.sid === privateMarker + "CMA" && c.version === "v2.2"));
  for (const command of diagnosticCommands) {
    assert.deepEqual(report.reads.find(r => r.name === command), {
      name: command, version: "v2.2", context: "primary", count: 2, failed: 0
    });
  }
  for (const { uid, name } of peers) {
    const id = "diagnostic-" + uid;
    const expected = [
      { uid },
      { "script-name": "PQE ML-KEM override", script: "fw ctl get int use_mlkem_over_kyber", targets: [uid], timeout: 30 },
      { "task-id": id, "details-level": "full" }
    ];
    const sequence = trace.filter(({ body }) => body.uid === uid || body.targets?.includes(uid) || body["task-id"] === id);
    assert.deepEqual(sequence.map(c => c.command), diagnosticCommands);
    assert.deepEqual(sequence.map(c => c.body), expected);
    assert.deepEqual(report.inventory.gateways.find(g => g.uid === uid).diagnostics, [
      { name, sic: "communicating", value: uid === "west" ? 0 : 1, reason: "" }
    ]);
  }
  assert.equal(JSON.stringify([result, report]).includes(privateMarker), false);
  const config = await app.handle("/api/scan", { sessionId, options });
  assert.notEqual(config.report.scopeId, report.scopeId);
  assert.equal(diagnosticsOnly(calls).length, 6);
});

test("only communicating SIC permits the script and a failed peer cannot borrow the other's result", async t => {
  for (const status of ["not communicating", "initialized", "failed", "unknown", privateMarker, undefined]) {
    const { app, calls } = setup(t, { ...gatewayReplies,
      "test-sic-status": ({ uid }) => uid === "east" ? communicating : { "sic-status": status, "sic-message": privateMarker }
    });
    const { sessionId } = await app.handle("/api/login", diagnosticLogin);
    const { report } = await app.handle("/api/scan", { sessionId, options: diagnosticOptions });
    assert.deepEqual(calls.filter(c => c.command === "run-script").map(c => c.body.targets), [["east"]]);
    const rows = report.inventory.gateways.flatMap(g => g.diagnostics);
    const west = rows.find(d => d.name === "West");
    assert.equal(west.value, null);
    assert.match(west.reason, /skipped/i);
    assert.equal(rows.find(d => d.name === "East").value, 1);
    assert.ok(report.warnings.length);
    assert.equal(JSON.stringify(report).includes(privateMarker), false);
  }
});

test("community proposals show configured Kyber independently of the gateway override", async t => {
  let previous;
  for (const value of [0, 1]) {
    const data = fixtures();
    const community = data["show-vpn-community-star"];
    const profile = data["show-multiple-key-exchanges"];
    const { app } = setup(t, { ...gatewayReplies,
      "show-vpn-community-star": {
        ...community, "ike-phase-2": { ...community["ike-phase-2"], "use-standard-proposal": false }
      },
      "show-multiple-key-exchanges": {
        ...profile, "additional-key-exchange-1-methods": ["Kyber-768"]
      },
      "show-task": body => {
        const reply = gatewayReplies["show-task"](body);
        const detail = reply.tasks[0]["task-details"][0];
        detail.responseMessage = Buffer.from("use_mlkem_over_kyber = " + value).toString("base64");
        return reply;
      }
    });
    const { sessionId } = await app.handle("/api/login", diagnosticLogin);
    const { report } = await app.handle("/api/scan", { sessionId, options: diagnosticOptions });
    assert.equal(report.negotiation, "Unverified");
    assert.ok(report.inventory.gateways.every(g => g.diagnostics[0].value === value));
    const q2 = report.findings.filter(row => row.check === "Q2");
    assert.equal(q2.length,2);
    assert.equal(q2.find(row => row.phase === "Phase 1").exchange, "Standard fallback allowed");
    assert.equal(q2.find(row => row.phase === "Phase 2").exchange, "PQC required");
    assert.ok(q2.every(row=>row.status==="finding"));
    if (previous) assert.deepEqual(report.findings,previous);
    previous = report.findings;
  }
});

test("denied SIC, script or polling and failed tasks yield sanitized unknown diagnostics", async t => {
  for (const failing of [...diagnosticCommands, "failed task"]) {
    const failedTask = failing === "failed task";
    const { app, calls } = setup(t, { ...gatewayReplies, ...(failedTask ? {
      "show-task": body => {
        const reply = gatewayReplies["show-task"](body);
        reply.tasks[0].status = "failed";
        reply.tasks[0]["task-details"][0].responseError = privateMarker;
        return reply;
      }
    } : { [failing]: () => denied(403) }) });
    const { sessionId } = await app.handle("/api/login", diagnosticLogin);
    const { report } = await app.handle("/api/scan", { sessionId, options: diagnosticOptions });
    if (!failedTask) assert.equal(report.reads.find(r => r.name === failing).failed, 2);
    if (failing === "test-sic-status") assert.ok(!calls.some(c => c.command === "run-script"));
    if (failing === "run-script") assert.ok(!calls.some(c => c.command === "show-task"));
    assert.ok(report.warnings.length);
    assert.equal(report.inventory.gateways.length, 2);
    for (const g of report.inventory.gateways) {
      assert.equal(g.diagnostics[0].value, null);
      assert.ok(g.diagnostics[0].reason);
    }
    assert.equal(JSON.stringify(report).includes(privateMarker), false);
  }
});

test("cancelling during SIC prevents a subsequent gateway script even when SIC succeeds", async t => {
  const { app, calls } = setup(t, { ...gatewayReplies,
    "test-sic-status": async () => {
      await app.handle("/api/cancel", { sessionId });
      return communicating;
    }
  });
  const { sessionId } = await app.handle("/api/login", diagnosticLogin);
  await assert.rejects(app.handle("/api/scan", { sessionId, options: diagnosticOptions }), /stopped/i);
  assert.ok(calls.some(c => c.command === "test-sic-status"));
  assert.ok(!calls.some(c => c.command === "run-script" || c.command === "show-task"));
  assert.equal((await app.handle("/api/progress", { sessionId })).busy, false);
});

test("authentication expiry during task polling aborts the assessment without a partial report", async t => {
  const { app, calls, sessions } = setup(t, { ...gatewayReplies, "show-task": () => denied(401) });
  const { sessionId } = await app.handle("/api/login", diagnosticLogin);
  await assert.rejects(app.handle("/api/scan", { sessionId, options: diagnosticOptions }),
    err => err.status === 401 && !String(err.message).includes(privateMarker));
  assert.ok(calls.some(c => c.command === "show-task"));
  assert.equal(sessions.sessions.size,0);
  await assert.rejects(app.handle("/api/progress", { sessionId }), {status:401});
});

test("debug separates session discovery from each scan and counts every list page and task poll", async t => {
  const attempts=new Map();
  const {app,calls,sessions}=setup(t,{...gatewayReplies,"show-task":body=>{
    const id=body["task-id"];
    const n=attempts.get(id)||0;
    attempts.set(id,n+1);
    if (!n) return {tasks:[{"task-id":id,status:"in progress"}]};
    return gatewayReplies["show-task"](body);
  }});
  sessions.taskPollIntervalMs=1;
  const {sessionId}=await app.handle("/api/login",diagnosticLogin);
  const discovery=calls.filter(c=>c.command!=="login");
  const start=calls.length;
  const {report}=await app.handle("/api/scan",{sessionId,options:diagnosticOptions});
  const {requests,issues}=report.debug;
  assert.deepEqual(issues,[]);
  const scan=calls.slice(start);
  for (const [phase,expected] of [["discovery",discovery],["assessment",scan]]) {
    const grouped=requests.filter(r=>r.phase===phase);
    assert.equal(grouped.length,new Set(expected.map(c=>c.command)).size);
    for(const row of grouped) {
      assert.deepEqual(row,{phase,name:row.name,count:expected.filter(c=>c.command===row.name).length,failed:0});
    }
  }
  assert.equal(report.reads.find(r=>r.name==="show-gateways-and-servers").count,1);
  assert.equal(requests.find(r=>r.name==="show-gateways-and-servers").count,2);
  assert.equal(requests.find(r=>r.name==="show-task").count,4);
  assert.doesNotMatch(JSON.stringify(report.debug),/hidden-credential-material|diagnostic-|login|logout|script-name|task-id/);

  const rerunStart=calls.length;
  const again=await app.handle("/api/scan",{sessionId,options});
  const repeated=again.report.debug.requests;
  assert.deepEqual(repeated.filter(r=>r.phase==="discovery"),requests.filter(r=>r.phase==="discovery"));
  assert.equal(repeated.filter(r=>r.phase==="assessment").reduce((n,row)=>n+row.count,0),calls.length-rerunStart);
  assert.ok(!repeated.some(r=>diagnosticCommands.includes(r.name)));
});

test("API debug retains only approved codes and request identities, never raw error responses", async t=>{
  const exception=(statusCode,code)=>{throw Object.assign(new Error(privateMarker),{
    phase:"api-response",statusCode,responsePreview:privateMarker,
    response:{code,message:privateMarker,password:privateMarker,sid:privateMarker,errors:[{message:privateMarker}]}
  });};
  const {app}=setup(t,{
    "show-vpn-communities-meshed":()=>exception(403,"generic_err_no_permissions"),
    "show-multiple-key-exchanges":()=>exception(400,"generic_err_"+privateMarker)
  });
  const {sessionId}=await app.handle("/api/login",login);
  const {report}=await app.handle("/api/scan",{sessionId,options});
  const {requests,issues}=report.debug;
  assert.deepEqual(issues.map(i=>[i.phase,i.name,i.target,i.status,i.code]),[
    ["discovery","show-vpn-communities-meshed","List offset 0",403,"generic_err_no_permissions"],
    ["assessment","show-multiple-key-exchanges","profile",400,"invalid_request"]
  ]);
  assert.equal(requests.filter(r=>r.failed===1).length,2);
  assert.match(issues[0].next,/permissions/);
  assert.match(issues[1].next,/parameters/);
  assert.ok(!JSON.stringify(report).includes(privateMarker));
  const rerun=await app.handle("/api/scan",{sessionId,options:{...options,communityUids:[]}});
  assert.deepEqual(rerun.report.debug.issues,[issues[0]]);
});

test("failed page fetches and inconsistent data on successful pages have separate failure counts", async t=>{
  for(const [reply,code,status,failed] of [
    [()=>denied(503),"service_error",503,1],
    [()=>({objects:[peers[0]],total:2}),"page_uid",null,0],
    [()=>({objects:[],total:2}),"page_progress",null,0],
    [()=>({objects:[],total:3}),"inventory_changed",null,0],
    [()=>{throw Object.assign(new Error(privateMarker),{phase:"timeout"});},"timeout",null,1],
    [()=>{throw Object.assign(new Error(privateMarker),{phase:"socket"});},"socket",null,1],
    [()=>{throw Object.assign(new Error(privateMarker),{phase:"response-parse",statusCode:502});},"response_parse",502,1]
  ]) {
    const name="show-gateways-and-servers";
    const {app}=setup(t,{[name]:({offset})=>offset===0?{objects:[peers[0]],total:2}:reply()});
    const {sessionId}=await app.handle("/api/login",login);
    const {report}=await app.handle("/api/scan",{sessionId,options:{...options,communityUids:[]}});
    const {requests,issues}=report.debug;
    assert.deepEqual(requests.find(r=>r.name===name),{phase:"assessment",name,count:2,failed});
    assert.deepEqual(report.reads.find(r=>r.name===name),{name,context:"primary",version:"v2.2",count:1,failed:1});
    assert.equal(issues[0].target,"List offset 1");
    assert.equal(issues[0].code,code);
    assert.equal(issues[0].status,status);
    assert.ok(!JSON.stringify(report).includes(privateMarker));
  }
});

test("known server validation codes distinguish missing command versions, domain and object errors even with HTTP 400", async t=>{
  for(const [code,advice] of [
    ["generic_err_command_version_not_found",/command support/],
    ["err_inappropriate_domain_type",/domain/],
    ["generic_err_missing_required_parameters",/parameters/],
    ["generic_err_object_type_wrong",/inventory type/]
  ]) {
    const {app}=setup(t,{"show-multiple-key-exchanges":()=>{
      throw Object.assign(new Error(privateMarker),{statusCode:400,response:{errors:[{code,message:privateMarker}]}});
    }});
    const {sessionId}=await app.handle("/api/login",login);
    const {report}=await app.handle("/api/scan",{sessionId,options});
    const [issue]=report.debug.issues;
    assert.equal(issue.code,code);
    assert.equal(issue.status,400);
    assert.match(issue.next,advice);
    assert.ok(!JSON.stringify(report).includes(privateMarker));
  }
});

test("rejected gateway commands and unverified gateway evidence can be traced to the right member", async t=>{
  for(const [name,reply,code,failed] of [
    ["test-sic-status",{"sic-status":privateMarker},"sic_unconfirmed",0],
    ["run-script",()=>denied(403),"denied",1],
    ["run-script",{tasks:[]},"task_id_missing",0],
    ["run-script",{tasks:["one","two"]},"task_count",0],
    ["show-task",()=>denied(429),"throttled",1],
    ["show-task",{tasks:[{"task-id":privateMarker,status:"succeeded"}]},"task_mismatch",0],
    ["show-task",{tasks:[{status:"failed"}]},"task_failed",0],
    ["show-task",{tasks:[{status:"in progress"}]},"poll_limit",0],
    ["show-task",{tasks:[{status:"succeeded","task-details":{}}]},"task_details",0],
    ["show-task",{tasks:[{status:"succeeded","task-details":[{gatewayUid:privateMarker}]}]},"target_mismatch",0],
    ["show-task",{tasks:[{status:"succeeded","task-details":[{responseError:privateMarker}]}]},"execution_failed",0],
    ["show-task",{tasks:[{status:"succeeded","task-details":[{responseMessage:"bad!"}]}]},"missing_output",0],
    ["show-task",{tasks:[{status:"succeeded","task-details":[{responseMessage:Buffer.from(privateMarker).toString("base64")}]}]},"unexpected_output",0]
  ]) {
    const {app,sessions}=setup(t,{...gatewayReplies,[name]:reply});
    sessions.taskPollAttempts=1;
    const {sessionId}=await app.handle("/api/login",diagnosticLogin);
    const {report}=await app.handle("/api/scan",{sessionId,options:diagnosticOptions});
    const {requests,issues}=report.debug;
    assert.equal(requests.find(r=>r.name===name).failed,failed*2,code);
    assert.deepEqual(issues.map(i=>i.target).sort(),["East","West"],code);
    for(const issue of issues) {
      assert.equal(issue.name,name,code);
      assert.equal(issue.phase,"assessment");
      assert.equal(issue.code,code);
      assert.ok(issue.reason && issue.next);
    }
    assert.doesNotMatch(JSON.stringify(report),/hidden-credential-material|diagnostic-east|diagnostic-west|responseMessage|responseError|task-id/);
  }
});

test("mismatched object identity is an evidence gap even when the Management API returned successfully",async t=>{
  const {app}=setup(t,{"show-vpn-community-star":{...star,uid:privateMarker}});
  const {sessionId}=await app.handle("/api/login",login);
  const {report}=await app.handle("/api/scan",{sessionId,options});
  const {requests,issues}=report.debug;
  assert.equal(requests.find(r=>r.name==="show-vpn-community-star").failed,0);
  assert.deepEqual(issues.map(i=>[i.name,i.target,i.code]),[["show-vpn-community-star","Partner","identity_mismatch"]]);
  assert.ok(!JSON.stringify(report).includes(privateMarker));
});

test("one script per SIC-confirmed member supplies missing cluster releases without extra requests",async t=>{
  const cluster={...peers[0],type:"simple-cluster"};
  const members=[{uid:"west-a",name:"Member A"},{uid:"west-b",name:"Member B"}];
  const {app,calls}=setup(t,{...gatewayReplies,
    "show-gateways-and-servers":{objects:[cluster,peers[1]],total:2},
    "show-simple-cluster":{...cluster,"cluster-members":members},
    "show-vpn-community-star":{...fixtures()["show-vpn-community-star"],"center-gateways":[cluster]},
    "show-task":body=>{
      const reply=gatewayReplies["show-task"](body);
      const [detail]=reply.tasks[0]["task-details"];
      const version=detail.gatewayUid==="east"?"20":"10";
      const take=detail.gatewayUid==="west-b"?25:24;
      const text="use_mlkem_over_kyber = 0\nHOTFIX_R82_"+version+"_JUMBO_HF_MAIN\tTake:  "+take;
      detail.responseMessage=Buffer.from(text).toString("base64");
      return reply;
    }
  });
  const {sessionId}=await app.handle("/api/login",diagnosticLogin);
  const {report}=await app.handle("/api/scan",{sessionId,options:{...diagnosticOptions,
    versionCheck:true,script:"caller-supplied script",targets:["other"],command:"caller-supplied command"}});
  assert.equal(report.scope.versionCheck,true);
  const [a,b]=report.inventory.gateways.find(g=>g.uid===cluster.uid).diagnostics;
  assert.deepEqual([a.release,a.take,b.release,b.take],["R82.10",24,"R82.10",25]);
  assert.equal(report.inventory.gateways.find(g=>g.uid===cluster.uid).version,"R82.20");
  assert.equal(report.debug.issues.length,0);
  const q1=report.findings.find(f=>f.check==="Q1");
  assert.equal(q1.status,"met",q1.evidence);
  assert.equal(q1.title,"VPN Community Requires IKEv2 Only");
  assert.match(q1.evidence,/IKEv2 Only/);
  assert.equal(q1.technicalDetails,"encryption-method = ikev2 only");
  assert.doesNotMatch(q1.evidence,/Member [AB]|Take|R82/);
  const scripts=calls.filter(c=>c.command==="run-script");
  assert.deepEqual(scripts.map(c=>c.body.targets[0]).sort(),["east","west-a","west-b"]);
  assert.ok(scripts.every(c=>c.body.script===combinedCommand && c.body.targets.length===1));
  assert.equal(diagnosticsOnly(calls).length,9);
  assert.doesNotMatch(JSON.stringify(report),/caller-supplied|HOTFIX_R82|hidden-credential-material/);
  const config=await app.handle("/api/scan",{sessionId,options});
  assert.deepEqual(config.report.findings,report.findings);
  assert.deepEqual(config.report.debug.issues,[]);
  assert.equal(calls.filter(c=>c.command==="show-simple-cluster").length,1);
  assert.equal(diagnosticsOnly(calls).length,9);
});

test("version checks require diagnostics and a strict boolean; legacy scans keep the standalone getter",async t=>{
  const {app,calls}=setup(t,gatewayReplies);
  const {sessionId}=await app.handle("/api/login",diagnosticLogin);
  await assert.rejects(app.handle("/api/scan",{sessionId,options:{...options,versionCheck:true}}),{status:400});
  assert.deepEqual(diagnosticsOnly(calls),[]);
  const result=await app.handle("/api/scan",{sessionId,options:{...diagnosticOptions,versionCheck:"true"}});
  assert.equal(result.report.scope.versionCheck,undefined);
  assert.ok(calls.filter(c=>c.command==="run-script").every(c=>c.body.script==="fw ctl get int use_mlkem_over_kyber"));
  const {report}=await app.handle("/api/scan",{sessionId,options:{...diagnosticOptions,versionCheck:true}});
  assert.notEqual(report.scopeId,result.report.scopeId);
  assert.ok(report.inventory.gateways.every(g=>g.diagnostics[0].value!=null && g.diagnostics[0].take===null));
  assert.ok(report.debug.issues.some(i=>i.code==="hotfix_unknown"));
  assert.equal(report.debug.requests.find(r=>r.name==="run-script").failed,0);
});
