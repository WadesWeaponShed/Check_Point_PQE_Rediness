import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { apiUrl, CheckPointClient, normalizeBaseUrl } from "../src/check-point-client.js";
import { SessionManager } from "../src/session-manager.js";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";

const mockPassword = randomUUID();

test("transport logs metadata only, clears written login bytes and drops raw upstream errors", async t => {
  const secret = randomUUID(), events = [];
  let reply, sent;
  const request=t.mock.method(https, "request", (_url, _options, onResponse) => {
    const req=new EventEmitter();
    req.setTimeout=()=>{};
    req.end=payload=>{
      sent=payload;
      assert.equal(JSON.parse(payload.toString())["api-key"],secret);
      req.emit("finish");
      if (reply instanceof Error) return req.emit("error",reply);
      onResponse(Object.assign(Readable.from([reply]),{statusCode:403}));
    };
    return req;
  });
  syncBuiltinESMExports();
  t.after(()=>{ request.mock.restore(); syncBuiltinESMExports(); });
  const client=new CheckPointClient({baseUrl:"https://example.invalid/"+secret,logger:e=>events.push(e)});
  for(const [response,code] of [
    [JSON.stringify({code:"generic_err_no_permissions",message:secret}),"generic_err_no_permissions"],
    [JSON.stringify({errors:[{message:secret,code:secret}]}),undefined],
    [secret,undefined],
    [new Error(secret),undefined]
  ]) {
    reply=response;
    await assert.rejects(client.command("login",{"api-key":secret}),error=>{
      assert.equal(error.code,code);
      assert.ok(!error.message.includes(secret) && !JSON.stringify(error).includes(secret));
      assert.ok(!error.response && !error.responsePreview && !error.cause);
      return true;
    });
    assert.ok(Buffer.isBuffer(sent) && sent.every(byte=>byte===0));
  }
  assert.deepEqual(events,Array.from({length:4},()=>({event:"request",command:"login"})));
});

test("self-signed certificates default on while explicit TLS verification is preserved for every management type", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /<input\b[^>]*name="ignoreTls"[^>]*\bchecked\b/);
  class TlsClient {
    constructor(options) { Object.assign(this, options); }
    withSid(sid) { return new TlsClient({ ...this, sid }); }
    async command() { return { sid: "test-sid" }; }
  }
  for (const mode of [{}, { smart1Cloud: true }, { mdsMode: true, domain: "Domain-A" }]) {
    for (const ignoreTls of [undefined, true, false]) {
      const sessions = new SessionManager({ clientFactory: options => new TlsClient(options) });
      const login = await sessions.login({ host: "example.com", username: "admin", password: mockPassword, ...mode, ...(ignoreTls === undefined ? {} : { ignoreTls }) });
      for (const [context, state] of Object.entries(login.contexts)) {
        if (state.available) assert.equal(sessions.client(login.sessionId, context).rejectUnauthorized, ignoreTls === false);
      }
      await sessions.logout(login.sessionId);
    }
  }
});

import { mkdtemp, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CatalogManager, parseVersions, compareVersions, catalogDiff } from "../src/catalog-manager.js";
import { parseReleaseMapping, buildCatalog } from "../scripts/generate-command-catalog.mjs";

test("official version discovery orders numerically and parses release mappings without executing code", () => {
  assert.deepEqual(parseVersions('var versions=[{"key":"v2.10"},{"key":"v2.2"},{"key":"v2.2"}]; throw Error("never execute");'), ["v2.2", "v2.10"]);
  assert.ok(compareVersions("v1.9.1", "v1.9") > 0);
  assert.throws(() => parseVersions("unrecognized"), /Unrecognized/);
  assert.deepEqual(parseReleaseMapping('<table id="versions-releases"><tr><td>v2.2</td><td><a>R82.20</a></td></tr></table>'), { "v2.2": "R82.20" });
});

test("explicit version URLs preserve SMS and Smart-1 Cloud paths", () => {
  assert.equal(apiUrl({ baseUrl: "https://mgmt.example.com" }, "show-hosts", "v2.2").pathname, "/web_api/v2.2/show-hosts");
  assert.equal(apiUrl({ baseUrl: "https://tenant.example.com/context/web_api", smart1Cloud: true }, "show-hosts", "v2.1").pathname, "/context/web_api/v2.1/show-hosts");
  assert.throws(() => apiUrl({ baseUrl: "https://mgmt.example.com" }, "show-hosts", "../../"), /Invalid/);
});

test("catalog update persists valid versions, reports diffs, and preserves working catalogs on malformed downloads", async () => {
  const root = await mkdtemp(join(tmpdir(), "cp-catalog-test-"));
  const bundle = join(root, "bundle"), cache = join(root, "cache");
  await mkdir(bundle);
  const source = { commands: [{ name: { web: "show-hosts" }, type: "show" }], objects: [] };
  const initial = buildCatalog(source, { chapters: [] }, "v2.1");
  await writeFile(join(bundle, "check-point-api-v2.1.json"), JSON.stringify(initial));
  let corrupt = false;
  const fetcher = async url => ({ ok: true, text: async () => {
    if (url.endsWith("versions.js")) return 'var versions=[{"key":"v2.1"},{"key":"v2.2"}];';
    if (url.endsWith("api_versions.html")) return '<table id="versions-releases"><tr><td>v2.2</td><td>R82.20</td></tr></table>';
    if (url.endsWith("content.json")) return JSON.stringify({ chapters: [] });
    if (corrupt && url.includes("v2.2")) return '{"commands": []}';
    return JSON.stringify(url.includes("v2.2") ? { ...source, commands: [...source.commands, { name: { web: "add-host" }, type: "add" }] } : source);
  } });
  try {
    const manager = await new CatalogManager({ directory: cache, bundled: bundle, fetcher }).init();
    const first = manager.update();
    assert.equal(first, manager.update(), "concurrent update calls share a job");
    const status = await first;
    assert.deepEqual(status.installed, ["v2.1", "v2.2"]);
    assert.deepEqual(status.changes.find(c => c.version === "v2.2").added, ["add-host"]);
    assert.deepEqual(status.versionChanges.find(c => c.version === "v2.2").added, ["add-host"]);
    const repeated = await manager.update();
    assert.deepEqual(repeated.changes.find(c => c.version === "v2.2").added, []);
    assert.deepEqual(repeated.versionChanges.find(c => c.version === "v2.2").added, ["add-host"]);
    assert.equal(manager.get("v2.2").release, "R82.20");
    assert.deepEqual(manager.get("v2.2").commands.find(c=>c.name === "show-hosts").documentedVersions, ["v2.1","v2.2"]);
    corrupt = true;
    await assert.rejects(manager.update(), /schema/);
    assert.equal(manager.get("v2.2").commandCount, 2);
    const restored = await new CatalogManager({ directory: cache, bundled: bundle, fetcher }).init();
    assert.equal(restored.get("v2.2").commandCount, 2);
    const changed = structuredClone(initial);
    changed.commands[0].deprecated = true;
    assert.deepEqual(catalogDiff(initial, changed).deprecated, ["show-hosts"]);
    assert.throws(()=>manager.get("../invalid"), /not installed/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("context capability negotiation rejects unsupported versions and pins script task polls", async () => {
  const calls = [];
  class VersionClient {
    constructor(options) { Object.assign(this, options); }
    withSid(sid) { return new VersionClient({ ...this, sid }); }
    async command(command, body, version) {
      calls.push({ command, version, sid: this.sid });
      if (command === "login") return { sid: body.domain || "primary" };
      if (command === "show-api-versions") return { "supported-versions": this.sid === "Global" ? ["2.1"] : ["2.1","2.2"], "current-version": "2.2" };
      if (command === "run-script") return { tasks: [{ "task-id": "id" }] };
      if (command === "show-task") return { tasks: [{ "task-details": [{ responseMessage: Buffer.from("done").toString("base64") }] }] };
      return {};
    }
  }
  const sessions = new SessionManager({ clientFactory: o=>new VersionClient(o), largeEnvironmentApiConcurrency: 1 });
  const login = await sessions.login({ host:"mds.example.com", username:"admin", password:mockPassword, mdsMode:true, largeEnvironmentMode:true });
  await sessions.command(login.sessionId, "show-hosts", {}, "primary", "v2.2");
  await assert.rejects(sessions.command(login.sessionId, "show-hosts", {}, "global", "v2.2"), /not verified/);
  await sessions.runScript(login.sessionId, { script:"echo done", targets:["gateway"] }, "primary", "v2.2");
  assert.equal(calls.find(c=>c.command==="show-task").version, "v2.2");
  assert.equal(calls.filter(c=>c.command==="show-hosts").length, 1);
});

test("capability detection failure leaves login and unversioned framework calls available", async () => {
  class Client {
    constructor(o) { Object.assign(this,o); }
    withSid(sid) { return new Client({...this,sid}); }
    async command(command) {
      if(command==="login") return {sid:"sid"};
      if(command==="show-api-versions") throw new Error("Unavailable");
      return {ok:true};
    }
  }
  const sessions=new SessionManager({clientFactory:o=>new Client(o)});
  const login=await sessions.login({host:"sms.example.com",username:"admin",password:mockPassword});
  assert.match((await sessions.capabilities(login.sessionId)).error,/Unavailable/);
  assert.equal((await sessions.command(login.sessionId,"show-hosts")).ok,true);
  await assert.rejects(sessions.command(login.sessionId,"show-hosts",{},"primary","v2.2"),/not verified/);
});


test("normalizes SMS and Smart-1 Cloud API URLs", () => {
  assert.equal(normalizeBaseUrl("mgmt.example.com", "443"), "https://mgmt.example.com");
  assert.equal(
    normalizeBaseUrl("https://tenant.maas.checkpoint.com/customer/abc", "", { smart1Cloud: true }),
    "https://tenant.maas.checkpoint.com/customer/abc/web_api"
  );
  assert.equal(
    apiUrl({ baseUrl: "https://mgmt.example.com", smart1Cloud: false }, "show-hosts").pathname,
    "/web_api/show-hosts"
  );
});

test("creates MDS contexts, runs commands, polls run-script, and logs out", async (t) => {
  const requests = [];
  let loginCount = 0;
  let taskPolls = 0;
  class MockClient {
    constructor(options) {
      Object.assign(this, options);
    }
    withSid(sid) {
      return new MockClient({ ...this, sid });
    }
    async command(command, body = {}) {
      requests.push({ command, body, sid: this.sid || "" });
      let result;
      if (command === "login") {
        assert.equal(body.password,mockPassword);
        result = { sid: `sid-${++loginCount}` };
      }
      else if (command === "show-hosts") result = { objects: [{ name: "host-a" }], total: 1 };
      else if (command === "run-script") result = { tasks: [{ "task-id": "task-1" }] };
      else if (command === "show-task") {
        taskPolls += 1;
        result = taskPolls < 2
          ? { tasks: [{ "task-details": [] }] }
          : { tasks: [{ "task-details": [{ statusDescription: "R81.20" }] }] };
      } else result = { message: "OK" };
      return result;
    }
    async list(command, body = {}) {
      return (await this.command(command, body)).objects;
    }
  }

  const sessions = new SessionManager({
    taskPollAttempts: 3,
    taskPollIntervalMs: 1,
    clientFactory: (options) => new MockClient(options)
  });
  const connected = await sessions.login({
    host: "https://mds.example.com",
    authMode: "password",
    username: "admin",
    password: mockPassword,
    mdsMode: true,
    domain: "Domain-A"
  });

  assert.deepEqual(
    Object.fromEntries(Object.entries(connected.contexts).map(([key, value]) => [key, value.available])),
    { primary: true, mds: true, global: true, "system-data": true }
  );
  assert.equal(connected.largeEnvironmentMode, false);
  assert.equal(requests.filter(({ command }) => command === "login").length, 4);
  assert.ok(requests.some(({ body }) => body.domain === "Global"));
  assert.ok(requests.every(({ body }) => !Object.hasOwn(body,"password")));

  const objects = await sessions.list(connected.sessionId, "show-hosts", {}, "global");
  assert.equal(objects[0].name, "host-a");
  assert.equal(requests.find(({ command }) => command === "show-hosts").sid, "sid-3");

  const script = await sessions.runScript(connected.sessionId, {
    "script-name": "test",
    script: "show version",
    targets: ["gw"]
  }, "mds");
  assert.equal(script.output, "R81.20");
  assert.deepEqual(script.taskSummary, [{
    id: "",
    name: "run-script",
    status: "unknown",
    progress: null,
    startedAt: "",
    lastUpdatedAt: "",
    targets: [],
    output: "",
    statusDescription: "R81.20",
    errors: [],
    executions: [{ target: "", status: "", message: "R81.20", output: "", error: "" }]
  }]);
  assert.equal(requests.find(({ command }) => command === "run-script").sid, "sid-2");
  assert.equal(taskPolls, 2);

  const logout = await sessions.logout(connected.sessionId);
  assert.equal(logout.closedContexts, 4);
  assert.throws(() => sessions.get(connected.sessionId), /Session not found/);
});

test("large-environment mode applies separate API and run-script throttles", async () => {
  let activeApi = 0;
  let maxActiveApi = 0;
  let activeScripts = 0;
  let maxActiveScripts = 0;

  class ThrottleClient {
    constructor(options) { Object.assign(this, options); }
    withSid(sid) { return new ThrottleClient({ ...this, sid }); }
    async command(command) {
      if (command === "login") return { sid: "large-sid" };
      if (command === "logout") return { message: "OK" };
      const isScript = command === "run-script";
      if (isScript) {
        activeScripts += 1;
        maxActiveScripts = Math.max(maxActiveScripts, activeScripts);
      } else {
        activeApi += 1;
        maxActiveApi = Math.max(maxActiveApi, activeApi);
      }
      await new Promise((resolve) => setTimeout(resolve, 5));
      if (isScript) {
        activeScripts -= 1;
        return { tasks: [{ "task-details": [{ statusDescription: "done" }] }] };
      }
      activeApi -= 1;
      return { ok: true };
    }
  }

  const sessions = new SessionManager({
    largeEnvironmentApiConcurrency: 2,
    largeEnvironmentRunScriptConcurrency: 1,
    clientFactory: (options) => new ThrottleClient(options)
  });
  const connected = await sessions.login({
    host: "https://large.example.com",
    authMode: "password",
    username: "admin",
    password: mockPassword,
    largeEnvironmentMode: true
  });

  await Promise.all(Array.from({ length: 6 }, () =>
    sessions.command(connected.sessionId, "show-hosts")
  ));
  await Promise.all(Array.from({ length: 3 }, () =>
    sessions.runScript(connected.sessionId, { script: "show version", targets: ["gw"] })
  ));

  assert.equal(connected.largeEnvironmentMode, true);
  assert.equal(maxActiveApi, 2);
  assert.equal(maxActiveScripts, 1);
});

test("run-script keeps decoded output and errors attached to their gateway targets", async () => {
  class ScriptClient {
    constructor(options) { Object.assign(this, options); }
    withSid(sid) { return new ScriptClient({ ...this, sid }); }
    async command(command) {
      if (command === "login") return { sid: "script-sid" };
      if (command === "logout") return { ok: true };
      if (command === "run-script") return {
        tasks: [{
          "task-id": "task-output-1",
          "task-name": "run-script",
          status: "succeeded",
          "progress-percentage": 100,
          "task-details": [
            { gatewayName: "gw-east", responseMessage: Buffer.from("east output").toString("base64") },
            { gatewayName: "gw-west", responseError: "SSH connection failed" }
          ]
        }]
      };
      return {};
    }
  }
  const sessions = new SessionManager({ clientFactory: (options) => new ScriptClient(options) });
  const connected = await sessions.login({ host: "mgmt.example.com", authMode: "api-key", apiKey: randomUUID() });
  const result = await sessions.runScript(connected.sessionId, { script: "cplp list", targets: ["gw-east", "gw-west"] });

  assert.equal(result.output, "east output");
  assert.deepEqual(result.taskSummary[0].targets, ["gw-east", "gw-west"]);
  assert.deepEqual(result.taskSummary[0].executions, [
    { target: "gw-east", status: "", message: "", output: "east output", error: "" },
    { target: "gw-west", status: "", message: "", output: "", error: "SSH connection failed" }
  ]);
});

test("only explicit single-domain diagnostics request assigned permissions and a read-only reply is honored", async () => {
  for (const [options, expected, forced] of [
    [{}, true],
    [{ primaryOnly: true, gatewayCheck: "true" }, true],
    [{ primaryOnly: "true", gatewayCheck: true }, true],
    [{ gatewayCheck: true, mdsMode: true, domain: "Lab" }, true],
    [{ primaryOnly: true, gatewayCheck: true }, false],
    [{ primaryOnly: true, gatewayCheck: true }, false, true]
  ]) {
    const logins = [];
    const client = {
      withSid() { return this; },
      async command(name, body) {
        if (name === "login") logins.push(body);
        return { sid: "sid", "read-only": forced };
      }
    };
    const sessions = new SessionManager({ clientFactory: () => client });
    const login = await sessions.login({ host: "example.invalid", authMode: "api-key", apiKey: randomUUID(), ...options });
    assert.equal(logins[0]["read-only"], expected);
    assert.ok(logins.slice(1).every(body => body["read-only"] === true));
    if (!expected) assert.equal(logins.length, 1);
    assert.equal(login.readOnly, expected || forced === true);
    assert.equal(sessions.describe(login.sessionId).readOnly, login.readOnly);
    await sessions.logout(login.sessionId);
  }
});

async function diagnosticTest(replies) {
  const calls = [];
  const client = {
    withSid() { return this; },
    async command(name, body, version) {
      if (name === "login") return { sid: "sid" };
      if (name === "show-api-versions") return { "supported-versions": ["2.1"] };
      assert.equal(version, "v2.1");
      calls.push(name);
      if (name === "show-task") assert.deepEqual(body, { "task-id": "one", "details-level": "full" });
      assert.ok(replies.length, "Unexpected management request");
      const response = replies.shift();
      if (response instanceof Error) throw response;
      return response;
    }
  };
  const sessions = new SessionManager({
    clientFactory: () => client, taskPollIntervalMs: 1, taskPollAttempts: 2
  });
  const login = await sessions.login({ host: "example.invalid", username: "user", password: mockPassword,
    primaryOnly: true, gatewayCheck: true });
  const run = (beforeCommand = () => {}) => sessions.runScript(login.sessionId,
    { targets: ["gw"], script: "show version" }, "primary", "v2.1", { beforeCommand });
  return { calls, run };
}

test("single-target diagnostics poll string, object and top-level IDs until the actual execution completes", async () => {
  const detail = { gatewayName: "gateway", "gateway-uid": "gw", statusCode: 0,
    responseMessage: Buffer.from("result").toString("base64") };
  for (const start of [
    { tasks: ["one"] }, { "task-id": "one" },
    { tasks: [{ "task-id": "one", "task-details": [detail] }] },
    { tasks: [{ "task-id": "one", "task-details": [{ statusDescription: "Starting" }] }] }
  ]) {
    const { run, calls } = await diagnosticTest([start,
      { tasks: [{ "task-id": "one", status: "in progress", "task-details": [detail] }] },
      { tasks: [{ "task-id": "one", status: "succeeded", "task-details": [detail] }] }
    ]);
    const hooks = [];
    const result = await run(name => hooks.push(name));
    assert.deepEqual(calls, ["run-script", "show-task", "show-task"]);
    assert.deepEqual(hooks, calls);
    assert.equal(result.taskSummary[0].status, "succeeded");
    assert.equal(result.taskSummary[0].executions[0].status, 0);
    assert.equal(result.taskSummary[0].executions[0].targetUid, "gw");
    assert.equal(result.output, "result");
  }
});

test("single-target diagnostics discard malformed Base64 rather than using a partially decoded value", async () => {
  const responseMessage = Buffer.from("result").toString("base64") + "!";
  const { run, calls } = await diagnosticTest([
    { tasks: [{ "task-id": "one", status: "succeeded" }] },
    { tasks: [{ "task-id": "one", status: "succeeded", "task-details": [{ gatewayName: "gateway", responseMessage }] }] }
  ]);
  assert.equal((await run()).taskSummary[0].executions[0].output, "");
  assert.deepEqual(calls, ["run-script", "show-task"]);
});

test("single-target polling stops at a failed task and rejects ambiguous or unfinished replies", async () => {
  const initial = { tasks: ["one"] };
  const pending = { tasks: [{ "task-id": "one", status: "in progress" }] };
  const failed = await diagnosticTest([initial, { tasks: [{ "task-id": "one", status: "failed" }] }]);
  assert.equal((await failed.run()).taskSummary[0].status, "failed");
  assert.deepEqual(failed.calls, ["run-script", "show-task"]);
  for (const [responses, error] of [
    [[{ tasks: [] }], /Missing script task ID/],
    [[{ tasks: ["one", "two"] }], /number of script tasks/],
    [[initial, { tasks: [{ "task-id": "other", status: "succeeded" }] }], /ID mismatch/],
    [[initial, pending, pending], /polling limit/]
  ]) {
    const { run } = await diagnosticTest(responses);
    await assert.rejects(run(), error);
  }
});

test("script polling honors cancellation before each dispatch and preserves authentication errors", async () => {
  for (const stop of ["run-script", "show-task"]) {
    const { calls, run } = await diagnosticTest([{ tasks: ["one"] }]);
    await assert.rejects(run(name => { if (name === stop) throw new Error("Stopped"); }), /Stopped/);
    assert.deepEqual(calls, stop === "run-script" ? [] : ["run-script"]);
  }
  const expired = Object.assign(new Error("Expired"), { statusCode: 401 });
  const { run } = await diagnosticTest([{ tasks: ["one"] }, expired]);
  await assert.rejects(run(), err => err === expired);
});

test("generated v2.1 command catalog includes categorized read and write commands", async () => {
  const catalog = JSON.parse(await readFile(
    new URL("../public/data/check-point-api-v2.1.json", import.meta.url),
    "utf8"
  ));
  const showHost = catalog.commands.find((command) => command.name === "show-host");
  const addHost = catalog.commands.find((command) => command.name === "add-host");

  assert.equal(catalog.apiVersion, "v2.1");
  assert.equal(catalog.commandCount, catalog.commands.length);
  assert.ok(catalog.commandCount >= 1000);
  assert.equal(showHost.category, "Network Objects / Host");
  assert.equal(showHost.readOnly, true);
  assert.equal(addHost.readOnly, false);
  assert.deepEqual(addHost.requestTemplate, { name: "", "ip-address": "" });
});


test("a capped list follows actual progress, pins every request, and rejects ambiguous pages", async () => {
  const client=new CheckPointClient({baseUrl:"https://mock.invalid"});
  const offsets=[];
  client.command=async (command, body, version)=>{
    assert.equal(version,"v2.1");
    offsets.push(body.offset);
    return {packages:Array.from({length:Math.min(120-body.offset,50)},(_,i)=>({uid:"pkg-"+(i+body.offset)})),total:120};
  };
  assert.equal((await client.list("show-packages",{}, {apiVersion:"v2.1"})).length,120);
  assert.deepEqual(offsets,[0,50,100]);
  const first={objects:[{uid:"one"}],total:2};
  for (const last of [{objects:[],total:2},{packages:[],total:2},first,
    {objects:[{uid:"two"}],total:3},{objects:[{uid:"two"}],total:2,to:1}]) {
    client.command=async (_,body)=>body.offset===0?first:last;
    await assert.rejects(client.list("show-gateways-and-servers"));
  }
});

test("login URLs reject plaintext, embedded credentials and unexpected URL parts",()=>{
  for (const host of ["http://plain.invalid","https://user@example.invalid","example.invalid?x=test","example.invalid/extra"]) {
    assert.throws(()=>normalizeBaseUrl(host));
  }
});
