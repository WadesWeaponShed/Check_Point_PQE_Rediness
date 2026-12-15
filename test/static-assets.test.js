import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { makeServer } from "../src/server.js";
import { overrideCommand, combinedCommand } from "../src/workflows/pqe/gateway.js";

// Exercise routing and MIME handling directly without opening a socket.
const server = makeServer({});
const [handle] = server.listeners("request");
async function request(url) {
  const res = {
    headers: {},
    setHeader(name, value) { this.headers[name] = value; },
    writeHead(status, headers) { this.status = status; Object.assign(this.headers, headers); },
    end(body) { this.body = body; }
  };
  await handle({method:"GET", url, headers:{host:"127.0.0.1:3182"}}, res);
  assert.equal(server.listening, false);
  return res;
}

for (const [file, mime] of [
  ["hardening.css", "text/css; charset=utf-8"],
  ["digest.html", "text/html; charset=utf-8"],
  ["digest.css", "text/css; charset=utf-8"],
  ["digest.js", "text/javascript; charset=utf-8"],
  ["login.css", "text/css; charset=utf-8"],
  ["workbench.css", "text/css; charset=utf-8"],
  ["workbench.js", "text/javascript; charset=utf-8"],
  ["insights.js", "text/javascript; charset=utf-8"],
  ["groups.js", "text/javascript; charset=utf-8"],
  ["creator-avatar.png", "image/png"]
]) {
  test(`serves local ${file} with the correct MIME type and intact bytes`, async () => {
    const res = await request("/" + file + "?v=1");
    assert.equal(res.status, 200);
    assert.equal(res.headers["Content-Type"], mime);
    assert.equal(res.headers["X-Content-Type-Options"], "nosniff");
    assert.deepEqual(res.body, await readFile(new URL("../public/" + file, import.meta.url)));
  });
}

test("the results sidebar starts with search and filters without a layout switch", async () => {
  const html = (await request("/")).body.toString();
  const nav = html.match(/<nav\b[^>]*class="wb-nav"[^>]*>([\s\S]*?)<\/nav>/)?.[1];
  assert.ok(nav);
  assert.doesNotMatch(nav, /data-group|result-view-switch|Infrastructure|Categories/);
  assert.match(nav, /^\s*<div class="wb-filters">\s*<input\b[^>]*id="search"/);
  assert.match(nav, /id="status"[\s\S]*id="severity"[\s\S]*id="navList"/);
});

test("gateway diagnostics start checked and can be cleared at login", async () => {
  const html = (await request("/")).body.toString();
  const checkbox = html.match(/<input\b[^>]*\bname="gatewayCheck"[^>]*>/)?.[0];
  assert.ok(checkbox);
  assert.match(checkbox, /type="checkbox"/);
  assert.match(checkbox, /\schecked\b/);
  assert.doesNotMatch(checkbox, /\sdisabled\b/);
});

test("passwords and API keys are excluded from native form submissions and autocomplete",async()=>{
  const html=(await request("/")).body.toString();
  const form=html.match(/<form\b[^>]*id="loginForm"[^>]*>[\s\S]*?<\/form>/)?.[0];
  assert.match(form,/^<form\b[^>]*autocomplete="off"/);
  for(const id of ["password","apiKey"]) {
    const input=form.match(new RegExp('<input\\b[^>]*id="'+id+'"[^>]*>'))?.[0];
    assert.match(input,/type="password"/);
    assert.match(input,/autocomplete="off"/);
    assert.doesNotMatch(input,/\b(?:name|value)=/);
  }
});

test("frontend requests disable caching, cookies and redirects and avoid persistent browser storage",async()=>{
  const js=(await request("/app.js")).body.toString();
  assert.match(js,/cache:"no-store",credentials:"omit",redirect:"error"/);
  assert.match(js,/addEventListener\("pageshow",clearCredentials\)/);
  assert.match(js,/addEventListener\("invalid",clearCredentials,true\)/);
  for(const path of ["app","groups","insights","report-ui","workbench","digest"]) {
    const source=(await request("/"+path+".js")).body.toString();
    assert.doesNotMatch(source,/\b(?:localStorage|sessionStorage|indexedDB|document\.cookie|console\.(?:log|debug))\b/);
  }
});

test("both fallback command examples are inert, use sample names and cover both phases",async()=>{
  const html=(await request("/")).body.toString();
  const examples=html.match(/<template id="standardFallbackExamples">([\s\S]*?)<\/template>/)?.[1];
  assert.ok(examples);
  const suffix="ike-phase-1.use-standard-proposal false ike-phase-2.use-standard-proposal false";
  assert.deepEqual([...examples.matchAll(/<code>(.*?)<\/code>/g)].map(m=>m[1]),[
    'mgmt_cli -r true set vpn-community-meshed name "MyIntranet" '+suffix,
    'mgmt_cli -r true set vpn-community-star name "MyStar" '+suffix
  ]);
  assert.doesNotMatch(examples,/<(?:button|form|input|script)\b|\s(?:action|formaction|on\w+)\s*=/i);
  assert.match(examples,/custom encryption suite/i);
});

test("the ML-KEM override setter is manual guidance only", async () => {
  const html = (await request("/")).body.toString();
  const note = html.match(/<template\b[^>]*\bid="gatewayOverrideNote"[^>]*>([\s\S]*?)<\/template>/)?.[1];
  assert.ok(note);
  assert.match(note, /fw ctl set -f int use_mlkem_over_kyber 1\b/);
  assert.doesNotMatch(note, /<(?:button|form|input|script)\b|\s(?:action|formaction|on\w+)\s*=/i);
  for (const script of [overrideCommand, combinedCommand]) {
    assert.doesNotMatch(script, /\bfw\s+ctl\s+set\b/);
  }
});

test("the asset allowlist still excludes arbitrary files and paths", async () => {
  for (const url of ["/other.png", "/data/check-point-api-v2.json", "/../src/server.js"]) {
    assert.equal((await request(url)).status, 404);
  }
});
