import {readFile,writeFile} from 'node:fs/promises';
import {marked} from "marked";
import {audit} from "./audit-pqe-commands.mjs";

// This is a build step only. A running app never parses Markdown or calls the mock collector.
const body=await readFile('PQE-DIGEST.md','utf8');
const [intro,...parts]=body.split(/^## /gm);
const [title,subhead,...overview]=intro.trim().split(/\n\n+/);
const caption=subhead.replace(" · Implementation review","");
if(!title.startsWith("# ") || !overview.length) throw new Error("Missing guide introduction.");
const content=parts.map(raw=>{
  const [title,...text]=raw.split('\n');
  const id=title.toLowerCase().replaceAll(',','').replaceAll(' ','-');
  return {title,id,text:text.join('\n')};
});
const escape=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const render=input=>marked.parse(input)
  .replace(/<a href="((?:src|public|test|scripts)\/[^"]+|API-MAP.md)">([^<]+)<\/a>/g,'<span class="file">$2 <code>$1</code></span>')
  .replaceAll('<table>','<div class="table" role="region" aria-label="Reference table" tabindex="0"><table>').replaceAll('</table>','</table></div>')
  .replace(/<a href="http/g,'<a target="_blank" rel="noreferrer" href="http');
const groups={'review-priorities':'Start here','collection-flow':'Management API','check-index':'Check logic','reading-a-report':'Validation'};
const nav=content.map(({title,id})=>{
  const group=groups[id];
  return (group?'<h3>'+group+'</h3>':'')+'<a href="#'+id+'">'+title.replace(/^([QX]\d) /,'<b>$1</b> ')+'</a>';
}).join('\n');
const traces={};
for(const version of ['v2','v2.1','v2.2']) {
  const {reads}=await audit(version);
  if(reads.some(r=>r.issues.length)) throw new Error("Review catalog differences for "+version+" before rebuilding.");
  traces[version]=reads;
}
const explorer=`<aside id="explorer" aria-label="Simulated requests">
<h3>Inspect a simulated request</h3>
<p>Compare the fields PQE sends by API version. These offline examples use fictional identifiers. No requests leave this page.</p>
<div class="choices">
<label>API version<select id="version"><option>v2</option><option>v2.1</option><option>v2.2</option></select></label>
<label>Command and context<select id="request"></select></label>
</div>
<div class="codebox"><button id="copy" type="button">Copy JSON</button><pre id="payload" aria-live="polite"></pre></div>
<p id="hint"></p>
<template id="trace">${escape(JSON.stringify(traces))}</template></aside>`;
const chapters=content.map(({title,id,text},i)=>{
  const first=i===0;
  const extra=id==='request-examples'?explorer:'';
  return '<section id="'+id+'"><h2 tabindex="-1">'+title+'</h2>\n'+(first?render(overview.join('\n\n')):'')+extra+render(text)+'</section>';
}).join('\n');
await writeFile('public/digest.html',`<!doctype html>
<html lang="en">
<head>
  <!-- Generated from PQE-DIGEST.md and offline fixtures by npm run guide:build. -->
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Checks and API commands · Check Point PQE</title>
  <link rel="stylesheet" href="digest.css">
  <script defer src="digest.js"></script>
</head>
<body>
  <header>
    <div><p>Check Point PQE Review</p><h1>Checks and API commands</h1>
      <small>${escape(caption)}</small>
    </div>
    <div class="actions"><a class="primary" href="#request-examples">Inspect requests</a><button id="print" type="button">Print guide</button></div>
  </header>
  <div class="layout">
    <nav aria-label="Guide sections">
      <label for="query">Find a command or check</label>
      <div class="search"><input type="search" id="query" placeholder="Try ML-KEM or Q2"><button id="reset" hidden type="button">Clear</button></div>
      <div class="meta"><span id="count" role="status"></span><button type="button" id="mode">Read all</button></div>
      <div id="links">${nav}</div>
      <select aria-label="Choose a section" id="chapters"></select>
    </nav>
    <main>
      <div id="empty" hidden><h2>No matching sections</h2><p>Try a check ID, field name or shorter phrase.</p></div>
      ${chapters}
      <div id="footer"><a id="prev">Previous</a><a id="next">Next</a></div>
    </main>
  </div>
</body>
</html>\n`);
