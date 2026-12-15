import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {inflateSync} from "node:zlib";
import {PDFDocument,PDFName} from "../public/vendor/pdf-lib.js";
import {reportFor} from "../src/workflows/pqe/report.js";
import {sampleScope,sampleSnapshot} from "../src/workflows/pqe/sample.js";
import {gatewayView} from "../public/report-ui.js";
import {createReportPdf} from "../public/pdf-report.js";

const inventory=sampleScope();
const snapshot=()=>sampleSnapshot({communityUids:inventory.communities.map(c=>c.uid),goal:"readiness",
  gatewayCheck:true,versionCheck:true});
const image=key=>readFile(new URL("../public/pdf-"+key+".png",import.meta.url));
const images={cover:await image("cover"),brand:await image("brand")};
const key=PDFName.of;

// Read the PDF's actual text operators and GoTo destinations. This also checks
// that the report stays searchable and that every internal link resolves.
async function exported(data,demo=true) {
  const report=reportFor(data,{inventory,demo,label:"example.test",domain:"",version:"v2.2"});
  report.debug={issues:[{reason:"unwanted-debug-payload"}]};
  report.scope.company=demo?"":"Example Company";
  const before=JSON.stringify(report);
  const bytes=await createReportPdf(report,gatewayView(report,true).rows,images);
  assert.equal(JSON.stringify(report),before);
  const doc=await PDFDocument.load(bytes);
  const pages=doc.getPages();
  const texts=pages.map(p=>p.node.Contents().asArray().map(ref=>{
    const commands=inflateSync(doc.context.lookup(ref).contents).toString();
    return [...commands.matchAll(/<([A-F\d]+)> Tj/g)].map(([,hex])=>Buffer.from(hex,"hex").toString("latin1")).join("\n");
  }).join("\n"));
  const links=pages.map((p,i)=>{
    const targets=p.node.Annots().asArray().map(ref=>{
      const annotation=doc.context.lookup(ref);
      assert.equal(annotation.get(key("Subtype")),key("Link"));
      assert.equal(annotation.has(key("A")),false);
      const dest=annotation.get(key("Dest")).get(0);
      const index=pages.findIndex(page=>page.ref===dest);
      assert.ok(index>=0);
      return index;
    });
    if(!texts[i].startsWith("Table of Contents")) assert.ok(targets.includes(1),"Missing link to contents on page "+(i+1));
    return targets;
  });
  const outline=doc.catalog.lookup(key("Outlines"));
  assert.ok(outline);
  assert.doesNotMatch(texts.join("\n"),/unwanted-debug-payload|fw ctl set|sessionId|api-key|DH 15\b/);
  return {texts,links,bookmarks:outline.get(key("Count")).asNumber()};
}

test("the approved landscape report has a linked contents page, per-community details and a managed-only Force ML-KEM column",async()=>{
  const {texts,links,bookmarks}=await exported(snapshot());
  assert.equal(texts.length,9);
  assert.equal(bookmarks,9);
  assert.deepEqual(links[0],[1,2]);
  assert.deepEqual(links[1].slice(0,7),[2,3,4,5,6,7,8]);
  assert.match(texts[0],/OFFLINE SAMPLE/);
  assert.match(texts[0],/Table of contents\nExecutive summary/);
  assert.match(texts[1],/^Table of Contents\n[\s\S]*Executive Summary\n03\n/);
  assert.match(texts[2],/^Executive Summary\n/);
  assert.match(texts[3],/SIC TEST\nFORCE ML-KEM\nML-KEM SUPPORT/);
  for(const s of ["On (1)","Off (0)","Unknown","Not run","Take 39","Take 41","Standalone-Gateway"]) assert.ok(texts[3].includes(s),s);
  assert.doesNotMatch(texts[3],/Partner-Gateway|192\.0\.2\.15|OVERRIDE/);
  assert.match(texts[5],/Denver-Branch\nUpgrade needed/);
  assert.match(texts[6],/ML-KEM-1024 inactive/);
  assert.match(texts[7],/Partner-Gateway\n192\.0\.2\.15/);
  assert.match(texts[8],/Recommended Action Plan/);
});

test("configuration-only and gateway-only exports don't invent diagnostics or a community result",async()=>{
  const data=snapshot();
  data.options.gatewayCheck=false;
  data.options.versionCheck=false;
  data.options.communityUids=[];
  data.communities=[];
  const {texts,links}=await exported(data,false);
  assert.equal(texts.length,5);
  assert.deepEqual(links[1].slice(0,3),[2,3,4]);
  assert.match(texts[0],/Example Company/);
  assert.doesNotMatch(texts.join(" "),/OFFLINE SAMPLE|Branch Mesh|Simulated checks|fw ctl get|Take 39|On \(1\)|Off \(0\)/);
  assert.match(texts[3],/No gateway commands were run/);
});

test("long reports paginate the TOC, gateway inventory and member evidence without losing destinations",async()=>{
  const data=snapshot();
  const mesh=data.communities.find(c=>c.uid==="branches");
  for(let i=0;i<12;i++) {
    const g=structuredClone(data.gateways[0]);
    g.name=g.diagnostics[0].name="Site-"+i;
    g.uid="extra"+i;
    mesh.gateways.push(g);
    data.gateways.push(g);
  }
  for(let i=0;i<9;i++) {
    const c=structuredClone(data.communities[0]);
    c.uid="extra-community-"+i;
    c.name="Office "+i;
    data.communities.push(c);
    data.options.communityUids.push(c.uid);
  }
  const {texts,links}=await exported(data);
  assert.match(texts[1],/^Table of Contents\n[\s\S]*Executive Summary\n04\n/);
  assert.match(texts[2],/^Table of Contents\n/);
  assert.match(texts[3],/^Executive Summary\n/);
  assert.deepEqual(links[0],[1,3]);
  assert.equal(links[1][0],3);
  const contents=new Set([...links[1],...links[2]]);
  assert.ok(texts.filter(s=>s.startsWith("Managed Gateway Information")).length>1);
  const i=texts.findIndex(s=>s.startsWith("Branch Mesh\n"));
  const member=links[i].find(j=>texts[j].startsWith("Managed Members\n"));
  assert.ok(member>i && links[member].includes(i));
  for(const c of data.communities) assert.ok(contents.has(texts.findIndex(s=>s.startsWith(c.name+"\n"))),c.name);
  assert.ok(contents.has(texts.findIndex(s=>s.startsWith("Recommended Action Plan"))));
});
