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
const guide="How to Disable Standard Fallback";
const reference="https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm";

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
    const targets=[],urls=[];
    for(const ref of p.node.Annots().asArray()) {
      const annotation=doc.context.lookup(ref);
      assert.equal(annotation.get(key("Subtype")),key("Link"));
      if(annotation.has(key("A"))) {
        const action=annotation.lookup(key("A"));
        assert.equal(action.get(key("S")),key("URI"));
        assert.equal(action.has(key("Next")),false);
        urls.push(action.get(key("URI")).decodeText());
        continue;
      }
      const dest=annotation.get(key("Dest")).get(0);
      const index=pages.findIndex(page=>page.ref===dest);
      assert.ok(index>=0);
      targets.push(index);
    }
    assert.deepEqual(urls,texts[i].startsWith(guide)?[reference]:[]);
    if(!texts[i].startsWith("Table of Contents")) assert.ok(targets.includes(1),"Missing link to contents on page "+(i+1));
    return targets;
  });
  const outline=doc.catalog.lookup(key("Outlines"));
  assert.ok(outline);
  if(texts.at(-1).startsWith(guide)) {
    const last=outline.lookup(key("Last"));
    assert.equal(last.get(key("Title")).decodeText(),guide);
    assert.equal(last.get(key("Dest")).get(0),pages[texts.findIndex(t=>t.startsWith(guide))].ref);
  }
  assert.doesNotMatch(texts.join("\n"),/unwanted-debug-payload|fw ctl set|sessionId|api-key|DH 15\b/);
  return {texts,links,bookmarks:outline.get(key("Count")).asNumber()};
}

test("the approved landscape report has a linked contents page, per-community details and a managed-only Force ML-KEM column",async()=>{
  const {texts,links,bookmarks}=await exported(snapshot());
  assert.equal(bookmarks,10);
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
  const last=texts.length-1;
  assert.ok(texts[last].startsWith(guide));
  assert.match(texts[last-1],/^Recommended Action Plan/);
  assert.ok(links[1].includes(last));
  assert.ok(links[last].includes(8));
  const action=texts.findIndex(t=>t.startsWith("Recommended Action Plan")&&t.includes("Disable standard fallback"));
  assert.ok(action>=8&&links[action].includes(last)&&links[action].includes(7));
  assert.match(texts.slice(8,last).join(" "),/Coordinate with partner/);
  assert.match(texts[last],/mgmt_cli -r true set vpn-community-star name "ExampleStar"/);
  assert.match(texts[last],/ike-phase-1\.use-standard-proposal false[\s\S]*ike-phase-2\.use-standard-proposal false/);
  assert.doesNotMatch(texts[last],/vpn-community-meshed|Partner-East/);
});

test("partner coordination alone never adds fallback changes or a guide",async()=>{
  const data=snapshot();
  const star=data.communities.find(c=>c.uid==="partners");
  for(const phase of ["ike-phase-1","ike-phase-2"]) star[phase]["use-standard-proposal"]=false;
  const {texts}=await exported(data);
  assert.match(texts.at(-1),/Coordinate with partner/);
  assert.doesNotMatch(texts.join(" "),/How to Disable Standard Fallback|Disable standard fallback|mgmt_cli/);
});

test("phase-specific examples use fixed names and exclude Phase 2 when PFS is off",async()=>{
  const data=snapshot();
  const [star,mesh]=data.communities;
  star.name='Partner "Quoted" $example';
  star["ike-phase-2"]["ike-p2-use-pfs"]=false;
  mesh["ike-phase-2"]["use-standard-proposal"]=true;
  const {texts}=await exported(data,false);
  const examples=texts.at(-1).split("mgmt_cli ").slice(1);
  assert.equal(examples.length,2);
  for(const [command,phase] of [['star name "ExampleStar"',1],['meshed name "ExampleMesh"',2]]) {
    const example=examples.find(s=>s.startsWith("-r true set vpn-community-"+command));
    assert.ok(example);
    assert.deepEqual(example.match(/ike-phase-\d\.use-standard-proposal false/g),["ike-phase-"+phase+".use-standard-proposal false"]);
  }
  assert.doesNotMatch(texts.at(-1),/Quoted|\$example|Branch Mesh/);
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
    c["ike-phase-1"]["use-standard-proposal"]=i%3!==0;
    c["ike-phase-2"]["use-standard-proposal"]=i%3!==1;
    data.communities.push(c);
    data.options.communityUids.push(c.uid);
  }
  const {texts,links}=await exported(data);
  const summary=texts.findIndex(s=>s.startsWith("Executive Summary\n"));
  assert.ok(summary>=3);
  assert.ok(texts.slice(1,summary).every(s=>s.startsWith("Table of Contents\n")));
  assert.ok(texts[1].includes("Executive Summary\n0"+(summary+1)+"\n"));
  assert.deepEqual(links[0],[1,summary]);
  assert.equal(links[1][0],summary);
  const contents=new Set(links.slice(1,summary).flat());
  assert.ok(texts.filter(s=>s.startsWith("Managed Gateway Information")).length>1);
  const i=texts.findIndex(s=>s.startsWith("Branch Mesh\n"));
  const member=links[i].find(j=>texts[j].startsWith("Managed Members\n"));
  assert.ok(member>i && links[member].includes(i));
  for(const c of data.communities) assert.ok(contents.has(texts.findIndex(s=>s.startsWith(c.name+"\n"))),c.name);
  assert.ok(contents.has(texts.findIndex(s=>s.startsWith("Recommended Action Plan"))));
  const firstGuide=texts.findIndex(s=>s.startsWith(guide));
  assert.ok(contents.has(firstGuide));
  assert.equal(firstGuide,texts.length-2);
  assert.equal(texts.slice(firstGuide).join("\n").match(/mgmt_cli /g).length,3);
  const actions=links.flatMap((refs,i)=>texts[i].startsWith("Recommended Action Plan")?refs:[]);
  assert.ok(actions.includes(firstGuide)&&actions.includes(firstGuide+1));
});
