import {documentForReport, left, width, bottom, numbered, paginate} from "./pdf-layout.js";
import {pdfModel} from "./pdf-model.js";
import {versionEnabled} from "./insights.js";

const right=left+width;
const quantity=(n,label,plural=label+"s")=>n+" "+(n===1?label:plural);
const pages={
  cover:"VPN Readiness Report",contents:"Table of Contents",summary:"Executive Summary",
  gateways:"Managed Gateway Information",matrix:"VPN Community Overview",plan:"Recommended Action Plan"
};
const guideTitle="How to Disable Standard Fallback";
const vpnGuide={url:"https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm"};
const dot=(text,color="muted")=>({text,color,dot:true,bold:true});
const isSupported=g=>g.pqeSupport==="ML-KEM supported";
const needsUpgrade=g=>!!g.recommendation||g.pqeSupport==="No native VPN PQC";
const support=g=>isSupported(g)?dot("Supported","good"):needsUpgrade(g)?dot("Upgrade needed","watch"):
  dot(g.pqeSupport||"Not checked");
const force=g=>({"use_mlkem_over_kyber = 1":"On (1)","use_mlkem_over_kyber = 0":"Off (0)","Not run":"Not run"}[g.output]||"Unknown");
const sic=g=>({"communicating":"Connected","not communicating":"Failed","skipped":"Skipped","Not tested":"Not tested"}[g.sic]||"Unverified");
const result=c=>c.status==="met"?dot("Meets goal","good"):c.status==="finding"?
  (c.severity==="high"?dot("High","high"):dot("Review","watch")):dot(c.status==="na"?"N/A":"Unknown");
const exchange=c=>({
  required:dot("ML-KEM required","good"),optional:dot("Fallback allowed","blue"),
  disabled:dot("Exchange disabled","watch"),other:dot("Review phases","blue")
}[c.exchange]||dot("Unverified"));
const count=(list,fn)=>list.filter(fn).length;
const unique=items=>[...new Set(items.filter(Boolean))];

function cover(d,m) {
  d.add("cover");
  d.image(d.cover,0,0,1122,793);
  d.text(561,75,"SITE-TO-SITE VPN    /    "+(m.sample?"OFFLINE SAMPLE":"CONFIGURATION REVIEW"),13,true,"muted","center");
  d.text(561,370,"Post-Quantum Encryption",43,true,"pink","center");
  d.text(561,425,"VPN Readiness Report",43,true,"ink","center");
  const label=m.customer+"    |    "+m.date;
  const lines=d.wrap(label,752,18,true,3);
  lines.forEach((s,i)=>d.text(561,505+25*i,s,18,true,"ink","center"));
  d.rect(372,633,205,46,"pink");
  d.text(392,648,"Table of contents",15,true,"white");
  d.arrow(541,656,1,"white");
  d.link("contents",372,633,205,46);
  d.go(600,648,"Executive summary","summary",15);
  d.text(561,742,m.sample?"Independent assessment    /    Simulated data":"Confidential    /    VPN configuration assessment",13,false,"muted","center");
}

function heading(d,title,tag,lead) {
  const size=d.measure(title,35,true)<730?35:26;
  const lines=d.wrap(title,730,size,true,2);
  lines.forEach((s,i)=>d.text(left,98+i*32,s,size,true));
  d.text(right,112,tag.toUpperCase(),12.5,true,"pink","right");
  return d.paragraph(left,151+(lines.length-1)*26,width,lead,{size:17,leading:24,max:3})+20;
}

function frame(d,m,p,index,total) {
  d.page=p;
  const name=d.wrap(m.customer,470,13,true,1)[0];
  d.image(d.brand,36,6,154,60);
  d.line(184,25,184,47);
  d.text(201,29,pages.cover,14,true);
  d.text(right,29,name+"     /     "+m.date,13,true,"muted","right");
  d.line(left,73,right,73);
  d.line(left,737,right,737);
  const contents=m.tocPages.includes(p);
  d.go(left,757,contents?"Executive summary":"Table of contents",contents?"summary":"contents",13);
  d.text(490,757,m.sample?"Offline sample    /    Configuration review only":"Confidential    /    Configuration review only",12,false,"muted","center");
  d.arrow(830,764,-1);
  d.text(840,757,"Previous",13,true,"blue");
  d.link("@"+(index-1),813,750,87,28);
  d.go(922,757,index===total-1?"Cover":"Next","@"+((index+1)%total),13);
  d.text(right,757,numbered(index+1)+" / "+numbered(total),13,true,"ink","right");
}

function contents(d,m,groups) {
  groups.forEach((entries,i)=>{
    d.page=m.tocPages[i];
    const top=heading(d,pages.contents,groups.length>1?numbered(i+1)+" / "+numbered(groups.length):"Navigation",
      "Select a section to open it. The link at the bottom of each page takes you back here.");
    const wide=630;
    let y=top+6;
    d.line(left,y,left+wide,y);
    for(const {key,title,detail} of entries) {
      const h=detail?52:60,x=left+(detail?22:0),size=detail?16:18;
      const label=d.wrap(title,wide-137,size,!detail,1)[0];
      const w=d.text(x,y+(h-size)/2,label,size,!detail,"blue");
      d.line(x+w+12,y+h/2+4,left+wide-78,y+h/2+4,"muted",.6,[1.3,1.7]);
      d.text(left+wide-36,y+h/2-8,numbered(d.targets.get(key).number),16,true,"blue","right");
      d.arrow(left+wide-17,y+h/2);
      d.link(key,left,y,wide,h);
      y+=h;
      d.line(left,y,left+wide,y);
    }
    const x=731;
    d.rect(x,top+6,335,451,"tint");
    d.rect(x,top+6,335,3,"pink");
    d.text(x+22,top+28,"Reading the Results",20,true);
    let guideY=top+76;
    const notes=[
      ["ML-KEM required","The community requires ML-KEM. Standard fallback is off."],
      ["Fallback allowed","The community offers ML-KEM but can still connect using a standard exchange."],
      ["Exchange disabled","A saved method stays inactive until Quantum Safe Key Exchange is enabled."],
      ["Scope","This report describes the configuration. It cannot confirm what a live VPN tunnel negotiated."]
    ];
    for(const [label,body] of notes) {
      d.text(x+22,guideY,label,16,true);
      guideY=d.paragraph(x+22,guideY+24,291,body,{size:15})+17;
    }
    if(y<647) d.paragraph(left,y+16,wide,"This post-quantum encryption (PQE) review covers "+
      quantity(m.communities.length,"VPN community","VPN communities")+" and "+quantity(m.gateways.length,"managed gateway or member","managed gateways or members")+
      ". External gateways appear under their communities.",{size:14,max:2});
  });
}

function summary(d,m) {
  d.add("summary");
  const {communities,gateways,counts,versions}=m;
  const n=communities.length,g=gateways.length,required=count(communities,c=>c.exchange==="required");
  const optional=count(communities,c=>c.exchange==="optional"),off=count(communities,c=>c.exchange==="disabled");
  const supported=count(gateways,isSupported),upgrades=count(gateways,needsUpgrade);
  const connected=count(gateways,x=>x.sic==="communicating");
  const remaining=n-required-optional-off;
  const smallScope=n<=3&&communities.every(c=>c.name.length<=30);
  const lead=!n?"This assessment covers managed gateways only. No VPN communities were selected, so community encryption settings were not evaluated.":
    smallScope?communities.map(c=>c.name+" "+({
      required:"requires ML-KEM in both phases.",optional:"allows standard fallback.",
      disabled:"has Quantum Safe Key Exchange turned off.",other:"has different exchange options to review.",
      unknown:"has unverified key exchange settings."
    }[c.exchange])).join(" "):[
      quantity(required,"community requires","communities require")+" ML-KEM in both phases.",
      optional?quantity(optional,"community allows","communities allow")+" standard fallback.":"",
      off?quantity(off,"community has","communities have")+" Quantum Safe Key Exchange off.":"",
      remaining?quantity(remaining,"community needs","communities need")+" individual phase review.":""
    ].join(" ");
  heading(d,pages.summary,"Decision brief",lead);
  const access=count(m.checks,c=>c.check==="X1"&&c.status==="finding");
  const gatewayMetric=versions?[supported,g,"Managed gateways with ML-KEM support",quantity(upgrades,"upgrade")+" needed. "+(g-supported-upgrades)+" unverified."]:
    [connected,g,"Verified SIC connections",m.diagnostics?"Installed releases were not checked.":"Gateway diagnostics were off."];
  const metrics=n?[
    [required,n,"Communities requiring ML-KEM",optional+" with fallback. "+off+" with exchange off."],
    gatewayMetric,
    [counts.finding,m.checks.length,"Checks needing review",(counts.finding-access)+" PQE, "+access+" access. "+counts.unknown+" unknown."]
  ]:[
    [g,null,"Managed gateways or members","All managed devices in the inventory."],
    gatewayMetric,
    [count(gateways,x=>force(x)==="On (1)"),g,"Force ML-KEM enabled",count(gateways,x=>force(x)==="Off (0)")+" off. "+count(gateways,x=>!x.output?.includes("="))+" unverified."]
  ];
  d.rect(left,232,width,120,"tint");
  d.rect(left,232,width,2,"pink");
  metrics.forEach(([value,total,title,note],i)=>{
    const x=left+width/3*i+21;
    if(i) d.line(x-21,252,x-21,332);
    const w=d.text(x,245,value,35,true);
    if(total) d.text(x+w+8,257,"of "+total,21,false,"muted");
    d.text(x,292,title,14.5,true);
    d.text(x,316,note,13,false,"muted");
    if(i===1) {
      d.arrow(x+270,268);
      d.link("gateways",x-20,234,width/3-2,117);
    }
  });
  d.text(left,381,n?"Priorities by Community":"Gateway Priorities",20,true,"pink");
  d.go(900,386,"View the action plan","plan",14);
  const widths=[234,224,552];
  let y=d.row(widths,n?["VPN COMMUNITY","KEY EXCHANGE","NEXT STEP"]:["GATEWAY","ML-KEM SUPPORT","NEXT STEP"],{header:true}).draw(left,417);
  const priority=c=>c.checks.some(f=>f.severity==="high"&&f.status==="finding")?0:
    c.checks.some(f=>f.status==="finding"||f.status==="unknown")?1:c.members.some(needsUpgrade)?2:3;
  const featured=n>3?[...communities].sort((a,b)=>priority(a)-priority(b)):communities;
  const rows=n?featured.map(c=>[{text:c.name,to:c.key},exchange(c),c.priority]):
    [...gateways].sort((a,b)=>Number(isSupported(a))-Number(isSupported(b))).map(g=>[{text:g.name,to:"gateways"},support(g),gatewayAdvice(g,m)]);
  for(const row of rows.slice(0,3)) y=d.row(widths,row,{max:2,min:48}).draw(left,y);
  if(!rows.length) d.text(left,y+26,"No managed gateways were available. Review the assessment scope and collection results.",15);
  if(rows.length>3) d.go(left,y+8,"View all "+rows.length+(n?" communities":" gateways"),n?"matrix":"gateways",13);
  const decision=(!n?"Confirm gateway capabilities before assessing VPN communities.":
    counts.unknown?"Resolve unknown settings before deciding whether to require ML-KEM.":
    optional?"Keep standard fallback until both sides confirm ML-KEM support.":
    off?"Confirm member compatibility before enabling Quantum Safe Key Exchange.":
    "Verify tunnel establishment and renewal with all VPN members.")+
    (upgrades?" Address gateway upgrades before relying on ML-KEM across all sites.":"")+
    (m.partial?" Review partial coverage in API Collection.":"");
  d.note(left,646,width,decision,true);
}

function gatewayAdvice(g,m) {
  if(g.recommendation) return g.recommendation;
  if(needsUpgrade(g)) return "Plan a release upgrade with native ML-KEM support.";
  if(!m.diagnostics) return "Run gateway diagnostics to verify the installed release and ML-KEM support.";
  if(sic(g)==="Failed") return "Restore SIC communication and repeat gateway diagnostics.";
  if(sic(g)!=="Connected") return "Confirm gateway access and rerun the SIC test.";
  if(!m.versions) return "Check the installed release and Jumbo Hotfix take.";
  if(!isSupported(g)) return "Verify the installed release and Jumbo Hotfix take against the supported versions.";
  if(force(g)==="Unknown") return "Repeat the Force ML-KEM check. The gateway returned no verified value.";
  return "Verify tunnel negotiation with the VPN members.";
}

function gateways(d,m) {
  const {gateways:all,versions,diagnostics}=m;
  const cols=[208,120,189,125,155,213];
  const rows=all.map(g=>d.row(cols,[g.name,g.version||"Unknown",
    g.release?g.release+" · Take "+g.take:versions?"Unverified":"Not checked",
    sic(g),force(g),support(g)],{min:49,max:7}));
  const groups=paginate(rows,287);
  if(!groups.length) groups.push([]);
  let offset=0;
  groups.forEach((batch,i)=>{
    const key=i?"gateways"+i:"gateways";
    d.add(key);
    const current=all.slice(offset,offset+batch.length);
    for(const g of current) g.destination=key;
    offset+=batch.length;
    const lead=(!all.length?"No managed gateways were available. External gateways appear only under their VPN communities.":
      versions?"Installed releases and Jumbo Hotfix takes confirm ML-KEM support on "+count(all,isSupported)+" of "+quantity(all.length,"managed gateway or member","managed gateways or members")+". The inventory includes gateways outside the selected VPN communities.":
      diagnostics?"The assessment checked SIC and the Force ML-KEM setting. Installed releases were not requested.":
      "Configuration only. Gateway diagnostics were disabled, so SIC, Force ML-KEM and installed releases were not checked.");
    let y=heading(d,pages.gateways,groups.length>1?"Gateways   /   "+(i+1)+" of "+groups.length:"Gateway PQE support status",
      lead+(groups.length>1?" Showing "+(offset-batch.length+1)+" to "+offset+" of "+all.length+".":""));
    y=d.row(cols,["GATEWAY","CONFIGURED","INSTALLED / JHF","SIC TEST","FORCE ML-KEM","ML-KEM SUPPORT"],{header:true}).draw(left,y);
    for(const row of batch) y=row.draw(left,y);
    const issues=current.filter(g=>!isSupported(g)||force(g)==="Unknown");
    const notes=diagnostics?issues.slice(0,2):[];
    if(!notes.length) {
      d.text(left,y+22,"Assessment Scope",19,true,"pink");
      d.paragraph(left,y+55,width,"The managed inventory includes gateways outside selected VPN communities. An installed release indicates capability. It does not establish which method a live tunnel negotiated.",{max:3});
    }
    notes.forEach((g,j)=>{
      const x=left+522*j;
      d.text(x,y+22,d.wrap(g.name,480,19,true,1)[0],19,true,"pink");
      const missing=force(g)==="Unknown"&&g.recommendation?" The Force ML-KEM value was unavailable.":"";
      d.paragraph(x,y+54,475,gatewayAdvice(g,m)+missing,{max:3});
    });
    if(issues.length>2 && diagnostics && y<483) d.go(left,610,"Review all gateway actions","plan",13);
    d.line(left,640,right,640);
    const commands=!diagnostics||!all.length?"No gateway commands were run.":
      (m.sample?"Simulated checks":"Diagnostic checks")+"    /    test-sic-status    ·    fw ctl get int use_mlkem_over_kyber"+
      (versions?"    ·    cpinfo -y all (CPshared)":"");
    d.text(left,656,commands,13,true,"muted");
    d.paragraph(left,683,width,"Force ML-KEM replaces Kyber with ML-KEM when a Kyber proposal is active. It does not enable Quantum Safe Key Exchange or prevent standard fallback.",{size:13,max:2});
  });
}


function matrix(d,m) {
  const {communities,counts}=m;
  for(let start=0;start<communities.length;start+=3) {
    d.add(start?"matrix"+start:"matrix");
    const group=communities.slice(start,start+3);
    const total=m.checks.length;
    const tallies=[counts.met+" met",counts.finding+" for review",counts.unknown+" unknown",counts.na+" not applicable"];
    let y=heading(d,pages.matrix,communities.length>3?"Communities "+(start+1)+" to "+(start+group.length)+" of "+communities.length:
      quantity(total,"community check"),"Across this assessment, "+tallies.join(", ")+". Select a community name for details.");
    const cols=[251,...group.map(()=>759/group.length)];
    const titles=group.map(c=>({text:c.name,to:c.key,size:15}));
    y=d.row(cols,["CONFIGURATION CHECK",...titles],{header:true,max:2,min:42}).draw(left,y);
    const checks=[["Q1","IKE version"],["Q2","Phase 1 exchange","Phase 1"],["Q2","Phase 2 exchange","Phase 2"],
      ["Q4","Tunnel cryptography"],["Q5","Perfect Forward Secrecy"],["X1","Access control"]];
    for(const [check,title,phase] of checks) {
      const cells=group.map(c=>{
        const f=c.checks.find(r=>r.check===check&&(!phase||!r.phase||r.phase===phase));
        if(!f) return dot("Unverified");
        return dot(f.short,f.short==="Fallback allowed"&&f.status==="met"?"blue":result(f).color);
      });
      y=d.row(cols,[title,...cells],{min:55,shade:check==="X1",max:2}).draw(left,y);
    }
    d.note(left,y+23,width,"A community can offer ML-KEM and still allow standard fallback. When Perfect Forward Secrecy is off, Phase 2 has no separate exchange. A single unresolved exchange check may leave both phases unverified.");
    d.text(left,y+107,"Access control is a separate security check. It does not determine whether the community uses post-quantum encryption.",14,true,"muted");
  }
}

function memberTable(d,c,external,compact=false) {
  const rows=external?c.external:c.members;
  const widths=compact?[201,150]:external?[495,515]:[437,182,191,200];
  const labels=external?["GATEWAY","IP ADDRESS"]:compact?["GATEWAY","ML-KEM SUPPORT"]:["GATEWAY OR MEMBER","INSTALLED / JHF","FORCE ML-KEM","ML-KEM SUPPORT"];
  const header=d.row(widths,labels,{header:true,min:33,size:11,pad:7});
  const body=rows.map(g=>d.row(widths,external?[g.name,g.ipAddress]:compact?[g.name,support(g)]:
    [g.name,g.release?g.release+" · Take "+g.take:"Unverified",force(g),support(g)],{min:compact?37:47,size:compact?14:15,pad:7,max:compact?3:9}));
  return {header,body};
}

function memberPages(d,c,external,key) {
  const {header,body}=memberTable(d,c,external);
  const parts=paginate(body,428);
  parts.forEach((rows,i)=>{
    d.add(i?null:key);
    const title=external?"Externally Managed Gateways":"Managed Members";
    let y=heading(d,title,parts.length>1?(i+1)+" of "+parts.length:c.type,c.name);
    y=header.draw(left,y);
    for(const row of rows) y=row.draw(left,y);
    d.go(left,y+20,"Return to community",c.key);
  });
}

function community(d,c,m) {
  d.add(c.key);
  const tag=c.type+(c.memberCount===null?"":"    /    "+quantity(c.memberCount,"member"));
  const top=heading(d,c.name,tag,c.summary)+4;
  const cols=[130,357,120];
  const checkRows=c.checks.map(f=>[f.label,f.setting,result(f)]);
  d.text(left,top,"Configuration Evidence",20,true,"pink");
  d.text(663,top+4,count(c.checks,f=>f.status==="met")+" of "+c.checks.length+" checks met",14,false,"muted","right");
  let y=d.row(cols,["CHECK","COMMUNITY SETTING","RESULT"],{header:true,min:34}).draw(left,top+37);
  let rows=checkRows.map(row=>d.row(cols,row,{size:14.5,min:47,max:3}));
  if(rows.reduce((h,r)=>r.height+h,y)>655) rows=checkRows.map(row=>d.row(cols,row,{size:13,min:41,max:3}));
  for(const row of rows) y=row.draw(left,y);
  const detailNote=!c.read?"The community could not be read. Verify the selected domain and read permissions before repeating the review.":
    c.checks.some(f=>f.check==="X1"&&f.status==="finding")?"Access control is separate from PQE. Review the connections that should cross this VPN before changing access settings.":
    "The Phase 2 Diffie-Hellman (DH) group applies only when Perfect Forward Secrecy (PFS) is enabled.";
  if(y<679) d.paragraph(left,y+15,607,detailNote,{size:13.5,max:Math.max(1,Math.floor((bottom-y-12)/19))});
  const x=715,w=351,extra=[];
  let cursor=top;
  const paragraph=(s,max=4)=>{
    cursor=d.paragraph(x,cursor,w,s,{size:14.5,leading:20,max})+12;
  };
  for(const external of [true,false]) {
    const list=external?c.external:c.members;
    if(!list.length) continue;
    const name=external?"Externally Managed Gateways":"Managed Members";
    const key=c.key+(external?"-external":"-managed");
    const {header,body}=memberTable(d,c,external,true);
    const height=body.reduce((h,r)=>h+r.height,header.height+45);
    if(height>218 || cursor+height>top+245) {
      d.go(x,cursor,name+" ("+list.length+")",key);
      cursor+=35;
      extra.push({key,title:c.name+" / "+name,external});
    } else {
      d.text(x,cursor,name,19,true,"pink");
      cursor=header.draw(x,cursor+34);
      for(const row of body) cursor=row.draw(x,cursor);
      cursor+=16;
    }
  }
  if(c.external.length) paragraph("Confirm ML-KEM support and settings with the external administrator before requiring it. Test both phases together.");
  else if(c.read && c.membershipIncomplete) paragraph("Some membership details are unavailable. Verify the full membership before changing this community.");
  if(cursor<bottom-81) {
    d.text(x,cursor,"Recommendations",19,true,"pink");
    cursor+=34;
    const problems=c.read?c.checks.filter(f=>f.status==="finding"||f.status==="unknown"):[];
    const tips=unique([c.priority,...problems.map(f=>f.action),
      c.fallbackPhases.length?"Test all members before disabling standard fallback.":"",
      c.exchange==="required"?"Keep standard fallback disabled. Verify that the tunnel establishes and renews with ML-KEM.":""]);
    for(const tip of tips) {
      const n=d.wrap(tip,w,14.5).length;
      if(cursor+n*20>bottom-23) break;
      paragraph(tip,n);
    }
  }
  if(cursor<=bottom-10) {
    const gateway=c.members.find(needsUpgrade)||c.members.find(g=>sic(g)==="Failed");
    if(gateway) d.go(x,cursor,"View gateway evidence",gateway.destination,14);
    else if(c.guide) d.go(x,cursor,"How to disable standard fallback",c.guide,14);
    else d.go(x,cursor,"View the action plan","plan",14);
  }
  d.line(687,top,687,Math.min(bottom,Math.max(cursor+12,y+45)));
  for(const info of extra) memberPages(d,c,info.external,info.key);
  return extra;
}

function recommendations(m) {
  const tasks=[];
  const add=(title,to,topic,action,verify)=>tasks.push([{text:title,to,sub:topic},action,verify]);
  const open=f=>f.status==="finding"||f.status==="unknown";
  const {communities,gateways}=m;
  for(const c of communities) {
    const access=c.checks.find(f=>f.check==="X1"&&open(f));
    if(access && c.read) add("Review access control",c.key,c.name,access.action,"Confirm that approved traffic still works and other traffic is blocked.");
  }
  if(m.diagnostics) {
    for(const g of gateways) {
      if(needsUpgrade(g)||sic(g)!=="Connected"||m.versions&&!isSupported(g)||force(g)==="Unknown") {
        add(needsUpgrade(g)?"Upgrade gateway":"Verify diagnostics",g.destination,g.name,gatewayAdvice(g,m),
          needsUpgrade(g)?"Confirm the installed release and take, then test ML-KEM.":"Repeat diagnostics and review the returned evidence.");
      }
    }
  }
  if(!m.versions && gateways.length) add("Verify installed versions","gateways","Managed gateways",
    "Include the installed release and Jumbo Hotfix take in the next assessment.","Confirm ML-KEM support for each managed gateway and cluster member.");
  for(const c of communities) {
    if(!c.read) {
      add("Verify community access",c.key,c.name,c.priority,"Repeat the assessment and review the returned settings.");
      continue;
    }
    const issues=c.checks.filter(f=>f.check!=="X1"&&open(f));
    if(issues.length) {
      const label=issues.map(f=>f.label).join(", ");
      add("Review VPN settings",c.key,c.name,issues.length===1?issues[0].action:"Review "+label+". Follow the community recommendations.",
        "Repeat the checks and confirm the tunnel can establish and renew.");
    }
    if(c.external.length) add("Coordinate with partner",c.key,c.name,
      "Confirm the ML-KEM method with the external administrator and schedule a joint test.",
      "Both administrators confirm that the tunnel connects and renews using ML-KEM.");
    if(c.membershipIncomplete) add("Confirm membership",c.key,c.name,"Verify the complete list of participating gateways with the VPN administrator.",
      "Check support on any members missing from this assessment.");
    if(c.guide) {
      const both=c.fallbackPhases.length===2;
      const scope=both?"Phases 1 and 2":"Phase "+c.fallbackPhases[0];
      const when=c.external.length?"After testing with the partner":"After testing with all members";
      add("Disable standard fallback",c.key,c.name+"   /   "+scope,
        {text:when+", turn off the standard proposal for "+(both?"both phases":scope+" only")+".",
          bold:false,to:c.guide,sub:"View "+c.topology+" community example",arrow:true},
        "Rerun the review. Confirm "+scope+" "+(both?"require":"requires")+" ML-KEM, then test tunnel setup and renewal.");
    }
    const review=c.checks.filter(f=>f.check==="Q2" && f.short==="Fallback allowed" && !open(f) &&
      !c.fallbackPhases.some(n=>f.phase==="Phase "+n));
    if(review.length) add("Review fallback",c.key,c.name+"   /   "+review.map(f=>f.phase).join(", "),
      review[0].action,"Confirm which methods each member can use and test a new connection and key renewal.");
  }
  if(!tasks.length) add("Confirm coverage","gateways","Managed gateways",
    "Confirm the gateway inventory and review any missing readings.","Verify the negotiated method on active VPN tunnels before relying on the configuration.");
  return tasks;
}

function plan(d,m) {
  const cols=[270,382,358];
  const tasks=recommendations(m);
  const parts=paginate(tasks.map(t=>d.row(cols,t,{min:tasks.length>5?60:68,max:5})),381);
  parts.forEach((batch,i)=>{
    d.add(i?null:"plan");
    let y=heading(d,pages.plan,parts.length>1?"Next steps   /   "+(i+1)+" of "+parts.length:"Next steps",
      "Review each recommendation with the affected site administrators. Select a name to return to the supporting evidence.");
    y=d.row(cols,["ACTION AND SCOPE","RECOMMENDED CHANGE","HOW TO CONFIRM"],{header:true}).draw(left,y);
    for(const row of batch) y=row.draw(left,y);
    const split=Math.max(y+21,566);
    d.text(left,split,"Assessment Scope",19,true,"pink");
    d.text(584,split,"What Remains Unverified",19,true,"pink");
    const access=count(m.checks,f=>f.check==="X1");
    d.paragraph(left,split+35,486,"The report includes "+quantity(m.checks.length-access,"PQE check")+" and "+quantity(access,"access check")+
      ". Gateway diagnostics are separate."+(m.partial?" Some data is incomplete. Check API Collection.":""),{size:14.5,max:3});
    d.paragraph(584,split+35,478,(m.sample?"This sample uses simulated data. ":"")+"The review excludes live tunnel negotiation and firewall rules. No configuration changes were made.",{size:14.5,max:3});
  });
}

// Share one example per topology and phase combination. The action plan links
// directly to the matching guide page even when several pages are needed.
function fallbackExamples(communities) {
  const examples=new Map();
  for(const c of communities) {
    if(!c.fallbackPhases.length) continue;
    const id=c.topology+"-"+c.fallbackPhases.join("-");
    if(!examples.has(id)) {
      const page=Math.floor(examples.size/2);
      examples.set(id,{key:page?"fallback"+page:"fallback",topology:c.topology,phases:c.fallbackPhases});
    }
    c.guide=examples.get(id).key;
  }
  return [...examples.values()];
}

function fallbackGuide(d,examples) {
  for(let i=0;i<examples.length;i+=2) {
    const group=examples.slice(i,i+2);
    d.add(group[0].key);
    const tag="Management API"+(examples.length>2?"   /   "+(i/2+1)+" of "+Math.ceil(examples.length/2):"");
    let y=heading(d,guideTitle,tag,
      "Use the Management API to turn off the standard proposal for each affected phase. The app never runs these commands.");
    d.rect(left,y,width,86,"blush");
    d.rect(left,y,3,86,"pink");
    d.text(left+16,y+12,"Before You Begin",17,true,"pink");
    d.paragraph(left+16,y+38,width-32,
      "Confirm that every member, including external partners, can use the same ML-KEM method. If a peer cannot agree on a required method, the tunnel can fail to connect or renew.",{color:"ink",leading:19});
    y+=105;
    d.text(left,y,group.length===1?"Management API Example":"Choose the Matching Example",19,true,"pink");
    y=d.paragraph(left,y+30,width,
      "Use a custom suite with IKEv2 only. Keep Quantum Safe Key Exchange enabled in each affected phase. For Phase 2, also confirm that Perfect Forward Secrecy (PFS) is on. Replace the sample name and include only the phases listed in your action plan.",
      {color:"ink",leading:20})+18;
    for(const {topology,phases} of group) {
      // Never interpolate names or any other API-supplied text into a command.
      const mesh=topology==="meshed";
      const title=mesh?"Meshed VPN Community":"Star VPN Community";
      const target=mesh?'meshed name "ExampleMesh"':'star name "ExampleStar"';
      const scope=phases.length===2?"both phases":"Phase "+phases[0]+" only";
      d.text(left,y,title+"   /   Disable fallback in "+scope,16,true);
      const lines=["mgmt_cli -r true set vpn-community-"+target,
        ...phases.map(n=>"  ike-phase-"+n+".use-standard-proposal false")];
      y=d.code(left,y+25,width,lines.map((s,j)=>j===lines.length-1?s:s+" \\"))+16;
    }
    d.text(left,y,"Apply and Verify",19,true,"pink");
    d.paragraph(left,y+30,width,
      "Once the change is published, install the Access Control policy on participating gateways. Rerun the review and look for ML-KEM required in each affected phase. Then confirm that each tunnel uses ML-KEM when it connects and renews its keys.",
      {color:"ink",leading:20});
    d.go(left,699,"Check Point R82.20 VPN Administration Guide",vpnGuide,13.5);
    d.go(908,699,"Back to action plan","plan",13.5);
  }
}

// All report pages are derived from the same completed assessment. No user data
// is sent to a renderer, cached, or passed back to the management server.
export async function createReportPdf(report,gatewayRows,images) {
  const d=await documentForReport(images);
  const sample=report.scope.source==="sample";
  const rows=gatewayRows.map(g=>({...g})).sort((a,b)=>a.name.localeCompare(b.name));
  const model=pdfModel(report,rows);
  const m={...model,sample,versions:versionEnabled(report.scope),diagnostics:!!report.scope.gatewayCheck,
    partial:!!report.warnings?.length,checks:model.communities.flatMap(c=>c.checks),
    customer:report.scope.company||(sample?"Sample Network":report.scope.domain||report.scope.host?.split("/")[0]||"VPN assessment"),
    date:new Date(report.createdAt).toLocaleDateString("en-US",{month:"long",day:"numeric",year:"numeric"})};
  const chapters=Object.entries(pages).filter(([k])=>k!=="matrix"||m.communities.length).map(([key,title])=>({key,title}));
  const details=m.communities.map((c,i)=>{
    c.key="community"+i;
    return {key:c.key,title:c.name,detail:true};
  });
  chapters.splice(-1,0,...details);
  const examples=fallbackExamples(m.communities);
  if(examples.length) chapters.push({key:"fallback",title:guideTitle});
  cover(d,m);
  // Reserve the entire contents section before placing the executive summary.
  const toc=chapters.filter(({key})=>key!=="cover"&&key!=="contents");
  const groups=paginate(toc.map(entry=>({...entry,height:entry.detail?52:60})),476);
  m.tocPages=groups.map((_,i)=>d.add(i?null:"contents"));
  summary(d,m);
  gateways(d,m);
  matrix(d,m);
  const bookmarks=[];
  for(const c of m.communities) {
    const extra=community(d,c,m);
    bookmarks.push(...extra);
  }
  plan(d,m);
  fallbackGuide(d,examples);
  contents(d,m,groups);
  const sheets=d.doc.getPages();
  sheets.forEach((p,i)=>{
    d.targets.set("@"+i,{page:p,number:i+1});
    if(i) frame(d,m,p,i,sheets.length);
  });
  const ordered=[...chapters,...bookmarks].sort((a,b)=>d.targets.get(a.key).number-d.targets.get(b.key).number);
  return d.save(ordered);
}
