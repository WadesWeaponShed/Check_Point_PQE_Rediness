// A4 landscape. The design uses top-left coordinates on the same 1122 x 793
// grid as the report proof. Convert to PDF points only in the drawing layer.
import {PDFDocument, StandardFonts, PDFName, PDFHexString, PDFString, rgb} from "./vendor/pdf-lib.js";

const W=1122, H=793, pt=0.75;
export const left=56, width=1010, bottom=712;
const palette={
  ink:"141f33", muted:"485c74", line:"d6e0ea", tint:"f3f6fa", pink:"d70050",
  blush:"fff4f8", blue:"105ca4", good:"136946", watch:"915401", high:"af2634", white:"ffffff"
};
const colors=Object.fromEntries(Object.entries(palette).map(([key,hex])=>
  [key,rgb(...hex.match(/../g).map(part=>parseInt(part,16)/255))]));
const clean=value=>String(value??"").normalize("NFC").replace(/\s+/gu," ").trim();
export const numbered=n=>String(n).padStart(2,"0");

async function asset(name) {
  const response=await fetch(new URL(name,import.meta.url),{cache:"no-store",credentials:"omit",redirect:"error"});
  if(!response.ok) throw new Error("Report artwork unavailable.");
  return response.arrayBuffer();
}

export async function documentForReport(images) {
  const doc=await PDFDocument.create();
  const [normal,bold,cover,brand]=await Promise.all([
    doc.embedFont(StandardFonts.Helvetica),doc.embedFont(StandardFonts.HelveticaBold),
    doc.embedPng(images?.cover??await asset("pdf-cover.png")),
    doc.embedPng(images?.brand??await asset("pdf-brand.png"))
  ]);
  doc.setTitle("Post-Quantum Encryption | VPN Readiness Report");
  doc.setAuthor("Check Point PQE Review");
  doc.setCreator("PQE Review");
  return new Layout(doc,normal,bold,cover,brand);
}

class Layout {
  constructor(doc,normal,bold,cover,brand) {
    Object.assign(this,{doc,normal,bold,cover,brand});
    this.targets=new Map();
    this.links=[];
    this.glyphs=new Set(normal.getCharacterSet());
    this.extraText=[];
  }

  add(key) {
    this.page=this.doc.addPage([W*pt,H*pt]);
    if(key) this.targets.set(key,{page:this.page,number:this.doc.getPageCount()});
    return this.page;
  }

  rect(x,y,w,h,c) {
    this.page.drawRectangle({x:x*pt,y:(H-y-h)*pt,width:w*pt,height:h*pt,color:colors[c]});
  }

  line(x,y,u,v,color="line",weight=1,dashArray) {
    this.page.drawLine({start:{x:x*pt,y:(H-y)*pt},end:{x:u*pt,y:(H-v)*pt},
      color:colors[color],thickness:weight*pt,dashArray});
  }

  image(image,x,y,w,h) {
    this.page.drawImage(image,{x:x*pt,y:(H-y-h)*pt,width:w*pt,height:h*pt});
  }

  link(key,x,y,w,h) {
    this.links.push({page:this.page,key,x,y,w,h});
  }

  // Helvetica covers the standard Latin repertoire. For other scripts, let
  // the local browser shape just that line using its available system fonts.
  standard(text) {
    return Array.from(text).every(ch=>this.glyphs.has(ch.codePointAt(0)));
  }

  measure(text,size,bold=false) {
    if(this.standard(text)) return (bold?this.bold:this.normal).widthOfTextAtSize(text,size);
    if(typeof document==="undefined") return Array.from(text).length*size;
    this.measureContext??=document.createElement("canvas").getContext("2d");
    this.measureContext.font=(bold?"bold ":"")+size+"px Arial, sans-serif";
    return this.measureContext.measureText(text).width;
  }

  wrap(value,w,size,bold=false,max=Infinity) {
    const lines=[];
    let line="";
    for(const word of clean(value).split(" ")) {
      const candidate=line?line+" "+word:word;
      if(this.measure(candidate,size,bold)<=w) {
        line=candidate;
        continue;
      }
      if(line) lines.push(line);
      line="";
      for(const ch of word) {
        if(line && this.measure(line+ch,size,bold)>w) {
          lines.push(line);
          line="";
        }
        line+=ch;
      }
      if(lines.length>=max) break;
    }
    lines.push(line);
    if(lines.length>max) {
      const last=Array.from(lines[max-1]);
      while(last.length && this.measure(last.join("")+"…",size,bold)>w) last.pop();
      lines.length=max;
      lines[max-1]=last.join("")+"…";
    }
    return lines;
  }

  text(x,y,value,size=15,bold=false,color="ink",align="left") {
    const s=clean(value);
    if(!s) return 0;
    const w=this.measure(s,size,bold);
    if(align==="center") x-=w/2;
    else if(align==="right") x-=w;
    if(!this.standard(s) && typeof document!=="undefined") {
      this.extraText.push({page:this.page,s,x,y,w,size,bold,color});
    } else {
      const text=this.standard(s)?s:Array.from(s,ch=>this.glyphs.has(ch.codePointAt(0))?ch:"?").join("");
      this.page.drawText(text,{x:x*pt,y:(H-y-size*.86)*pt,font:bold?this.bold:this.normal,size:size*pt,color:colors[color]});
    }
    return w;
  }

  paragraph(x,y,w,value,{size=15,bold=false,color="muted",leading=size*1.4,max=Infinity}={}) {
    const lines=this.wrap(value,w,size,bold,max);
    lines.forEach((s,i)=>this.text(x,y+i*leading,s,size,bold,color));
    return y+lines.length*leading;
  }

  arrow(x,y,dir=1,color="blue") {
    this.line(x,y,x+dir*12,y,color,1.6);
    for(const d of [-1,1]) this.line(x+dir*7,y+d*5,x+dir*12,y,color,1.6);
  }

  go(x,y,label,key,size=14,color="blue") {
    const w=this.text(x,y,label,size,true,color);
    this.arrow(x+w+8,y+size/2,1,color);
    this.link(key,x-3,y-5,w+28,size+11);
  }

  note(x,y,w,content,pink=false) {
    const lines=this.wrap(content,w-36,15,false,4);
    const height=lines.length*21+26;
    this.rect(x,y,w,height,pink?"blush":"tint");
    this.rect(x,y,3,height,pink?"pink":"blue");
    lines.forEach((t,i)=>this.text(x+18,y+13+21*i,t,15,false,"ink"));
    return y+height;
  }

  code(x,y,w,lines) {
    const height=lines.length*18+18;
    this.rect(x,y,w,height,"tint");
    this.mono??=this.doc.embedStandardFont(StandardFonts.Courier);
    lines.forEach((line,i)=>this.page.drawText(line,{
      x:(x+14)*pt,y:(H-y-22-18*i)*pt,size:14*pt,font:this.mono,color:colors.ink
    }));
    return y+height;
  }

  // Measure a complete table row before choosing a page. Long device names
  // can wrap within a cell. The clickable region includes its padding.
  row(widths,cells,{header=false,size=header?12:15,min=header?36:46,pad=11,max=5,shade=false}={}) {
    let height=min;
    const items=cells.map((cell,i)=>{
      const item=typeof cell==="string"?{text:cell}:cell;
      const bold=item.bold??(header||!i||!!item.dot||!!item.to);
      const fontSize=item.size||size;
      const w=widths[i]-pad*2-(item.dot?15:0);
      const lines=this.wrap(item.text,w,fontSize,bold,max);
      const sub=item.sub?this.wrap(item.sub,w,13,!!item.to,max):[];
      const h=fontSize*1.31*lines.length+(sub.length?3+sub.length*17:0);
      height=Math.max(height,h+(header?15:17));
      return {...item,bold,fontSize,h,lines,sub};
    });
    return {height,draw:(x,y)=>{
      const w=widths.reduce((a,b)=>a+b,0);
      if(header||shade) this.rect(x,y,w,height,"tint");
      this.line(x,y+height,x+w,y+height);
      items.forEach((item,i)=>{
        let top=y+(height-item.h)/2;
        const color=item.color||(item.to&&!item.sub.length?"blue":header?"muted":"ink");
        if(item.dot) this.rect(x+pad,top+item.fontSize*.32,8,8,color);
        const offset=x+pad+(item.dot?15:0);
        for(const s of item.lines) {
          this.text(offset,top,s,item.fontSize,item.bold,color);
          top+=item.fontSize*1.31;
        }
        for(const s of item.sub) {
          const size=this.text(offset,top+3,s,13,!!item.to,item.to?"blue":"muted");
          if(item.arrow) this.arrow(offset+size+7,top+10);
          top+=17;
        }
        if(item.to) this.link(item.to,x,y,widths[i],height);
        x+=widths[i];
      });
      return y+height;
    }};
  }

  async drawExtraText() {
    for(const {page,s,x,y,w,size,bold,color} of this.extraText) {
      const canvas=document.createElement("canvas");
      canvas.width=Math.ceil((w+4)*3);
      canvas.height=Math.ceil(size*1.6*3);
      const ctx=canvas.getContext("2d");
      ctx.scale(3,3);
      ctx.fillStyle="#"+palette[color];
      ctx.font=(bold?"bold ":"")+size+"px Arial, sans-serif";
      ctx.fillText(s,2,size*1.1,w);
      const png=await this.doc.embedPng(canvas.toDataURL());
      this.page=page;
      this.image(png,x-2,y-size*.24,canvas.width/3,canvas.height/3);
    }
  }

  async save(chapters) {
    await this.drawExtraText();
    const {context,catalog}=this.doc;
    const dest=key=>[this.targets.get(key).page.ref,"Fit"];
    for(const {page,key,x,y,w,h} of this.links) {
      const rect=[x*pt,(H-y-h)*pt,(x+w)*pt,(H-y)*pt];
      const target=key.url?{A:{S:"URI",URI:PDFString.of(key.url)}}:{Dest:dest(key)};
      page.node.addAnnot(context.register(context.obj({Type:"Annot",Subtype:"Link",Rect:rect,
        Border:[0,0,0],...target})));
    }
    const root=context.nextRef(), refs=chapters.map(()=>context.nextRef());
    chapters.forEach(({key,title},i)=>{
      context.assign(refs[i],context.obj({Title:PDFHexString.fromText(title),Parent:root,
        Prev:refs[i-1],Next:refs[i+1],Dest:dest(key)}));
    });
    context.assign(root,context.obj({Type:"Outlines",Count:refs.length,First:refs[0],Last:refs.at(-1)}));
    catalog.set(PDFName.of("Outlines"),root);
    return this.doc.save();
  }
}

// The same measurement drives pagination and drawing for every table.
export function paginate(rows,space) {
  const batches=[];
  let current=[],remaining=space;
  for(const row of rows) {
    if(current.length && row.height>remaining) {
      batches.push(current);
      current=[];
      remaining=space;
    }
    current.push(row);
    remaining-=row.height;
  }
  if(current.length) batches.push(current);
  return batches;
}
