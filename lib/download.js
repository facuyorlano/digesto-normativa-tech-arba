import { load } from 'cheerio';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';

const approved = new Set(['normas.gba.gob.ar','test.normas.gba.gob.ar','web.arba.gov.ar','www.arba.gov.ar','www.argentina.gob.ar','argentina.gob.ar','eur-lex.europa.eu','www.nist.gov','tsapps.nist.gov','nvlpubs.nist.gov','www.unesco.org','unesdoc.unesco.org']);
const key = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim();
const maxBytes=4000000;
const maxHTML=3000000;
class Unavailable extends Error {}
function checked(input,base){
 const u=new URL(input,base);
 if(u.protocol!=='https:'||u.port||u.username||u.password||!approved.has(u.hostname))throw new Unavailable('No hay un PDF de descarga directa en una fuente habilitada. Consultá la fuente oficial.');
 u.hash='';return u;
}
async function fetchSource(input,signal){
 let u=checked(input);
 for(let i=0;i<5;i++){
   const r=await fetch(u,{redirect:'manual',signal,headers:{accept:'application/pdf,text/html;q=0.9,*/*;q=0.5','user-agent':'DigestoNormativo/1.0 (consulta de documentos públicos)'}});
   if([301,302,303,307,308].includes(r.status)){
     const next=r.headers.get('location');await r.body?.cancel();if(!next)throw new Unavailable('La fuente oficial no devolvió un documento.');u=checked(next,u);continue;
   }
   if(!r.ok){await r.body?.cancel();throw new Unavailable('La fuente oficial no respondió correctamente. Usá el enlace de la ficha.');}
   const ct=r.headers.get('content-type')||'';
   const limit=maxBytes;
   if(Number(r.headers.get('content-length'))>limit){await r.body?.cancel();throw new Unavailable('El archivo supera el límite de descarga del digesto. Descargalo desde la fuente oficial.');}
   const reader=r.body?.getReader(),chunks=[];let total=0;
   if(!reader)throw new Unavailable('La fuente no devolvió un archivo.');
   try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>limit)throw new Unavailable('El archivo supera el límite de descarga del digesto. Descargalo desde la fuente oficial.');chunks.push(Buffer.from(value));}}finally{await reader.cancel().catch(()=>{});}
   const bytes=Buffer.concat(chunks);
   if(bytes.subarray(0,5).toString()==='%PDF-')return {bytes,url:u.href,pdf:true};
   if(!/html|text\//i.test(ct)||bytes.length>maxHTML)throw new Unavailable('La fuente no devolvió un PDF ni un texto normativo utilizable.');
   const charset=(ct.match(/charset\s*=\s*["']?([a-z0-9_-]+)/i)||[])[1]||((bytes.subarray(0,4096).toString('ascii').match(/charset\s*=\s*["']?([a-z0-9_-]+)/i)||[])[1])||'utf-8';
   let html;try{html=new TextDecoder(charset).decode(bytes)}catch{html=bytes.toString('utf8')}
   return {html,url:u.href,pdf:false};
 }
 throw new Unavailable('Demasiadas redirecciones en la fuente oficial.');
}
function findLink($,base,predicate){
 for(const e of $('a[href]').toArray()){
   const a=$(e),label=key([a.text(),a.attr('title'),a.attr('aria-label')].join(' '));
   try{const url=checked(a.attr('href'),base).href;if(predicate(url,label))return url;}catch{}
 }
}
function normText($,url){
 const u=new URL(url),national=/^(www\.)?argentina\.gob\.ar$/.test(u.hostname);
 const provincial=u.hostname.endsWith('normas.gba.gob.ar')&&/^\/documentos\/.+\.html$/i.test(u.pathname);
 if(!(national&&/\/normativa\/nacional\/.+\/(?:texto|actualizacion)\/?$/.test(u.pathname)||provincial))throw new Unavailable('Esta referencia no ofrece un PDF o texto normativo de descarga automática. Consultá su fuente oficial.');
 $('script,style,noscript,nav,header,footer,aside,form,button,iframe,.breadcrumb,.share,.social-share,.hidden-print,.navbar,.region-footer').remove();
 let content=provincial?$('body').first():$('main').first();
 if(!content.length)content=$('body').first();
 content.find('br').replaceWith('\n');
 content.find('p,div,li,h1,h2,h3,h4,h5,tr,section,article').each((_,e)=>{$(e).append('\n');});
 const text=content.text().split(/\r?\n/).map(s=>s.replace(/[\s\u00a0]+/g,' ').trim()).filter(Boolean).join('\n');
 if(text.length<300||!/(?:art[ií]culo|art\.\s*\d|articulo)/i.test(text))throw new Unavailable('No se pudo identificar el texto íntegro de la norma. Consultá la fuente oficial.');
 return text;
}
function pdfSafe(s,font){
 return [...String(s).replace(/[\u0000-\u001f\u007f]/g,' ')].map(c=>{try{font.encodeText(c);return c}catch{return '?'}}).join('');
}
async function textPDF(title,source,body){
 const doc=await PDFDocument.create(),font=await doc.embedFont(StandardFonts.Helvetica),bold=await doc.embedFont(StandardFonts.HelveticaBold);
 doc.setTitle(title);doc.setSubject('Copia de lectura generada a partir del texto publicado en la fuente oficial');
 let page,y;
 const margin=48,width=499;
 function next(){page=doc.addPage([595,842]);y=794;page.drawText('DIGESTO NORMATIVO ARBA | COPIA DE LECTURA', {x:margin,y,size:9,font:bold,color:rgb(0,.38,.44)});page.drawText('Página '+doc.getPageCount(),{x:margin,y:27,size:8,font});y-=25;}
 function write(line,face=font,size=10){
   line=pdfSafe(line,face);
   let buffer='';
   for(const word of line.split(/\s+/)){
     if(!word)continue;
     if(buffer&&face.widthOfTextAtSize(buffer+' '+word,size)>width){draw(buffer,face,size);buffer=''}
     if(face.widthOfTextAtSize(word,size)>width){for(const c of word){if(face.widthOfTextAtSize(buffer+c,size)>width){draw(buffer,face,size);buffer=''}buffer+=c}}else buffer+=(buffer?' ':'')+word;
   }
   if(buffer)draw(buffer,face,size);
 }
 function draw(s,face,size){if(y<52)next();page.drawText(s,{x:margin,y,size,font:face});y-=size*1.35;}
 next();write(title,bold,15);y-=8;write('Documento generado a partir del texto HTML de la fuente oficial. No es un PDF oficial ni reemplaza la publicación original.',bold,9);write('Fuente: '+source,font,9);y-=15;
 for(const line of body.split('\n')){write(line);y-=4;}
 const bytes=Buffer.from(await doc.save());if(bytes.length>maxBytes)throw new Unavailable('El texto es demasiado extenso para la descarga automática. Consultá la fuente oficial.');return bytes;
}
export async function downloadNorm(norm,res){
 const signal=AbortSignal.timeout(15000);
 try{
 let src=await fetchSource(norm.pdf_url||norm.url,signal);
 if(!src.pdf){
   const u=new URL(src.url),$=load(src.html);
   let next;
   if(u.hostname.endsWith('normas.gba.gob.ar')&&u.pathname.startsWith('/ar-b/')){
     next=findLink($,src.url,(url,label)=>/copia\s+texto\s+original|texto\s+original/.test(label)&&new URL(url).pathname.endsWith('.pdf'));
     next ||= findLink($,src.url,(url,label)=>/texto actualizado/.test(label)&&/\/documentos\//.test(url));
   }else if(/^(www\.)?argentina\.gob\.ar$/.test(u.hostname)&&u.pathname.startsWith('/normativa/nacional/')&&!/\/(?:texto|actualizacion)\/?$/.test(u.pathname)){
     next=findLink($,src.url,(url,label)=>/\/(?:texto|actualizacion)\/?$/.test(new URL(url).pathname)&&/texto/.test(label));
     if(!next)next=src.url.replace(/\/$/,'')+'/texto';
   }else if(u.hostname==='www.nist.gov'){
     next=findLink($,src.url,(_url,label)=>/download publication/.test(label));
   }else if(u.hostname==='eur-lex.europa.eu'){
     next=findLink($,src.url,(url,label)=>/\/PDF\/|\/PDF\?|\.pdf(?:\?|$)/i.test(url)&&/pdf|espa[nñ]ol/.test(label)&&(/[?&]uri=|\/ES\//i.test(url)));
   }
   if(next&&next!==src.url)src=await fetchSource(next,signal);
 }
 const original=src.pdf;
 const bytes=original?src.bytes:await textPDF(norm.title,src.url,normText(load(src.html),src.url));
 const filename=(key(norm.title).replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,100)||'norma')+(original?'':'-copia-html')+'.pdf';
 res.setHeader('Content-Type','application/pdf');res.setHeader('Content-Disposition','attachment; filename="'+filename+'"');res.setHeader('X-Digesto-PDF',original?'original':'copia-html');return res.status(200).send(bytes);
 }catch(e){return res.status(422).json({error:e instanceof Unavailable?e.message:'No se pudo descargar el documento desde su fuente. Consultá el enlace oficial o cargá un enlace PDF directo.'});}
}
