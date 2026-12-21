import { neon } from '@neondatabase/serverless';
import { createHmac, randomUUID, timingSafeEqual, scryptSync } from 'node:crypto';
const fields=['title','type','number','year','authority','jurisdiction','category','scope','status','published','effective','url','pdf_url','summary','notes','details','parent_id','relation_type'];
const states=['Por verificar','Vigente','Modificada','Derogada','Referencia','No vigente'];
const scopes=['Buenos Aires','Nacional','Constitucional','Internacional / referencia'];
const events=['Actualización','Modificación','Derogación','Corrección de ficha'];
const secret=()=>process.env.SESSION_SECRET;
const digest=(v)=>createHmac('sha256',secret()).update(v).digest('hex');
function equal(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&timingSafeEqual(x,y)}
function session(){const v=String(Date.now()+12*3600*1000);return v+'.'+digest(v)}
function authorized(req){const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('digesto_session='))?.slice(16);if(!raw)return false;const [time,mac]=raw.split('.');return !!time&&!!mac&&Number(time)>Date.now()&&equal(mac,digest(time))}
function getCookie(req,key){const prefix=key+'=';return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(prefix))?.slice(prefix.length)||''}
function editorSession(req){const v=String(Date.now()+4*3600*1000);return v+'.'+digest('editor:'+v+':'+getCookie(req,'digesto_session'))}
function editorAuthorized(req){if(!authorized(req))return false;const [time,mac]=getCookie(req,'digesto_editor').split('.');return !!time&&!!mac&&Number(time)>Date.now()&&equal(mac,digest('editor:'+time+':'+getCookie(req,'digesto_session')))}
const editorCookie=(value,maxAge)=>'digesto_editor='+value+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+maxAge;
function cookie(res,value,maxAge){res.setHeader('Set-Cookie','digesto_session='+value+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+maxAge)}
function validURL(s){try{const u=new URL(s);return ['https:','http:'].includes(u.protocol)&&!u.username&&!u.password}catch{return false}}
function clean(v,max=500){return String(v??'').trim().slice(0,max)}
function date(v){return !v||/^\d{4}-\d{2}-\d{2}$/.test(v)}
function validate(b){const data={};for(const k of fields)data[k]=clean(b[k],['summary','notes','details'].includes(k)?12000:500);for(const k of ['title','type','category','scope','summary','url'])if(!data[k])throw Error('Falta completar '+k);if(!validURL(data.url))throw Error('El enlace de la norma debe ser HTTP o HTTPS');if(data.pdf_url&&!validURL(data.pdf_url))throw Error('Enlace PDF inválido');if(!states.includes(data.status)||!scopes.includes(data.jurisdiction))throw Error('Estado o ámbito inválido');if(!date(data.published)||!date(data.effective))throw Error('Fecha inválida');if(data.year&&!/^\d{4}$/.test(data.year))throw Error('Año inválido');data.updated=new Date().toISOString().slice(0,10);return data}
export default async function handler(req,res){
res.setHeader('Cache-Control','private, no-store, max-age=0');res.setHeader('X-Content-Type-Options','nosniff');
const fail=(status,error)=>res.status(status).json({error});
if(!process.env.DATABASE_URL||!process.env.ACCESS_PASSWORD||!secret())return fail(503,'El acceso todavía no está configurado.');
const sql=neon(process.env.DATABASE_URL);
try{
if(req.method!=='GET'&&req.method!=='POST')return fail(405,'Método no permitido');
let b=req.body||{};if(typeof b==='string'){try{b=JSON.parse(b)}catch{return fail(400,'Solicitud inválida')}}
if(req.method==='POST'){
const origin=req.headers.origin;if(origin&&new URL(origin).host!==req.headers.host)return fail(403,'Origen no autorizado');
if(b.action==='login'){
const ip=String(req.headers['x-vercel-forwarded-for']||req.headers['x-forwarded-for']||'unknown').split(',')[0].trim().slice(0,100);
const key=digest(ip);const [row]=await sql`INSERT INTO login_attempts(ip,attempts) VALUES (${key},1) ON CONFLICT(ip) DO UPDATE SET attempts=CASE WHEN login_attempts.window_start < now()-interval '15 minutes' THEN 1 ELSE login_attempts.attempts+1 END, window_start=CASE WHEN login_attempts.window_start < now()-interval '15 minutes' THEN now() ELSE login_attempts.window_start END RETURNING attempts`;
if(row.attempts>8)return fail(429,'Demasiados intentos. Volvé a intentar en 15 minutos.');
if(!equal(digest(clean(b.password)),digest(process.env.ACCESS_PASSWORD)))return fail(401,'Clave incorrecta');
await sql`DELETE FROM login_attempts WHERE ip=${key}`;cookie(res,session(),43200);return res.json({ok:true});
}
if(b.action==='logout'){res.setHeader('Set-Cookie',['digesto_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0',editorCookie('',0)]);return res.json({ok:true})}
}
if(!authorized(req))return fail(401,'Ingresá la clave de acceso.');
if(req.method==='POST'&&b.action==='editor_login'){
const ip=String(req.headers['x-vercel-forwarded-for']||req.headers['x-forwarded-for']||'unknown').split(',')[0].trim().slice(0,100);
const key=digest('editor:'+ip);const [attempt]=await sql`INSERT INTO login_attempts(ip,attempts) VALUES (${key},1) ON CONFLICT(ip) DO UPDATE SET attempts=CASE WHEN login_attempts.window_start < now()-interval '15 minutes' THEN 1 ELSE login_attempts.attempts+1 END, window_start=CASE WHEN login_attempts.window_start < now()-interval '15 minutes' THEN now() ELSE login_attempts.window_start END RETURNING attempts`;
if(attempt.attempts>8)return fail(429,'Demasiados intentos. Volvé a intentar en 15 minutos.');
const [config]=await sql`SELECT salt,hash FROM digesto_settings WHERE key='editor_password'`;
if(!config)return fail(503,'La clave de edición todavía no está configurada.');
const supplied=clean(b.password,128),computed=scryptSync(supplied,config.salt,64).toString('hex');
if(!equal(computed,config.hash))return fail(403,'Clave de edición incorrecta.');
await sql`DELETE FROM login_attempts WHERE ip=${key}`;res.setHeader('Set-Cookie',editorCookie(editorSession(req),14400));return res.json({ok:true,editor:true});
}
if(req.method==='POST'&&b.action==='editor_logout'){res.setHeader('Set-Cookie',editorCookie('',0));return res.json({ok:true,editor:false})}
if(req.method==='GET'&&req.query?.pdf){const id=clean(req.query.pdf,100);const [row]=await sql`SELECT data FROM norms WHERE id=${id} AND NOT (data ? 'archived_at')`;if(!row)return fail(404,'Ficha no disponible.');const {downloadNorm}=await import('../lib/download.js');return await downloadNorm(row.data,res)}
if(req.method==='GET'){const editor=editorAuthorized(req);const results=await sql`SELECT id,data,revision FROM norms WHERE ${editor} OR NOT (data ? 'archived_at') ORDER BY CASE WHEN id ~ '^n[0-9]+$' THEN 0 ELSE 1 END, CASE WHEN id ~ '^n[0-9]+$' THEN substring(id from 2)::int END, updated_at DESC`;const records=results.map(r=>({...r.data,id:r.id,revision:r.revision}));return res.json({editor,rows:records.filter(r=>!r.archived_at),archived:editor?records.filter(r=>r.archived_at):[]})}
const id=clean(b.id,100);
if(b.action==='history'){const editor=editorAuthorized(req);const history=await sql`SELECT h.event,h.author,h.reason,h.source_url,h.effective_date,h.before_data,h.after_data,h.created_at FROM norm_history h JOIN norms n ON n.id=h.norm_id WHERE h.norm_id=${id} AND (${editor} OR NOT (n.data ? 'archived_at')) ORDER BY h.id DESC LIMIT 200`;return res.json({history})}
if(!['add','update','archive','restore'].includes(b.action))return fail(400,'Acción inválida');
if(!editorAuthorized(req))return fail(403,'Activá el modo edición para modificar la normativa.');
if(b.action==='archive'||b.action==='restore'){
 const archive=b.action==='archive',revision=Number(b.revision),author=clean(b.author,150),reason=clean(b.reason,5000);
 if(!id||!Number.isInteger(revision)||revision<1||!author||!reason)return fail(400,'Indicá responsable, motivo y versión de la ficha.');
 const changed=await sql`WITH previous AS (
 SELECT id,data FROM norms WHERE id=${id} AND revision=${revision} AND (data ? 'archived_at')=${!archive} FOR UPDATE
 ), changed AS (
 UPDATE norms n SET data=CASE WHEN ${archive} THEN jsonb_set(n.data,'{archived_at}',to_jsonb(now()::text)) ELSE n.data-'archived_at' END,revision=n.revision+1,updated_at=now()
 FROM previous p WHERE n.id=p.id AND n.revision=${revision}
 AND (CASE WHEN ${archive} THEN NOT EXISTS (SELECT 1 FROM norms c WHERE c.data->>'parent_id'=n.id AND NOT (c.data ? 'archived_at')) ELSE COALESCE(p.data->>'parent_id','')='' OR EXISTS (SELECT 1 FROM norms par WHERE par.id=p.data->>'parent_id' AND NOT (par.data ? 'archived_at')) END)
 RETURNING n.id,n.data,p.data AS before_data
 ) INSERT INTO norm_history(norm_id,event,author,reason,before_data,after_data) SELECT id,${archive?'Borrado del digesto':'Restauración'},${author},${reason},before_data,data FROM changed RETURNING norm_id`;
 if(!changed.length)return fail(409,archive?'No se pudo borrar: puede haber fichas vinculadas activas o una versión más reciente.':'No se pudo restaurar: restaurá primero la norma principal o actualizá la lista.');
 return res.json({ok:true});
}
let data;try{data=validate(b)}catch(e){return fail(400,e.message)}
if(b.action==='update'&&b.relation_type===undefined){const [prior]=await sql`SELECT data FROM norms WHERE id=${id}`;if(prior?.data.parent_id){data.parent_id=prior.data.parent_id;data.relation_type=prior.data.relation_type||(prior.data.type==='Anexo'?'Anexo':'Reglamentaria')}}
if(data.type==='Anexo')data.relation_type='Anexo';
if(data.relation_type&&!['Anexo','Reglamentaria'].includes(data.relation_type))return fail(400,'Relación normativa inválida.');
if(data.relation_type==='Anexo'&&data.type!=='Anexo')return fail(400,'Seleccioná el tipo Anexo.');
if(data.relation_type){
 if(!data.parent_id||data.parent_id===id)return fail(400,'Seleccioná la norma principal.');
 const all=await sql`SELECT id,data->>'parent_id' AS parent_id,data->>'type' AS type FROM norms WHERE NOT (data ? 'archived_at')`;
 const byId=new Map(all.map(v=>[v.id,v]));let parent=byId.get(data.parent_id);if(!parent||parent.type==='Anexo')return fail(400,'La norma principal debe existir y no puede ser un anexo.');
 const seen=new Set([id]);while(parent){if(seen.has(parent.id))return fail(400,'La vinculación generaría una relación circular.');seen.add(parent.id);parent=byId.get(parent.parent_id)}
 if(data.type==='Anexo'&&all.some(v=>v.parent_id===id))return fail(400,'Una norma con documentos vinculados no puede convertirse en anexo.');
}else data.parent_id='';
const author=clean(b.author,150),reason=clean(b.reason,5000),source=clean(b.source_url,500),effective=clean(b.effective_date,20);
if(!author||!reason)return fail(400,'Indicá responsable y motivo.');
if(source&&!validURL(source))return fail(400,'Enlace de modificación inválido.');
if(!date(effective))return fail(400,'Fecha de efectos inválida.');
if(b.action==='add'){
const newId=randomUUID();data.id=newId;const payload=JSON.stringify(data);
await sql`WITH added AS (INSERT INTO norms(id,data) VALUES(${newId},${payload}::jsonb) RETURNING id,data) INSERT INTO norm_history(norm_id,event,author,reason,source_url,effective_date,after_data) SELECT id,'Alta',${author},${reason},${source||data.url},${effective},data FROM added`;
return res.status(201).json({id:newId})}
const event=clean(b.event,50),revision=Number(b.revision);
if(!events.includes(event)||!Number.isInteger(revision)||revision<1)return fail(400,'Cambio o versión inválidos.');
if(['Derogación','Modificación'].includes(event)&&!source)return fail(400,'La norma modificatoria o derogatoria debe estar enlazada.');
if(event==='Derogación')data.status='Derogada';if(event==='Modificación')data.status='Modificada';data.id=id;
const payload=JSON.stringify(data);
const changed=await sql`WITH previous AS (SELECT id,data FROM norms WHERE id=${id} AND revision=${revision} AND NOT (data ? 'archived_at') FOR UPDATE), changed AS (UPDATE norms n SET data=${payload}::jsonb,revision=n.revision+1,updated_at=now() FROM previous p WHERE n.id=p.id AND n.revision=${revision} RETURNING n.id,n.data,p.data AS before_data) INSERT INTO norm_history(norm_id,event,author,reason,source_url,effective_date,before_data,after_data) SELECT id,${event},${author},${reason},${source},${effective},before_data,data FROM changed RETURNING norm_id`;
if(!changed.length)return fail(409,'La ficha fue modificada por otro usuario. Cerrá y volvé a abrir la versión más reciente.');
return res.json({ok:true});
}catch(e){console.error('Digesto operation failed',e?.code||e?.name||'error');return fail(500,'No se pudo acceder al digesto. Intentá nuevamente.')}
}
