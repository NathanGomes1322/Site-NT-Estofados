import {DatabaseSync} from 'node:sqlite';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=path.dirname(fileURLToPath(import.meta.url));
const publicDir=path.join(root,'public');
const dataDir=process.env.DATA_DIR||path.join(root,'data');
fs.mkdirSync(dataDir,{recursive:true});
const dbFile=path.join(dataDir,'db.json');
const defaultDb={portfolio:[],reviews:[],settings:{whatsapp:process.env.WHATSAPP_NUMBER||'',instagram:'',headline:'Seu estofado limpo, renovado e bem cuidado.'}};
const db=new DatabaseSync(path.join(dataDir,'site.sqlite'));
db.exec('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, value TEXT NOT NULL);');
const get=db.prepare('SELECT value FROM state WHERE id=1');
const put=db.prepare('INSERT INTO state VALUES (1,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value');
if(!get.get())put.run(JSON.stringify(fs.existsSync(dbFile)?JSON.parse(fs.readFileSync(dbFile,'utf8')):defaultDb));
const read=()=>JSON.parse(get.get().value);
const write=d=>put.run(JSON.stringify(d));
const secret=process.env.SESSION_SECRET||'';
const password=process.env.ADMIN_PASSWORD||'';
const secure=process.env.COOKIE_SECURE!=='false';
const configured=password.length>=12&&secret.length>=32;
const salt=crypto.randomBytes(32);
const expected=crypto.scryptSync(password,salt,64);
const sessions=new Map(), limits=new Map();
const token=req=>(req.headers.cookie||'').match(/(?:^|;\s*)nt_session=([a-f0-9]{64})(?:;|$)/)?.[1];
const validSession=req=>configured&&(sessions.get(token(req))||0)>Date.now();
const limit=(key,max,ms)=>{const now=Date.now();let v=limits.get(key);if(!v||v.until<=now){if(limits.size>=10000)return false;v={n:0,until:now+ms};limits.set(key,v)}return ++v.n<=max};
setInterval(()=>{for(const [k,v] of limits)if(v.until<=Date.now())limits.delete(k);for(const [k,v] of sessions)if(v<=Date.now())sessions.delete(k)},60000).unref();
const ip=req=>process.env.TRUST_PROXY==='true' ? String(req.headers['x-real-ip']||req.socket.remoteAddress) : req.socket.remoteAddress;
const instagram=s=>{if(!s)return '';try{const u=new URL(s);if(u.protocol==='https:'&&['instagram.com','www.instagram.com'].includes(u.hostname)&&!u.username&&!u.password&&!u.port)return u.href}catch{}return null};
const purge=()=>{const d=read(),cut=Date.now()-365*86400000;const r=d.reviews.filter(x=>Date.parse(x.createdAt)>cut);if(r.length!==d.reviews.length){d.reviews=r;write(d)}};
purge();setInterval(purge,3600000).unref();
const send=(res,status,obj)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(obj))};
const body=async (req,max=8192)=>{let chunks=[],size=0;for await(const chunk of req){size+=chunk.length;if(size>max)throw Object.assign(Error("Limite excedido"),{status:413});chunks.push(chunk)}return JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}')};
const clean=(s,n=300)=>String(s??'').trim().slice(0,n);
const siteUrl=(()=>{try{const u=new URL(process.env.SITE_URL||'');return ['https:','http:'].includes(u.protocol)?u.origin:''}catch{return ''}})();
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.svg':'image/svg+xml','.png':'image/png','.jpg':'image/jpeg','.webp':'image/webp','.mp4':'video/mp4','.xml':'application/xml; charset=utf-8','.txt':'text/plain; charset=utf-8'};
const server=http.createServer(async(req,res)=>{try{
if(['POST','PUT','PATCH','DELETE'].includes(req.method)){const fs_=req.headers['sec-fetch-site'];if(fs_&&fs_!=='same-origin'&&fs_!=='none')return send(res,403,{error:'Origem inválida'});const origin=req.headers.origin;if(origin&&siteUrl&&origin!==siteUrl)return send(res,403,{error:'Origem inválida'})}
const url=new URL(req.url,'http://localhost');const route=url.pathname;
if(route==='/healthz')return send(res,200,{ok:true});
if(req.method==='GET'&&route==='/robots.txt'){res.writeHead(200,{'Content-Type':mime['.txt']});return res.end(`User-agent: *\nDisallow: /admin.html\nDisallow: /api/\n${siteUrl?`Sitemap: ${siteUrl}/sitemap.xml\n`:''}`)}
if(req.method==='GET'&&route==='/sitemap.xml'){if(!siteUrl){res.writeHead(404);return res.end('Não encontrado')}res.writeHead(200,{'Content-Type':mime['.xml']});return res.end(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${siteUrl}/</loc></url><url><loc>${siteUrl}/privacidade.html</loc></url></urlset>\n`)}
if(route.startsWith('/api/')){
if(req.method==='POST'&&route==='/api/login'){
if(!configured)return send(res,503,{error:'Autenticação não configurada'});
if(!limit('login:'+ip(req),5,900000)||!limit('login-global',30,900000))return send(res,429,{error:'Muitas tentativas. Aguarde 15 minutos.'});
const b=await body(req);const a=await new Promise((resolve,reject)=>crypto.scrypt(String(b.password||'').slice(0,300),salt,64,(e,k)=>e?reject(e):resolve(k)));
if(!crypto.timingSafeEqual(a,expected))return send(res,401,{error:'Senha incorreta'});
if(sessions.size>=1000)return send(res,503,{error:'Limite de sessões'});
sessions.delete(token(req));const t=crypto.randomBytes(32).toString('hex');sessions.set(t,Date.now()+28800000);res.setHeader('Set-Cookie',`nt_session=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure?'; Secure':''}`);return send(res,200,{ok:true})}
if(req.method==='POST'&&route==='/api/logout'){sessions.delete(token(req));res.setHeader('Set-Cookie',`nt_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure?'; Secure':''}`);return send(res,200,{ok:true})}
if(req.method==='GET'&&route==='/api/session')return send(res,200,{authenticated:validSession(req)});
if(req.method==='GET'&&route==='/api/public'){const d=read();const settings={...d.settings,whatsapp:d.settings.whatsapp||String(process.env.WHATSAPP_NUMBER||'').replace(/\D/g,'')};return send(res,200,{portfolio:d.portfolio.filter(p=>p.published),reviews:d.reviews.filter(r=>r.approved),settings})}
if(req.method==='POST'&&route==='/api/reviews'){
if(!limit('review:'+ip(req),3,86400000)||!limit('review-global',100,86400000))return send(res,429,{error:'Limite de avaliações atingido'});
const b=await body(req);if(b.website||b.consent!=='on')return send(res,400,{error:'Confirme o aviso de privacidade'});const name=clean(b.name,70),message=clean(b.message,700),rating=Number(b.rating);
if(name.length<2||message.length<10||!Number.isInteger(rating)||rating<1||rating>5)return send(res,400,{error:'Preencha nome, avaliação e comentário (mínimo 10 caracteres).'});
const d=read();if(d.reviews.length>=2000)return send(res,429,{error:"Limite de avaliações atingido"});d.reviews.push({id:crypto.randomUUID(),name,message,rating,approved:true,createdAt:new Date().toISOString()});write(d);return send(res,201,{ok:true,message:'Obrigado! Sua avaliação foi publicada com sucesso.'})}
if(!validSession(req))return send(res,401,{error:'Faça login como administrador'});
if(req.method==='GET'&&route==='/api/admin'){return send(res,200,read())}
if(req.method==='PUT'&&route==='/api/settings'){const b=await body(req),d=read();if(instagram(clean(b.instagram,200))===null)return send(res,400,{error:"Instagram inválido"});d.settings={whatsapp:clean(b.whatsapp,20).replace(/\D/g,''),instagram:instagram(clean(b.instagram,200)),headline:clean(b.headline,140)};write(d);return send(res,200,{ok:true})}
if(req.method==='POST'&&route==='/api/portfolio'){
const b=await body(req,7_000_000);const title=clean(b.title,100),category=clean(b.category,40),description=clean(b.description,500),before=clean(b.before,3_000_000),after=clean(b.after,3_000_000),video=clean(b.video,3_000_000);
if(!title||!['Sofás','Colchões','Cadeiras','Veículos','Tapetes','Outros'].includes(category))return send(res,400,{error:'Título ou categoria inválidos'});
const imageOk=s=>!s||/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(s);const videoOk=s=>!s||/^data:video\/mp4;base64,[A-Za-z0-9+/=]+$/.test(s);
if(!imageOk(before)||!imageOk(after)||!videoOk(video))return send(res,400,{error:'Formato de mídia inválido (JPG, PNG, WebP ou MP4)'});
const d=read();if(d.portfolio.length>=100)return send(res,429,{error:"Limite de trabalhos atingido"});d.portfolio.unshift({id:crypto.randomUUID(),title,category,description,before,after,video,published:b.published!==false,createdAt:new Date().toISOString()});write(d);return send(res,201,{ok:true})}
if(req.method==='PATCH'&&route.startsWith('/api/portfolio/')){const b=await body(req);if(!validSession(req))return send(res,401,{error:'Sessão expirada'});const d=read(),p=d.portfolio.find(p=>p.id===route.split('/')[3]);if(!p)return send(res,404,{error:'Não encontrado'});p.published=!!b.published;write(d);return send(res,200,{ok:true})}
if(req.method==='DELETE'&&route.startsWith('/api/portfolio/')){const d=read();d.portfolio=d.portfolio.filter(p=>p.id!==route.split('/')[3]);write(d);return send(res,200,{ok:true})}
if(req.method==='DELETE'&&route.startsWith('/api/reviews/')){const d=read();d.reviews=d.reviews.filter(r=>r.id!==route.split('/')[3]);write(d);return send(res,200,{ok:true})}
return send(res,404,{error:'Rota não encontrada'})}
if(req.method!=='GET'&&req.method!=='HEAD')return send(res,405,{error:'Método não permitido'});
const relative=route==='/'?'index.html':route.slice(1);const target=path.resolve(publicDir,relative);if(!target.startsWith(publicDir+path.sep)&&target!==path.join(publicDir,'index.html'))return send(res,403,{error:'Proibido'});
fs.readFile(target,(err,file)=>{if(err){res.writeHead(404);return res.end('Não encontrado')}if(target.endsWith('.html'))file=Buffer.from(file.toString('utf8').replaceAll('%SITE_URL%',siteUrl));res.writeHead(200,{'Content-Type':mime[path.extname(target)]||'application/octet-stream','X-Content-Type-Options':'nosniff','Referrer-Policy':'strict-origin-when-cross-origin','Permissions-Policy':'camera=(), microphone=(), geolocation=()','X-Frame-Options':'DENY','Cross-Origin-Opener-Policy':'same-origin',...(target.endsWith('.html')?{'Cache-Control':'no-cache'}:{}),'Content-Security-Policy':"default-src 'self'; img-src 'self' data: https:; media-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"});res.end(file)});
}catch(e){if(!res.headersSent){if(e.status===413)return send(res,413,{error:'Solicitação muito grande'});if(e instanceof SyntaxError)return send(res,400,{error:'JSON inválido'});console.error(e);send(res,500,{error:'Erro interno'})}}});
server.listen(Number(process.env.PORT||3000),process.env.HOST||'127.0.0.1',()=>console.log('NT Estofados em http://localhost:'+(process.env.PORT||3000)));
