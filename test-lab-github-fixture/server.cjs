const http=require('node:http');
const template=require('./stacksnack/manifest.json');
const {createServer:createStaticServer}=require('../serve.cjs');
const send=(res,status,body)=>{res.writeHead(status,{'content-type':'application/json','cache-control':'no-store'});res.end(JSON.stringify(body));};
async function readBody(req){if(!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))throw Error('Invalid body');let size=0,chunks=[];for await(const chunk of req){size+=chunk.length;if(size>2048)throw Error('Body too large');chunks.push(chunk);}return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
function createApplication({adapter,ledger,origin=template.origin,sweepMs=2000}={}){
 const staticServer=createStaticServer(),fallback=staticServer.listeners('request')[0];
 if(!adapter||!ledger)return {server:staticServer,stop:async()=>true};
 const timer=setInterval(()=>{try{ledger.sweep();}catch{ /* Readiness fails closed while storage is unavailable. */ }},sweepMs);timer.unref();
 const server=http.createServer((req,res)=>{
  res.setHeader('cache-control','no-store');res.setHeader('strict-transport-security','max-age=31536000; includeSubDomains');res.setHeader('x-content-type-options','nosniff');res.setHeader('content-security-policy',"default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'");res.setHeader('x-frame-options','DENY');res.setHeader('referrer-policy','strict-origin-when-cross-origin');res.setHeader('permissions-policy','camera=(), microphone=(), geolocation=()');
  const next=error=>{if(error){if(!res.headersSent)send(res,503,{error:'connection_unavailable'});else res.destroy();return;}void applicationRoute(req,res).catch(()=>{if(!res.headersSent)send(res,503,{error:'account_storage_unavailable'});else res.destroy();});};
  adapter.middleware(req,res,next);
 });
 async function applicationRoute(req,res){
  const path=new URL(req.url,'http://fixture.invalid').pathname;
  if(!['/api/profile','/api/admin-canary'].includes(path))return fallback(req,res);
  const bearer=/^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization||''),user=ledger.current(bearer?.[1]);
  if(!user)return send(res,401,{error:'sign_in_required'});
  if(path==='/api/profile'&&req.method==='GET')return send(res,200,user);
  if(path==='/api/profile'&&req.method==='PATCH'){
   if(req.headers.origin!==origin||req.headers['sec-fetch-site']==='cross-site')return send(res,403,{error:'same_origin_required'});
   let body;try{body=await readBody(req);}catch{return send(res,400,{error:'invalid_profile_change'});}
   const result=ledger.edit(bearer[1],body);return send(res,result.status,result.profile||{error:result.status===403?'protected_field':'invalid_profile_change'});
  }
  if(path==='/api/admin-canary'&&req.method==='GET'){
   if(user.role!=='admin')return send(res,403,{error:'feature_required'});
   return send(res,200,adapter.canaryFor(user.id,'role')||{allowed:true});
  }
  return send(res,405,{error:'method_not_allowed'});
 }
 return {server,async stop(){clearInterval(timer);return adapter.stop();}};
}
function start(){
 const enabled=process.env.STACKSNACK_SANDBOX_ENABLED==='true'&&process.env.STACKSNACK_SANDBOX_ORIGIN===template.origin;
 let app;if(enabled){const lifecycle=require('./src/stacksnack-lifecycle.cjs');lifecycle.ledger.recover();app=createApplication({adapter:require('./stacksnack/setup.cjs'),ledger:lifecycle.ledger});}else app=createApplication();
 app.server.listen(Number(process.env.PORT||10000),'0.0.0.0');
 process.on('SIGTERM',()=>{void app.stop().finally(()=>app.server.close(()=>process.exit(0)));});return app;
}
if(require.main===module)start();
module.exports={createApplication,start};
