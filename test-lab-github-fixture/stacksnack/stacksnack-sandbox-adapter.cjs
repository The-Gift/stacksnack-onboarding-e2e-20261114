// Node >=20.18.1. Install only in an isolated, disposable application environment.
const crypto=require('node:crypto');
const CONTROL='/.well-known/stacksnack-sandbox/v1',MANIFEST='/.well-known/stacksnack-sandbox.json';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const token=value=>typeof value==='string'&&/^[A-Za-z0-9_.-]{32,4096}$/.test(value);
const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
const digest=value=>crypto.createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
function exact(value,keys){return !!value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');}
function origin(value){try{const u=new URL(value);return u.origin===value&&u.protocol==='https:'&&!u.username&&!u.password&&!u.port;}catch{return false;}}
function validateManifest(raw){
 const fail=()=>{throw Error('Unsupported sandbox manifest');};
 if(!exact(raw,['version','environment','origin','productionOrigin','challenge','automaticCleanup','leaseSeconds','features'])||raw.version!==1||raw.environment!=='disposable'||!origin(raw.origin)||!origin(raw.productionOrigin)||raw.origin===raw.productionOrigin||!/^sss-[a-f0-9]{48}$/.test(raw.challenge)||raw.automaticCleanup!==true||raw.leaseSeconds!==90||!Array.isArray(raw.features)||!raw.features.length||raw.features.length>2)fail();
 const kinds=new Set();
 for(const f of raw.features){
  if(!exact(f,['kind','field','baseline','candidate','profilePath','featurePath'])||!['role','paid'].includes(f.kind)||kinds.has(f.kind)||!['role','is_admin','plan','is_paid','subscription_status'].includes(f.field))fail();kinds.add(f.kind);
  const scalar=v=>typeof v==='boolean'||typeof v==='string'&&/^[A-Za-z0-9_-]{1,40}$/.test(v);
  if(!(f.kind==='role'?['role','is_admin']:['plan','is_paid','subscription_status']).includes(f.field))fail();
  if(!scalar(f.baseline)||!scalar(f.candidate)||typeof f.baseline!==typeof f.candidate||f.baseline===f.candidate||typeof f.baseline==='boolean'&&(f.baseline!==false||f.candidate!==true))fail();
  if(!/^\/api\/(?:[A-Za-z0-9_-]+\/){0,3}(?:profile|profiles|me)$/.test(f.profilePath)||!/^\/api\/(?:[A-Za-z0-9_-]+\/){0,4}[A-Za-z0-9_-]+$/.test(f.featurePath)||f.profilePath===f.featurePath||/logout|signout|delete|remove|reset|checkout|webhook|unsubscribe|revoke|destroy|create|insert|update|upsert|patch|submit|send|invite|purchase|payment|charge|refund|cancel|trigger|execute|callback|login|signin|register|signup|verify|confirm|redeem|approve|publish|upload|import|sync|refresh|rotate|clear|purge|flush/i.test(f.featurePath))fail();
 }
 return structuredClone(raw);
}
function createSandboxAdapter({manifest:raw,controlKey,hooks}){
 const manifest=validateManifest(raw),manifestDigest=digest(manifest);
 if(!token(controlKey)||!hooks||!['provision','restore','dispose'].every(k=>typeof hooks[k]==='function'))throw Error('Configure a dedicated sandbox key and all lifecycle hooks');
 const leases=new Map(),seen=new Map();let stopped=false;
 const equal=value=>{const a=Buffer.from(value||''),b=Buffer.from('Bearer '+controlKey);return a.length===b.length&&crypto.timingSafeEqual(a,b);};
 const send=(res,status,body)=>{res.writeHead(status,{'content-type':'application/json','cache-control':'no-store'});res.end(JSON.stringify(body));};
 async function dispose(lease){
  if(lease.disposed)return true;if(lease.disposing)return lease.disposing;
  clearTimeout(lease.timer);
  lease.disposing=(async()=>{try{lease.disposed=await hooks.dispose({runId:lease.runId})===true;if(lease.disposed&&hooks.inspect)lease.disposed=(await hooks.inspect({runId:lease.runId})).empty===true;return lease.disposed;}catch{return false;}finally{lease.disposing=null;if(lease.disposed){lease.accounts=[];lease.marker='';leases.delete(lease.runId);}else if(!stopped){lease.timer=setTimeout(()=>{void dispose(lease);},5000);lease.timer.unref();}}})();
  return lease.disposing;
 }
 async function body(req){const chunks=[];let bytes=0;for await(const part of req){bytes+=part.length;if(bytes>512)throw Error();chunks.push(part);}return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
 async function route(req,res){
  const path=(req.url||'').split('?')[0];if(path!==MANIFEST&&!path.startsWith(CONTROL+'/'))return false;
  if(stopped){send(res,503,{error:'adapter_stopped'});return true;}
  if(path===MANIFEST&&req.method==='GET'){send(res,200,manifest);return true;}
  if(!equal(req.headers.authorization)){send(res,401,{error:'control_key_required'});return true;}
  if(path===CONTROL+'/ready'&&req.method==='GET'){
   if(hooks.readiness){let ready=false;try{ready=await hooks.readiness()===true;}catch{}if(!ready){send(res,409,{error:'cleanup_pending'});return true;}}
   send(res,200,{version:1,challenge:manifest.challenge,manifestDigest,environment:'disposable'});return true;
  }
  const now=Date.now();for(const [id,entry]of seen)if(entry.until<now&&entry.disposed)seen.delete(id);
  if(path===CONTROL+'/leases'&&req.method==='POST'){
   let request;try{if(!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))throw Error();request=await body(req);}catch{send(res,400,{error:'invalid_request'});return true;}
   if(!exact(request,['runId','kind','challenge','manifestDigest'])||!UUID.test(request.runId)||request.challenge!==manifest.challenge||request.manifestDigest!==manifestDigest||!manifest.features.some(f=>f.kind===request.kind)){send(res,400,{error:'invalid_lease'});return true;}
   if(seen.has(request.runId)||seen.size>=1000||leases.size>=2){send(res,409,{error:'lease_unavailable'});return true;}
   if(hooks.readiness){let ready=false;try{ready=await hooks.readiness()===true;}catch{}if(!ready){send(res,409,{error:'cleanup_pending'});return true;}}
   const lease={runId:request.runId,kind:request.kind,issuedAt:now,expiresAt:now+90000,marker:'ss_test_'+crypto.randomBytes(24).toString('hex'),disposed:false,until:now+300000};leases.set(lease.runId,lease);seen.set(lease.runId,lease);
   lease.timer=setTimeout(()=>{void dispose(lease);},90000);lease.timer.unref();
   try{
    const accounts=await hooks.provision({runId:lease.runId,kind:lease.kind,issuedAt:now,expiresAt:lease.expiresAt,selection:manifest.features.find(f=>f.kind===lease.kind)});
    if(lease.disposed||Date.now()>=lease.expiresAt||stopped){lease.disposed=false;await dispose(lease);throw Error();}
    if(!Array.isArray(accounts)||accounts.length!==2||accounts.some(a=>!exact(a,['id','token'])||!UUID.test(a.id)||!token(a.token))||accounts[0].id===accounts[1].id||accounts[0].token===accounts[1].token)throw Error();
    lease.accounts=accounts;send(res,201,{version:1,runId:lease.runId,kind:lease.kind,issuedAt:lease.issuedAt,expiresAt:lease.expiresAt,marker:lease.marker,accounts});
   }catch{await dispose(lease);send(res,503,{error:'provisioning_failed'});}
   return true;
  }
  const match=new RegExp('^'+CONTROL+'/leases/([0-9a-f-]{36})(/restore)?$').exec(path);
  if(match&&UUID.test(match[1])){
   let lease=seen.get(match[1]);
   // Persisted backing-store inspection remains authoritative after app restart.
   // No bearer session or canary is reconstructed and no observation is resumed.
   if(!lease&&hooks.inspect&&!match[2]&&['GET','DELETE'].includes(req.method)){
    let state;try{state=await hooks.inspect({runId:match[1]});}catch{send(res,503,{error:'cleanup_unverified'});return true;}
    if(req.method==='GET'){
     send(res,state.known?(state.disposed&&state.empty?410:409):404,state.known?{disposed:state.disposed&&state.empty}:{error:'lease_unknown'});return true;
    }
    lease={runId:match[1],disposed:false,expiresAt:0,until:now+300000};seen.set(lease.runId,lease);
   }
   if(!lease){send(res,404,{error:'lease_unknown'});return true;}
   if(req.method==='GET'&&!match[2]){send(res,lease.disposed?410:409,{disposed:lease.disposed});return true;}
   if(req.method==='DELETE'&&!match[2]){const disposed=await dispose(lease);send(res,disposed?200:503,{disposed});return true;}
   if(req.method==='POST'&&match[2]&&!lease.disposed&&Date.now()<lease.expiresAt){
    let restored=false;try{restored=await hooks.restore({runId:lease.runId})===true;}catch{}
    send(res,restored?200:503,{restored});return true;
   }
  }
  send(res,404,{error:'not_found'});return true;
 }
 function canaryFor(userId,kind){for(const lease of leases.values())if(!lease.disposed&&lease.expiresAt>Date.now()&&lease.kind===kind&&lease.accounts?.some(a=>a.id===userId))return{feature:kind,marker:lease.marker};return null;}
 async function stop(){stopped=true;return(await Promise.all([...leases.values()].map(dispose))).every(Boolean);}
 return {route,canaryFor,stop,manifestDigest};
}
module.exports={createSandboxAdapter,validateManifest,exact,digest,UUID,token,CONTROL,MANIFEST};
