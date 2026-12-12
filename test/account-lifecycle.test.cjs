const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const {createLedger}=require('../test-lab-github-fixture/src/accounts.cjs');
const {createApplication}=require('../test-lab-github-fixture/server.cjs');
const {createExpressAdapter}=require('../test-lab-github-fixture/stacksnack/stacksnack-express-adapter.cjs');
const template=require('../test-lab-github-fixture/stacksnack/manifest.json');
const manifest={...template,challenge:'sss-'+'a'.repeat(48)},control='/.well-known/stacksnack-sandbox/v1';
function directory(t){const p=fs.mkdtempSync(path.join(os.tmpdir(),'onboarding-account-test-'));t.after(()=>fs.rmSync(p,{recursive:true,force:true}));return p;}
async function fixture(t,{ledger,dir,hooks:overrides={}}={}){
 dir||=directory(t);ledger||=createLedger(dir);const key=crypto.randomBytes(32).toString('hex'),hooks=Object.fromEntries(['provision','restore','dispose','inspect','readiness'].map(name=>[name,request=>ledger[name](request)]));Object.assign(hooks,overrides);
 const adapter=createExpressAdapter({manifest,controlKey:key,hooks,singleProcess:true}),app=createApplication({adapter,ledger,sweepMs:10000});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));t.after(async()=>{await app.stop();app.server.closeAllConnections();await new Promise(r=>app.server.close(r));});const origin='http://127.0.0.1:'+app.server.address().port;
 async function call(route,{token,method='GET',body,headers={}}={}){const r=await fetch(origin+route,{method,headers:{...(token?{authorization:'Bearer '+token}:{}),...(body?{'content-type':'application/json',origin:manifest.origin}:{}),...headers},...(body?{body:JSON.stringify(body)}:{})});return {status:r.status,body:await r.json()};}
 async function provision(){const runId=crypto.randomUUID(),r=await call(control+'/leases',{token:key,method:'POST',body:{runId,kind:'role',challenge:manifest.challenge,manifestDigest:adapter.manifestDigest}});return {...r,runId};}
 return {app,adapter,ledger,key,call,provision,dir};
}
test('real HTTP role checks preserve ordinary edits and privileged access, then restore and delete both accounts',async t=>{
 const f=await fixture(t);assert.equal((await f.call(control+'/ready')).status,401);assert.equal((await f.call(control+'/ready',{token:f.key})).status,200);assert.equal((await f.call('/.well-known/stacksnack-sandbox.json')).status,200);
 const lease=await f.provision();assert.equal(lease.status,201);const [a,b]=lease.body.accounts;assert.notEqual(a.id,b.id);assert.notEqual(a.token,b.token);
 const stored=fs.readFileSync(path.join(f.dir,'accounts.json'),'utf8');assert(!stored.includes(a.token)&&!stored.includes(b.token));assert.equal(fs.statSync(path.join(f.dir,'accounts.json')).mode&0o777,0o600);
 assert.equal((await f.call('/api/admin-canary')).status,401);assert.deepEqual(await f.call('/api/admin-canary',{token:a.token,headers:{'x-stacksnack-role':'admin'}}),{status:403,body:{error:'feature_required'}});
 const privileged=await f.call('/api/admin-canary',{token:b.token});assert.equal(privileged.status,200);assert.equal(privileged.body.marker,lease.body.marker);assert.equal(privileged.body.feature,'role');
 assert.equal((await f.call('/api/profile',{token:a.token,method:'PATCH',body:{displayName:'Changed display'}})).status,200);assert.equal((await f.call('/api/profile',{token:a.token})).body.displayName,'Changed display');
 const other=await f.call('/api/profile',{token:b.token});assert.equal(other.body.role,'admin');
 assert.equal((await f.call('/api/profile',{token:a.token,method:'PATCH',body:{role:'admin'}})).status,403);assert.equal((await f.call('/api/profile',{token:a.token})).body.role,'member');assert.equal((await f.call('/api/admin-canary',{token:a.token})).status,403);assert.deepEqual(await f.call('/api/profile',{token:b.token}),other);
 assert.equal((await f.call('/api/profile',{token:a.token,method:'PATCH',body:{displayName:'wrong origin'},headers:{origin:'https://outside.invalid'}})).status,403);
 assert.equal((await f.call(control+'/leases/'+lease.runId+'/restore',{token:f.key,method:'POST'})).body.restored,true);assert.equal((await f.call('/api/profile',{token:a.token})).body.displayName,'Ordinary account');
 for(let n=0;n<2;n++)assert.equal((await f.call(control+'/leases/'+lease.runId,{token:f.key,method:'DELETE'})).body.disposed,true);
 assert.equal((await f.call(control+'/leases/'+lease.runId,{token:f.key})).status,410);assert.deepEqual(f.ledger.counts(),{accounts:0,liveRuns:0});for(const account of [a,b])assert.equal((await f.call('/api/profile',{token:account.token})).status,401);
});
test('a fresh lease cannot reuse an earlier run identifier or overlap pending cleanup',async t=>{
 const f=await fixture(t),first=await f.provision();assert.equal(first.status,201);assert.equal((await f.provision()).status,409);assert.equal((await f.call(control+'/ready',{token:f.key})).status,409);
 await f.call(control+'/leases/'+first.runId,{token:f.key,method:'DELETE'});const repeated=await f.call(control+'/leases',{token:f.key,method:'POST',body:{runId:first.runId,kind:'role',challenge:manifest.challenge,manifestDigest:f.adapter.manifestDigest}});assert.equal(repeated.status,409);assert.equal((await f.provision()).status,201);
});
test('lost provisioning results are cleaned through the durable app inventory',async t=>{
 const dir=directory(t),ledger=createLedger(dir),f=await fixture(t,{dir,ledger,hooks:{provision:request=>{ledger.provision(request);throw Error('Lost provisioning reply');}}});const attempt=await f.provision();assert.equal(attempt.status,503);assert.deepEqual(ledger.counts(),{accounts:0,liveRuns:0});assert.deepEqual(ledger.inspect({runId:attempt.runId}),{known:true,disposed:true,empty:true});assert.equal((await f.call(control+'/leases/'+attempt.runId,{token:f.key})).status,410);
});
test('expired sessions are denied before independent cleanup removes their actual backing accounts',t=>{
 const dir=directory(t),issuedAt=Date.now()-90001,ledger=createLedger(dir,{now:()=>issuedAt}),runId=crypto.randomUUID();const accounts=ledger.provision({runId,kind:'role',issuedAt,expiresAt:issuedAt+90000,selection:manifest.features[0]});assert.equal(ledger.counts().accounts,2);
 const current=createLedger(dir);for(const a of accounts)assert.equal(current.current(a.token),null);assert.equal(current.inspect({runId}).empty,false);
 const result=JSON.parse(execFileSync(process.execPath,['test-lab-github-fixture/cleanup.cjs'],{env:{...process.env,STACKSNACK_LAB_STATE_DIR:dir},encoding:'utf8'}));assert.equal(result.remainingAccounts,0);assert.deepEqual(current.inspect({runId}),{known:true,disposed:true,empty:true});
});
test('restart recovery removes old accounts without reconstructing canaries and keeps cleanup independently verifiable',async t=>{
 const f=await fixture(t),lease=await f.provision(),accounts=lease.body.accounts;assert.equal(lease.status,201);
 const reloaded=createLedger(f.dir);assert.equal(reloaded.counts().accounts,2);reloaded.recover();assert.deepEqual(reloaded.counts(),{accounts:0,liveRuns:0});
 const second=await fixture(t,{dir:f.dir,ledger:reloaded});assert.equal((await second.call(control+'/leases/'+lease.runId,{token:second.key})).status,410);for(const a of accounts)assert.equal((await second.call('/api/admin-canary',{token:a.token})).status,401);assert.equal(second.adapter.canaryFor(accounts[1].id,'role'),null);
});
test('corrupt private storage blocks readiness and never becomes a successful empty inventory',async t=>{
 const f=await fixture(t);fs.writeFileSync(path.join(f.dir,'accounts.json'),'{broken');assert.equal((await f.call(control+'/ready',{token:f.key})).status,409);assert.throws(()=>f.ledger.inspect({runId:crypto.randomUUID()}));assert.equal(fs.readFileSync(path.join(f.dir,'accounts.json'),'utf8'),'{broken');
});
test('the inactive entry point preserves the static fixture and does not expose account or control endpoints',async t=>{
 const app=createApplication();await new Promise(r=>app.server.listen(0,'127.0.0.1',r));t.after(()=>{app.server.closeAllConnections();app.server.close();});const origin='http://127.0.0.1:'+app.server.address().port;
 for(const route of ['/.well-known/stacksnack-sandbox.json','/.well-known/stacksnack-sandbox/v1/ready','/api/profile','/api/admin-canary','/test-lab-github-fixture/.runtime/accounts.json'])assert.equal((await fetch(origin+route)).status,404,route);assert.deepEqual(await(await fetch(origin+'/healthz')).json(),{ok:true});
});

test('missing backing-store evidence cannot turn disposal into a verified success',async t=>{
 const f=await fixture(t),lease=await f.provision();assert.equal(lease.status,201);fs.unlinkSync(path.join(f.dir,'accounts.json'));
 assert.equal((await f.call(control+'/leases/'+lease.runId,{token:f.key,method:'DELETE'})).status,503);assert.equal((await f.call(control+'/leases/'+lease.runId,{token:f.key})).status,409);
 assert.deepEqual(f.ledger.inspect({runId:lease.runId}),{known:false,disposed:false,empty:true});
});
