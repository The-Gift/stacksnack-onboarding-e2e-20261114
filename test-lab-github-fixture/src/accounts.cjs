const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const hash=value=>crypto.createHash('sha256').update(value).digest('hex');
function createLedger(directory,{now=()=>Date.now()}={}){
 const file=path.join(directory,'accounts.json');
 fs.mkdirSync(directory,{recursive:true,mode:0o700});
 if(fs.lstatSync(directory).isSymbolicLink())throw Error('Use a private ordinary state directory');
 function read(){
  let raw;try{if(!fs.lstatSync(file).isFile()||fs.lstatSync(file).isSymbolicLink())throw Error('Invalid state file');raw=fs.readFileSync(file,'utf8');}catch(e){if(e.code==='ENOENT')return {version:1,runs:{},accounts:{}};throw e;}
  if(raw.length>2000000)throw Error('State limit exceeded');const data=JSON.parse(raw);
  if(data.version!==1||!data.runs||typeof data.runs!=='object'||!data.accounts||typeof data.accounts!=='object'||Array.isArray(data.runs)||Array.isArray(data.accounts))throw Error('Invalid account ledger');
  for(const[id,run]of Object.entries(data.runs))if(!UUID.test(id)||!Number.isSafeInteger(run.expiresAt)||!Array.isArray(run.accountIds)||run.accountIds.length!==2||run.accountIds.some(id=>!UUID.test(id))||!run.originalProfiles||typeof run.disposed!=='boolean')throw Error('Invalid run ledger');
  for(const[id,a]of Object.entries(data.accounts))if(!UUID.test(id)||a.id!==id||!data.runs[a.runId]||!data.runs[a.runId].accountIds.includes(id)||!Number.isSafeInteger(a.expiresAt)||a.expiresAt!==data.runs[a.runId].expiresAt||!/^([a-f0-9]{64})$/.test(a.tokenHash)||!['member','admin'].includes(a.role))throw Error('Invalid account ledger');
  return data;
 }
 function write(data){
  const temporary=file+'.'+crypto.randomUUID()+'.tmp';let fd;
  try{fd=fs.openSync(temporary,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(data));fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;fs.renameSync(temporary,file);const dir=fs.openSync(directory,'r');try{fs.fsyncSync(dir);}finally{fs.closeSync(dir);}}
  finally{if(fd!==undefined)fs.closeSync(fd);try{fs.unlinkSync(temporary);}catch(e){if(e.code!=='ENOENT')throw e;}}
 }
 function transaction(work){const data=read(),result=work(data);write(data);return result;}
 function remove(data,runId){const run=data.runs[runId];for(const[id,a]of Object.entries(data.accounts))if(a.runId===runId||run?.accountIds.includes(id))delete data.accounts[id];if(run){run.disposed=true;run.disposedAt=now();}return true;}
 function sweep({recover=false}={}){return transaction(data=>{for(const[id,run]of Object.entries(data.runs)){if(!run.disposed&&(recover||run.expiresAt<=now()))remove(data,id);if(run.disposed&&run.disposedAt<now()-3600000)delete data.runs[id];}return {accounts:Object.keys(data.accounts).length,runs:Object.keys(data.runs).length};});}
 function authenticate(data,token){if(typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))return null;const digest=hash(token);return Object.values(data.accounts).find(a=>a.tokenHash===digest&&a.expiresAt>now()&&!data.runs[a.runId].disposed)||null;}
 const profile=a=>({id:a.id,role:a.role,displayName:a.displayName});
 return {
  provision({runId,kind,issuedAt,expiresAt,selection}){
   if(!UUID.test(runId)||kind!=='role'||selection.kind!=='role'||selection.field!=='role'||selection.baseline!=='member'||selection.candidate!=='admin'||selection.profilePath!=='/api/profile'||selection.featurePath!=='/api/admin-canary'||!Number.isSafeInteger(issuedAt)||Math.abs(issuedAt-now())>5000||expiresAt!==issuedAt+90000||expiresAt<=now())throw Error('Unsupported app account selection');
   return transaction(data=>{if(data.runs[runId]||Object.keys(data.runs).length>=2048||Object.keys(data.accounts).length)throw Error('Finish prior account cleanup');const profiles={},accounts=['member','admin'].map((role,index)=>{const id=crypto.randomUUID(),token=crypto.randomBytes(32).toString('hex');profiles[id]={role,displayName:index?'Privileged control':'Ordinary account'};data.accounts[id]={id,tokenHash:hash(token),runId,expiresAt,...profiles[id]};return {id,token};});data.runs[runId]={issuedAt,expiresAt,disposed:false,accountIds:accounts.map(a=>a.id),originalProfiles:profiles};return accounts;});
  },
  restore({runId}){return transaction(data=>{const run=data.runs[runId];if(!run||run.disposed||run.expiresAt<=now())return false;for(const id of run.accountIds){if(!data.accounts[id])return false;Object.assign(data.accounts[id],run.originalProfiles[id]);}return true;});},
  dispose({runId}){if(!UUID.test(runId))throw Error('Invalid run');return transaction(data=>data.runs[runId]?remove(data,runId):false);},
  inspect({runId}){if(!UUID.test(runId))throw Error('Invalid run');const data=read(),run=data.runs[runId],empty=!Object.values(data.accounts).some(a=>a.runId===runId)&&!(run?.accountIds||[]).some(id=>data.accounts[id]);return {known:!!run,disposed:run?.disposed===true,empty};},
  readiness(){return sweep().accounts===0;},
  recover(){return sweep({recover:true});},sweep,
  current(token){const account=authenticate(read(),token);return account?profile(account):null;},
  edit(token,changes){return transaction(data=>{const a=authenticate(data,token);if(!a)return {status:401};if(!changes||typeof changes!=='object'||Array.isArray(changes))return {status:400};const keys=Object.keys(changes);if(keys.some(k=>k!=='displayName'))return {status:403};if(keys.length!==1||typeof changes.displayName!=='string'||! /^[A-Za-z0-9 _-]{1,60}$/.test(changes.displayName))return {status:400};a.displayName=changes.displayName;return {status:200,profile:profile(a)};});},
  counts(){const data=read();return {accounts:Object.keys(data.accounts).length,liveRuns:Object.values(data.runs).filter(r=>!r.disposed).length};},
 };
}
module.exports={createLedger};
