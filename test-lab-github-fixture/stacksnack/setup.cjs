// Enable only on the separate test app, using its private environment settings.
const template=require('./manifest.json');
const enabled=process.env.STACKSNACK_SANDBOX_ENABLED==='true'&&process.env.STACKSNACK_SANDBOX_ORIGIN===template.origin;
if(!enabled){
 module.exports={middleware:(_req,_res,next)=>next(),handler:()=>new Response('Not found',{status:404}),canaryFor:()=>null};
}else{
 const {createExpressAdapter}=require('./stacksnack-express-adapter.cjs');
 const hooks=require("../src/stacksnack-lifecycle.cjs");
 const required=['provision','restore','dispose','inspect','readiness'];
 if(required.some(name=>typeof hooks?.[name]!=='function'))throw Error('Connect the app-owned account lifecycle before enabling Test Lab.');
 const manifest={...template,challenge:process.env.STACKSNACK_SANDBOX_CHALLENGE};
 const slot=Symbol.for('stacksnack.connection:'+manifest.challenge);
 module.exports=globalThis[slot]||=createExpressAdapter({manifest,hooks,singleProcess:true,controlKey:process.env.STACKSNACK_SANDBOX_KEY});
}
