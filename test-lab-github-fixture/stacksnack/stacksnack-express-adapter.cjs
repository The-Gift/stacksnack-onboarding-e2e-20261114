// Mount before express.json(). The application's own feature routes remain unchanged.
const {createSandboxAdapter}=require('./stacksnack-sandbox-adapter.cjs');
function createExpressAdapter(options){
 if(options.singleProcess!==true||!['readiness','inspect'].every(k=>typeof options.hooks?.[k]==='function'))throw Error('Configure one persistent process, durable cleanup inspection and readiness hooks');
 const adapter=createSandboxAdapter(options);
 return {...adapter,middleware(req,res,next){
  void adapter.route(req,res).then(handled=>{if(!handled)next();}).catch(next);
 }};
}
module.exports={createExpressAdapter};
