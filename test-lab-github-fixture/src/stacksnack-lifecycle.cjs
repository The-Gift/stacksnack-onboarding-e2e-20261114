const path=require('node:path');
const {createLedger}=require('./accounts.cjs');
let ledger;
const current=()=>ledger||=createLedger(process.env.STACKSNACK_LAB_STATE_DIR||path.join(__dirname,'../.runtime'));
module.exports={
 provision:request=>current().provision(request),
 restore:request=>current().restore(request),
 dispose:request=>current().dispose(request),
 inspect:request=>current().inspect(request),
 readiness:()=>current().readiness(),
 get ledger(){return current();},
};
