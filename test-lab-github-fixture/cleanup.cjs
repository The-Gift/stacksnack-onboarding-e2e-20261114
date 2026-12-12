const path=require('node:path');
const {createLedger}=require('./src/accounts.cjs');
const ledger=createLedger(process.env.STACKSNACK_LAB_STATE_DIR||path.join(__dirname,'.runtime'));
const result=ledger.sweep();
process.stdout.write(JSON.stringify({remainingAccounts:result.accounts})+'\n');
