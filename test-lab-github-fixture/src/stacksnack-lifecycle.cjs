// Implement these hooks using this test app's real accounts and durable run ledger.
// Read stacksnack/README.md before enabling the connection.
const incomplete=async()=>{throw Error('The app account lifecycle is not connected yet.');};
module.exports={provision:incomplete,restore:incomplete,dispose:incomplete,inspect:incomplete,readiness:incomplete};
