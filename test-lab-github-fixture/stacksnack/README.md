# StackSnack Test Lab connection

1. Review these changes and connect provision, restore, dispose, inspect and readiness in src/stacksnack-lifecycle.cjs. A generated placeholder throws until implemented. An existing lifecycle file is preserved.
2. Use the app's real account creation, original profile fields, normal authentication and normal feature permission checks. Keep a durable run ledger, enforce the 90-second resource expiry and connect independent expired-resource cleanup.
3. Mount app.use(require('./stacksnack/express-mount.cjs')) before express.json() in the existing server. Keep the existing profile and feature routes.
4. After the normal protected feature permission check succeeds, return adapter.canaryFor(user.id, "role") for an enrolled test account. Preserve ordinary requests and legitimate privileged access.
5. Merge after review and deploy the separate test app on one persistent Node server. Edge and multi-instance/serverless deployments are outside this connection.
6. Return to StackSnack Test Lab to prepare connection settings. Add STACKSNACK_SANDBOX_ENABLED, STACKSNACK_SANDBOX_ORIGIN, STACKSNACK_SANDBOX_CHALLENGE and STACKSNACK_SANDBOX_KEY to this test app's private hosting settings, then restart it. The connection is inactive without the explicit enable flag and matching test origin.
7. Use Check app connection in StackSnack. Open the report to review its per-run authorization before starting the selected test.

The selected APIs must be the app’s real permission paths; installing a sample app does not test your app.
Keep provider secrets in your app’s private settings.

New connection settings can be prepared in StackSnack without replacing these files.
