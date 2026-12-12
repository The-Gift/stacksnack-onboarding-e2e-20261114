# Onboarding fixture account connection

The onboarding preview uses a small file-backed account model. Its temporary users are authenticated at the actual `/api/profile` and `/api/admin-canary` routes. This fixture uses its own accounts rather than Supabase Auth.

The generated StackSnack middleware runs before the normal route handler. `/api/profile` reads the bearer account and accepts ordinary `displayName` edits; `role` is protected. `/api/admin-canary` first checks the stored role, then adds the adapter's per-run canary for an enrolled privileged account. Headers supplied by a test request do not grant a role.

`src/stacksnack-lifecycle.cjs` connects provision, restore, dispose, inspect and readiness to the same account ledger used by those routes. The ledger writes account profiles, token hashes, original fields and run records atomically under `.runtime/`, outside `public/`. It retains cleanup tombstones for later inspection. Normal authentication checks the resource expiry on every request.

A timer owned by the application sweeps expired accounts independently of the adapter's lease timers. Startup recovery removes unfinished accounts from the previous process without restoring bearer sessions or canaries. `node test-lab-github-fixture/cleanup.cjs` can sweep the ledger in a separate process while the HTTP adapter is stopped.

The existing Render preview has one process and an ephemeral filesystem. Local process recovery can inspect its existing ledger; a new Render instance can reset the whole file-backed account store. An interrupted remote test must still receive a successful cleanup inspection before StackSnack can confirm removal. Do not interpret missing cleanup evidence as a pass.

The normal entry point stays in static-fixture mode unless both `STACKSNACK_SANDBOX_ENABLED=true` and `STACKSNACK_SANDBOX_ORIGIN` match the generated manifest. Add the fresh challenge and dedicated connection key through the preview service's private environment settings. The baseline service keeps its existing code and configuration.

This connection supports the selected `role: member -> admin` test at the two API paths above. Review and implement an additional app-specific connection before choosing another field, path or test kind.
