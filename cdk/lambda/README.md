# cdk/lambda

Lambda code. Each subdirectory is deployed as one function's asset, so keep only code in
them: adding any file there, this README included, changes the asset and redeploys the
function.

| Directory | Function | Does |
|---|---|---|
| `member-action/` | `fip-member-action` (orchestrator account) | Performs one acquisition, case, release or restore action per invocation. `index.mjs` holds the actions and the credential broker; `case-log.mjs` builds and verifies the signed, chained case log and is also used by `bin/fip-case-log.mjs` |

The action table: [REFERENCE.md](../../docs/REFERENCE.md#lambda-actions). Runtime
settings: [CONFIGURATION.md](../../docs/CONFIGURATION.md#4-values-in-aws).
