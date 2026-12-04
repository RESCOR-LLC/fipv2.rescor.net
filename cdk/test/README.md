# cdk/test

`node --test` suites, run by `npm test` from `cdk/` and by CI. They need no AWS
credentials and no account ids. They assert design decisions (what a role may and may not
do, what is retained, what is refused), not CDK's own behavior.

| File | Covers |
|---|---|
| `fip-core-stack.test.js` | Evidence key, bucket, Object Lock, retention policy, evidence role |
| `fip-orchestrator-stack.test.js` | State machines, Lambda permissions, signing key |
| `fip-member-stack.test.js` | Member roles, permissions boundary, read-only inventory, tag scoping |
| `fip-analysis-stack.test.js` | Analysis isolation: no route off the VPC, endpoints, examiner access |
| `case-log.test.js` | Case log chain, row updates and run summary |
| `case-move.test.js` | Move and merge transactions |
| `case-close.test.js` | Release state and the close guard |
| `case-resolve.test.js` | Naming a case from the shell (`bin/fip-case-lib.sh`) |
