# cdk/lib

The four CDK stacks. What each holds and why: [ARCHITECTURE.md](../../docs/ARCHITECTURE.md);
developer notes: [../README.md](../README.md).

| File | Stack | Account |
|---|---|---|
| `fip-core-stack.js` | `FipCoreStack`: evidence key, Object Lock evidence bucket, `fip-cases` table, responder topic, `FipEvidenceRole`, retention policy | Evidence |
| `fip-orchestrator-stack.js` | `FipOrchestratorStack`: `FipCase` and `FipAcquisition` state machines, `fip-member-action` Lambda, signing key | Orchestrator |
| `fip-member-stack.js` | `FipMemberStack`: `FipInventoryRole`, optional `FipResponderRole` and its permissions boundary. Account-agnostic; committed as `../synth/FipMemberStack.template.json` | Each member |
| `fip-analysis-stack.js` | `FipAnalysisStack`: isolated VPC, endpoints, examiner workstation, session logging, tools and results buckets | Analysis (optional) |
| `fip-tags.js` | The `application`, `fip:class`, `fip:component` and `fip:environment` tags every stack applies | — |

A change here needs an assertion in [../test/](../test/README.md). A change to the member
stack also needs `npm run synth:member` and the template copied to `../synth/`.
