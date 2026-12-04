# FIP configuration

Every setting FIP reads, where it comes from, its default, and whether it is secret.
**No FIP setting is a secret.** Account ids, the organization id and the per-member
external IDs are identifiers, not credentials (see [SECURITY.md](SECURITY.md#secrets-and-keys)).
Your AWS credentials are the only secret material involved, and FIP never stores them:
it names AWS CLI profiles, and the credentials stay wherever your AWS CLI keeps them.

Settings live in four places:

1. **The install file**, `~/.fip/install.env`, written by `fip configure` and read by
   every `fip` command.
2. **CDK context**, which `fip deploy` passes from the install file, or which you pass
   with `--context` when running `cdk` yourself.
3. **CloudFormation parameters** on the member stack, which `fip deploy` fills in.
4. **Values in AWS** that FIP writes and reads at run time (SSM parameters and Lambda
   environment variables).

## 1. The install file: `~/.fip/install.env`

A shell file of `export NAME=value` lines. Rerun `fip configure` to change it; the saved
values are offered as defaults. `fip configure --show` prints it. Appendix A.1 of the
manual writes the same file by hand.

| Variable | Set by | Default | Meaning |
|---|---|---|---|
| `AWS_REGION` | `--region` | `us-east-1` | The one region this install covers |
| `FIP_ORCHESTRATOR_ACCOUNT_ID` | `--orchestrator` | none, required | Orchestrator account |
| `FIP_EVIDENCE_ACCOUNT_ID` | `--evidence` | none, required | Evidence account. May equal the orchestrator |
| `FIP_MEMBERS` | `--member ID[=PROFILE]`, repeatable | none, at least one | Space-separated member accounts, each optionally `ID=PROFILE` |
| `FIP_MEMBER_ACCOUNT_ID`, `FIP_MEMBER_PROFILE` | derived | first member | The first member and its profile, kept for single-member scripts |
| `FIP_ORG_ID` | `--org-id` / `--no-org` | looked up in AWS Organizations | `o-…`, or `none`. `fip deploy` stops until one of the two is recorded |
| `FIP_ANALYSIS_ACCOUNT_ID` | `--analysis` / `--no-analysis` | empty | Default analysis account for `fip release`; also the switch that makes the CDK app synthesize `FipAnalysisStack` |
| `FIP_ADMIN_ROLE` | `--admin-role` | `AWSControlTowerExecution` | Role the `fip-*` profiles assume in each account |
| `FIP_SOURCE_PROFILE` | `--source-profile` | `default` | Profile whose credentials the `fip-*` profiles start from |
| `FIP_ORCHESTRATOR_PROFILE` | `--orchestrator-profile` or created | `fip-orchestrator` | Profile for the orchestrator account. The responder commands run as this profile |
| `FIP_EVIDENCE_PROFILE` | `--evidence-profile` or created | `fip-evidence` | Profile for the evidence account |
| `FIP_ANALYSIS_PROFILE` | created with `--analysis` | `fip-analysis` | Profile for the analysis account, where it is reachable |
| `FIP_DEPLOY_RESPONDER` | `--responder Yes\|No` | `Yes` | `No` deploys only the read-only inventory role in members |
| `FIP_ALLOW_RESTORE` | `--allow-restore Yes\|No` | `Yes` | Whether members permit `fip restore` to reattach original security groups |
| `FIP_PRODUCTION_MODE` | `--test` / `--production` | `false` | Production locks every signed record under Object Lock |
| `FIP_RETENTION_MODE` | `--retention-mode` | `GOVERNANCE` | Production only. `GOVERNANCE` or `COMPLIANCE` |
| `FIP_RETENTION_DAYS` | `--retention-days` | none | Production only, and required there. No default by design ([MANUAL.md §8](MANUAL.md#8-production-retention--a-decision-not-a-default)) |
| `FIP_TAGS` | `--tag KEY=VALUE`, repeatable / `--no-tags` | empty | Your own tags for the stacks. Keys `application`, `aws:*` and `fip:*` are reserved |
| `FIP_CDK_DIR` | derived | the checkout's `cdk/` | Where `fip` finds the CDK app |

Profiles `fip configure` creates are ordinary AWS CLI profiles (`role_arn` plus
`source_profile`) in your AWS CLI config. It never replaces an existing profile without
asking, unless you pass `--overwrite-profiles`.

### Environment variables read by `fip` at run time

| Variable | Default | Meaning |
|---|---|---|
| `FIP_CONFIG` | `~/.fip/install.env` | Use a different install file, for example to keep two installs apart |
| `AWS_PROFILE`, `AWS_ACCESS_KEY_ID` | unset | If set, they win over the saved orchestrator profile for `isolate`, `release`, `status`, `restore`, `verify`, `signing-key` and `doctor` |
| `AWS_REGION` | from the install file | If set, wins over the saved region |
| `FIP_ORCHESTRATOR_ACCOUNT_NAME`, `FIP_EVIDENCE_ACCOUNT_NAME`, `FIP_ANALYSIS_ACCOUNT_NAME` | `FIP Orchestrator`, `FIP Evidence`, `FIP Analysis` | Account names `bin/discover-accounts.sh` looks up in AWS Organizations, for the manual path |

## 2. CDK context

Defaults are in `cdk/cdk.json`. `fip deploy` passes the values from the install file.

| Key | Default | Used by | Meaning |
|---|---|---|---|
| `fip:orgId` | `null` | all stacks | Adds `aws:PrincipalOrgID` conditions. Absent is supported |
| `fip:productionMode` | `false` | core, orchestrator | Test or production |
| `fip:retentionMode` | `GOVERNANCE` | core, orchestrator | Production only |
| `fip:retentionDays` | `null` | core, orchestrator | Production only; synth fails if production is on without a positive integer |
| `fip:analysisInstanceType` | `m6i.xlarge` | analysis | Examiner workstation type |
| `fip:examinerPrincipalArns` | empty | analysis | Comma-separated ARNs allowed to open a session. Empty means only the analysis account itself is trusted |
| `fip:resultsReaderPrincipalArns` | empty | analysis | Comma-separated ARNs allowed to read the results bucket from outside the VPC |
| `fip:nag` | unset | all | `true` runs cdk-nag (CI and `npm run nag`) |

The CDK app also reads `FIP_EVIDENCE_ACCOUNT_ID`, `FIP_ORCHESTRATOR_ACCOUNT_ID`,
`FIP_ANALYSIS_ACCOUNT_ID` and `AWS_REGION` from the environment. Synth fails with a
message if `FIP_EVIDENCE_ACCOUNT_ID` is missing.

## 3. Member stack parameters

`FipMemberStack` is account-agnostic, so the committed template
(`cdk/synth/FipMemberStack.template.json`) serves every install. `fip deploy` supplies
these; supply them yourself for a hand or StackSet deployment.

| Parameter | Default | Constraint | Meaning |
|---|---|---|---|
| `OrchestratorAccountId` | none | 12 digits | The only account that may assume the FIP roles |
| `EvidenceAccountId` | none | 12 digits | The only account the responder may grant the member's key to |
| `ExternalId` | none | 16–1224 of `A-Za-z0-9+=,.@:/-` | Issued by the orchestrator operator, one per member. Not a secret, but must be unguessable and not chosen by the member's owner |
| `OrganizationId` | none | `o-…` or `none` | Required on every assume as `aws:PrincipalOrgID`, unless `none` |
| `DeployResponderRole` | `Yes` | `Yes` / `No` | Deploy the mutating `FipResponderRole` |
| `AllowRestore` | `Yes` | `Yes` / `No` | Allow the responder to reattach original security groups |

## 4. Values in AWS

| Where | Name | Written by | Read by | Meaning |
|---|---|---|---|---|
| SSM, orchestrator account | `/fip/member/<account>/external-id` | `fip deploy` (once; reused on rerun) | `fip-member-action`, `fip isolate`, `fip doctor` | The member's external ID |
| SSM, evidence account | `/fip/evidence/retention-policy` | `FipCoreStack` | operators, `cdk/RECOVERY.md` step 0 | JSON `{productionMode, mode, days}`; `mode: NONE` in test |
| Lambda env, `fip-member-action` | `FIP_EVIDENCE_ACCOUNT_ID`, `FIP_EVIDENCE_BUCKET`, `FIP_CASE_TABLE`, `FIP_SIGNING_KEY_ALIAS`, `FIP_EVIDENCE_KEY_ALIAS` | `FipOrchestratorStack` | the Lambda | Where evidence, the case table and the keys are |
| Lambda env | `FIP_ENVIRONMENT`, `FIP_RETENTION_MODE`, `FIP_RETENTION_DAYS` | `FipOrchestratorStack` | the Lambda | How evidence is labeled (`fip:class`) and locked at write time |
| Lambda env | `FIP_ANALYSIS_ACCOUNT_ID` | `FipOrchestratorStack`, if configured | the Lambda | Default release target; a release can also name one |
| Lambda env | `FIP_HASH_RANGE_BLOCKS` | not set by the stack | the Lambda | Blocks hashed per invocation. Default 4000 (about 2 GiB). Lower it if hashing times out; the stack does not expose it, so setting it means editing the function's environment by hand **[verify]** that a later `fip deploy` resets it |

Changing a setting: rerun `fip configure`, then `fip deploy`. A change to member
parameters needs `fip deploy --only members`. Changing retention from test to production
affects records written after the change only; records already written keep the
retention they were written with.
