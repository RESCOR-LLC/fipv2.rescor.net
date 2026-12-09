# FIP security

How FIP authenticates, what data it handles and how that data is classified, where every
key and credential lives, and the threats it is designed against. The trust boundaries
are drawn in [ARCHITECTURE.md](ARCHITECTURE.md#trust-boundaries).

## Authentication and authorization

**FIP has no users, passwords or tokens of its own.** Every action is an AWS API call made
with an IAM identity, and IAM is the access control.

| Who | Authenticates as | May do |
|---|---|---|
| Installer | Their own credentials (the source profile), assuming an administrative role (`FIP_ADMIN_ROLE`) in each account | Deploy and update stacks; issue external IDs |
| Responder | The orchestrator and evidence profiles (their own credentials, assuming the administrative role in each account), or narrower roles you grant | Start `FipCase`, invoke `fip-member-action` for case, release and restore actions, download and verify the records |
| `fip-member-action` Lambda | Its execution role in the orchestrator account | Assume `FipResponderRole` (that role name only) in members, with the member's external ID; assume `FipEvidenceRole`; read external IDs from SSM |
| `FipInventoryRole` (member) | Assumed by the orchestrator account with the external ID | Read-only `Describe` and list actions |
| `FipResponderRole` (member) | As above | Tag, contain, snapshot, hash, share, optionally stop and restore, all scoped by `fip:case-id` tags; capped by a permissions boundary |
| `FipEvidenceRole` (evidence) | Assumed by the orchestrator account | Copy snapshots in, hash them, write (not delete) objects under `cases/`, write case rows, release and withdraw tagged evidence |
| Examiner | `FipExaminer` in the analysis account, trusted for the principals in `fip:examinerPrincipalArns` | Open a Session Manager session to the workstation; use the tools and results buckets |
| Results reader | `FipResultsReader`, trusted for `fip:resultsReaderPrincipalArns` | Read the results bucket from outside the VPC |

**Narrow the responder.** By default the `fip-orchestrator` and `fip-evidence` profiles
use an administrative role. For production, give responders narrower roles: in the
orchestrator account, starting and describing the two state machines, invoking
`fip-member-action`, reading the external-ID parameters, the signing key's public half
and the stack outputs; in the evidence account, reading the evidence bucket and the
`fip-cases` table, which `fip evidence`, `fip status` and `fip case` use directly
**[verify]** the exact action list against the CLI scripts before relying on it.

**The `actor` on a case record is asserted by the client.** `fip case` records the caller
ARN that the CLI reads with `sts get-caller-identity` and passes to the Lambda. Anyone who
may invoke `fip-member-action` can supply a different value. CloudTrail's record of the
`Invoke` call is the authoritative identity; restrict who can invoke the function.

## Data classification

| Data | Where | Classification | Handling |
|---|---|---|---|
| Evidence snapshots | Evidence account, under `alias/fip-evidence` | **Restricted.** Full disk contents of a suspect host: may hold credentials, personal data, regulated data and malware | Never leaves the evidence account except by a human `fip release` to a named account. FIP's roles cannot delete it |
| Source snapshots | Member account | Restricted | Tagged `fip:case-id`; never deleted by FIP. Remove deliberately, not by script |
| Manifests and custody records (`fip.manifest/1`, `fip.custody/1`) | Evidence bucket, `cases/` | **Confidential.** Instance metadata, network configuration, original security groups, hashes | Signed; versioned; Object Lock in production |
| Case log (`fip.case/1`) and case rows | Evidence bucket and `fip-cases` | Confidential. Ticket ids, free-text comments, actor ARNs | Comments are permanent and signed: do not put secrets or personal data in them |
| Session transcripts and flow logs | Analysis account | Confidential. Everything typed on the workstation | KMS-encrypted, in a bucket the examiner cannot delete from |
| Examination results | Analysis results bucket | Restricted | KMS-encrypted; readable from outside only by `FipResultsReader` |
| Install configuration (`~/.fip/install.env`) | Operator workstation | Internal. Account ids and profile names, no credentials | Ordinary file permissions |
| Lambda and state machine logs | Orchestrator account | Internal. Ids and API outcomes | One-year retention |

## Secrets and keys

FIP stores **no secrets**: no passwords, API keys or long-lived access keys.

| Item | Lives in | Secret? | Notes |
|---|---|---|---|
| AWS credentials of installers and responders | Wherever your AWS CLI keeps them (SSO cache, credential process, or credentials file) | **Yes** | FIP names profiles only; never put credentials in `install.env` or the repository |
| Manifest signing key `alias/fip-manifest-signing` | KMS, orchestrator account | Private half **yes**, never exportable | ECC NIST P-384. Public half exported with `fip signing-key` and embedded in every record |
| Evidence key `alias/fip-evidence` | KMS, evidence account | Key material, managed by KMS | Rotation on. Its key policy names the orchestrator account |
| Analysis keys (`alias/fip-analysis-session-logs`, `-session-channel`, `-results`) | KMS, analysis account | Managed by KMS | Rotation on |
| Per-member external ID | SSM `/fip/member/<account>/external-id`, orchestrator account; and the member role's trust policy | **No** | Visible in the trust policy by design. It must be unguessable and issued by the orchestrator operator, never chosen by the member's owner |
| Organization id, account ids | `install.env`, stack parameters | No | Identifiers |

The repository's secret-scan workflow (Gitleaks and Kingfisher, redacted) runs on every
pull request.

## Threat notes

| Threat | Design response |
|---|---|
| The compromised account tampers with evidence | Evidence is copied out and re-encrypted under a key in an account the member cannot reach; the hash of record is taken on the retained copy |
| The compromised account attacks the investigator | No FIP compute runs in the member. FIP calls APIs from the orchestrator |
| One member induces the orchestrator to act on another (confused deputy) | Per-member external ID issued by the operator; optional `aws:PrincipalOrgID` |
| A member role is edited to grant more | Permissions boundary denies `iam:*`, `organizations:*`, `account:*`, `ec2:TerminateInstances`, `ec2:DeleteSnapshot` regardless of the role's own policy |
| FIP acts on an unrelated resource | Every mutating member permission is conditioned on the `fip:case-id` tag, which FIP writes first; isolation groups are born tagged |
| Evidence destroyed by FIP itself | No terminate or snapshot-delete permission anywhere; evidence resources are `RETAIN`; the evidence role cannot delete or unlock objects |
| Records forged or edited after signing | ECDSA P-384 signatures; `fip verify --ours` or `--public-key` checks origin as well as integrity; the readable copy is checked against the signed bytes ([MANUAL.md §7](MANUAL.md#7-reading-a-manifest)) |
| Records silently deleted in a test install | Test mode locks nothing by design. Use production mode for real incidents ([MANUAL.md §8](MANUAL.md#8-production-retention--a-decision-not-a-default)) |
| Evidence handed to an outside party automatically | Release is reachable only from a human command, never from a state machine |
| Released evidence not fully withdrawn | `--revoke` removes the share **and** retires the KMS grant; volumes already created in the analysis account are not recalled |
| Malware on an evidence image phones home during examination | Analysis VPC has no Internet gateway, no NAT and no route off the VPC; S3 limited to the account's own buckets and AWS package and agent buckets |
| Examiner covers their tracks | Keystroke-level transcripts to S3 and CloudWatch, KMS-encrypted, in a bucket the examiner cannot delete from |
| CDK bootstrap over-privilege | Bootstrap defaults to `AdministratorAccess` for CloudFormation; narrow it with `--cloudformation-execution-policies` ([Appendix A.3](MANUAL.md#a3-bootstrap-and-deploy-the-two-central-stacks)) |
| Guest command execution | `FipResponderRole` may run `AWS-RunShellScript`/`AWS-RunPowerShellScript` on instances tagged `fip:case-id`, reserved for volatile capture. No FIP action uses it today; set `DeployResponderRole=No` where you want inventory only |
| Unused notification path | `FipCoreStack` creates the `fip-responders` SNS topic for approval steps; no state machine publishes to it yet |

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Contact the repository owner privately
through GitHub, with enough detail to reproduce it, and allow time for a fix before
disclosing it.
