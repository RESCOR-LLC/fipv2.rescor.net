# FIP architecture

What FIP is made of, how data moves through it, where the trust boundaries are, and what
it depends on. The C4 model in [architecture/](architecture/README.md) (`fip.dsl` is the
source of truth for the diagrams) shows the same structure graphically; this document is
the prose companion.

## In one paragraph

FIP runs **outside** the account under investigation. A responder on a workstation runs
the `fip` CLI, which starts a Step Functions execution in the **orchestrator** account. A
single Lambda, `fip-member-action`, assumes a tightly scoped role in the **member** account
with a per-account external ID, tags and contains the instance, snapshots its volumes and
hashes them, then shares the snapshots to the **evidence** account, where they are copied
and re-encrypted under the evidence key, hashed again, and described in a manifest signed
by a KMS asymmetric key and written to an Object Lock bucket. An optional **analysis**
account gives an examiner an isolated workstation with no route off its VPC.

## Accounts and what each holds

The account boundary is the security boundary.

| Account | Stack | Resources (names are fixed unless shown) |
|---|---|---|
| Orchestrator | `FipOrchestratorStack` | State machines `FipCase` and `FipAcquisition`; Lambda `fip-member-action` (Node.js 24, 1024 MB, 15 min); KMS key `alias/fip-manifest-signing` (ECC NIST P-384, sign/verify); log groups `/aws/lambda/fip-member-action`, `/aws/vendedlogs/states/FipAcquisition`, `/aws/vendedlogs/states/FipCase`; SSM parameters `/fip/member/<account>/external-id` |
| Evidence | `FipCoreStack` | KMS key `alias/fip-evidence` (rotation on); buckets `fip-evidence-<account>-<region>` (Object Lock enabled, versioned) and `fip-evidence-access-logs-<account>-<region>`; DynamoDB table `fip-cases` (point-in-time recovery on); SNS topic `fip-responders`; role `FipEvidenceRole`; SSM `/fip/evidence/retention-policy` |
| Each member | `FipMemberStack` | Roles `FipInventoryRole` (read-only) and, optionally, `FipResponderRole` with a permissions boundary. Created on demand at isolation time: security group `fip-isolation-<vpc>` |
| Analysis (optional) | `FipAnalysisStack` | Isolated VPC with interface endpoints (SSM, SSM messages, EC2 messages, CloudWatch Logs, KMS) and an S3 gateway endpoint; workstation (Amazon Linux 2023, default `m6i.xlarge`, no key pair, no public IP); roles `FipAnalysisWorkstation`, `FipExaminer`, `FipResultsReader`; buckets for session transcripts, tools and results; KMS keys for session logs, the session channel and results; log groups `/fip/analysis/sessions` and `/fip/analysis/vpc-flow-logs` |

Orchestrator and evidence may be one account. The analysis account may belong to a third
party and may differ per case, so nothing in it relies on organization membership.

There is no FIP compute in member accounts. FIP assumes a role and calls AWS APIs from
outside.

## Components

| Component | Where | Does |
|---|---|---|
| `fip` CLI (`cdk/bin/`) | Responder's workstation | Bash and Node.js scripts. Configures, deploys, starts runs, invokes the Lambda for case, release and restore actions, downloads and verifies records |
| `FipCase` state machine | Orchestrator | What a responder starts. Opens the run's row, fans out over targets (up to 4 at once), tolerates a target failing, then summarizes. Timeout 24 h |
| `FipAcquisition` state machine | Orchestrator | One instance in one account, as a nested execution per target, so each target has its own execution history. Timeout 6 h |
| `fip-member-action` Lambda (`cdk/lambda/member-action/`) | Orchestrator | One action per invocation (table in [REFERENCE.md](REFERENCE.md#lambda-actions)). Its credential broker is the only component that crosses an account boundary |
| Case log (`case-log.mjs`) | Inside the Lambda, and reused by the CLI | Builds and verifies the signed, hash-chained `fip.case/1` records of an incident case |
| CDK app (`cdk/bin/fip-app.js`, `cdk/lib/`) | Operator's workstation, CI | Defines the four stacks |

## Data flows

### Isolation (one target)

`FipAcquisition`, in order:

1. **TagTarget**: tags the instance, its volumes and interfaces with `fip:case-id`. Every
   later member permission is conditioned on that tag, so tagging must come first.
2. **ContainInstance**: records the original security groups, moves every interface to
   `fip-isolation-<vpc>` (no ingress or egress rules), and detaches the instance from its
   Auto Scaling group without a replacement ([MANUAL.md §9](MANUAL.md#9-containment-and-auto-scaling)).
3. **StopInstance**, only if requested.
4. **CreateSnapshots** and wait: crash-consistent multi-volume snapshot, tagged at creation.
5. **HashSnapshots**: SHA-256 Merkle digest over the block stream with the EBS direct
   APIs, in ranges (`hashPlan`, `hashRange`, `hashCombine`). Nothing is attached or booted.
6. **ShareToEvidence**: grants the evidence account use of the member's key through EBS
   and shares the snapshots.
7. **CopyToEvidence** and wait: copies into the evidence account, re-encrypted under
   `alias/fip-evidence`.
8. **HashEvidenceCopies**: hashes the retained copies. This hash is the hash of record.
9. **SignAndWriteManifest**: signs the manifest with `alias/fip-manifest-signing` and
   writes it to `cases/<run>/<instance>/manifest.json`, applying Object Lock retention
   in production.

The two hashes are deliberately not compared ([MANUAL.md §7](MANUAL.md#7-reading-a-manifest)).

### Release, restore and case actions

These are reachable only from a human running `fip release`, `fip restore` or `fip case`,
which invoke the Lambda directly. Nothing connects the state machines to release:
evidence must never reach an outside party as a side effect of a run. Each writes a
signed `fip.custody/1` record under `cases/<id>/custody/` or a `fip.case/1` record under
`cases/<case>/log/`.

### Examination

The examiner connects with Session Manager as `FipExaminer`, attaches volumes created
from released evidence read-only, brings tools in through the tools bucket and takes
results out through the results bucket ([MANUAL.md §10](MANUAL.md#10-analysis-access)).

## Trust boundaries

| Boundary | Crossed by | Guarded by |
|---|---|---|
| Responder workstation → orchestrator | The responder's own AWS credentials (`fip-orchestrator` profile) | IAM in the orchestrator account. FIP adds no authentication of its own |
| Orchestrator → member | `fip-member-action` assuming `FipInventoryRole` / `FipResponderRole` | Named orchestrator account, per-member external ID, optional `aws:PrincipalOrgID`, permissions boundary denying `iam:*`, `organizations:*`, `account:*`, `ec2:TerminateInstances`, `ec2:DeleteSnapshot`; mutating actions scoped by `fip:case-id` tags |
| Orchestrator → evidence | `fip-member-action` assuming `FipEvidenceRole` | Role trust names the orchestrator account; evidence key policy names it; role may write manifests but not delete them |
| Member → evidence | Snapshot share and KMS grant | Responder may grant its key only to the evidence account |
| Evidence → analysis | `fip release`, by a human | Tag-scoped grant to a named account; revocable with `--revoke` (volumes already created are not recalled) |
| Analysis VPC → anywhere | Nothing | No Internet gateway, no NAT, no route off the VPC; S3 gateway endpoint limited to the account's own buckets and AWS package and agent buckets |

Details and threats: [SECURITY.md](SECURITY.md).

## Where it runs

- **AWS**, one region per install, in three to four accounts plus each member.
- **The responder's workstation** (macOS or Linux with Bash, Node.js 20+, AWS CLI v2,
  `jq`, `openssl`). Nothing runs as a server outside AWS.
- **CI** (GitHub Actions): unit tests, synth, cdk-nag and secret scanning. CI holds no
  AWS credentials and never deploys.

## Dependencies

**FIP depends on:**

| Dependency | For |
|---|---|
| AWS Step Functions, Lambda, EC2 and EBS direct APIs, KMS, S3 (Object Lock), DynamoDB, SSM Parameter Store, SNS, CloudWatch Logs, STS, IAM, CloudFormation | Everything at run time |
| AWS Systems Manager Session Manager and VPC endpoints | The analysis workstation |
| AWS Organizations | Optional: account discovery and `aws:PrincipalOrgID` conditions |
| AWS CDK v2 (`aws-cdk-lib`, `aws-cdk`), `constructs`, `cdk-nag` | Building and deploying the stacks |
| Node.js, Bash, AWS CLI v2, `jq`, `openssl` | The CLI |
| CloudTrail, in each account | Not deployed by FIP, but the only record of who called what; see [SECURITY.md](SECURITY.md) |

**What depends on FIP:** the responders, examiners and reviewers who use it, any ticketing
system whose ids you record on cases (by convention only; FIP makes no outbound calls to
it), and any StackSet you build from the committed member template. FIP exposes no network
API of its own.
