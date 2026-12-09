# FIP reference

Look-up material: commands, exit codes, identifiers, record formats, storage layout,
resource names and errors. Settings are in [CONFIGURATION.md](CONFIGURATION.md).

## Commands

One executable, `fip` (`cdk/bin/fip`), with one script per subcommand. Every subcommand
takes `--help` and `--region R`. The full reference, with every option and what success
looks like, is [MANUAL.md §6](MANUAL.md#6-command-reference).

| Command | Script | Runs as | Reference |
|---|---|---|---|
| `fip configure` | `fip-configure.sh` | Your source profile; changes nothing in AWS | [§6.1](MANUAL.md#61-fip-configure) |
| `fip deploy` | `fip-deploy.sh` | The `fip-*` profiles | [§6.2](MANUAL.md#62-fip-deploy) |
| `fip doctor` | `fip-doctor.sh` | Orchestrator; read-only | [§6.3](MANUAL.md#63-fip-doctor) |
| `fip instances` | `fip-instances.sh` | Orchestrator, through `FipInventoryRole` | [§6.4](MANUAL.md#64-fip-instances) |
| `fip test-instance` | `fip-test-instance.sh` | Member profile | [§6.5](MANUAL.md#65-fip-test-instance) |
| `fip isolate` | `fip-isolate.sh` | Orchestrator | [§6.6](MANUAL.md#66-fip-isolate) |
| `fip status` | `fip-status.sh` | Orchestrator | [§6.7](MANUAL.md#67-fip-status) |
| `fip evidence` | `fip-evidence.sh` | Evidence profile (downloads), orchestrator profile (signing key) | [§6.8](MANUAL.md#68-fip-evidence) |
| `fip verify` | `fip-verify.sh` | Local; `--ours` reads the key from KMS | [§6.9](MANUAL.md#69-fip-verify) |
| `fip signing-key` | `fip-signing-key.sh` | Orchestrator | [§6.10](MANUAL.md#610-fip-signing-key) |
| `fip release` | `fip-release.sh` | Orchestrator | [§6.11](MANUAL.md#611-fip-release) |
| `fip restore` | `fip-restore.sh` | Orchestrator | [§6.12](MANUAL.md#612-fip-restore) |
| `fip cleanup` | `fip-cleanup.sh` | Your own profiles, not FIP's roles | [§6.13](MANUAL.md#613-fip-cleanup) |
| `fip version` | built in | Local | [§6.14](MANUAL.md#614-fip-version) |
| `fip case` | `fip-case.sh`, `fip-case-lib.sh`, `fip-case-log.mjs` | Orchestrator and evidence | [§6.15](MANUAL.md#615-fip-case) |
| `fip accounts` | built in | Local | Prints how to `source bin/discover-accounts.sh` and the account ids set in the shell |

### Exit codes

| Code | Means |
|---|---|
| `0` | Success, or every check passed |
| `1` | The operation or a check failed (the message says which) |
| `2` | Usage error: unknown command or option, or a required argument missing |

## Identifiers

| Thing | Format | Example |
|---|---|---|
| Isolation run | `fip-<UTC yyyymmddThhmmssZ>-<6 hex>` | `fip-20261104T040328Z-62b079` |
| Incident case | `case-<UTC yyyymmddThhmmssZ>-<6 hex>` | `case-20261105T101500Z-3f9a1c` |
| Target | `<account>:<instance id>` | `444444444444:i-0123456789abcdef0` |
| Case member | `<run id>/<instance id>` | `fip-20261104T040328Z-62b079/i-0123456789abcdef0` |

## Records

Every record is a JSON envelope: the document under one key, and a `signature` object.

| `signature` field | Holds |
|---|---|
| `algorithm` | `ECDSA_SHA_384` |
| `keyId` | The KMS key ARN. A label only: outside the signed bytes, never relied on |
| `value` | Base64 DER signature |
| `publicKeyDer` | Base64 DER public key of the signer |
| `signedPayloadBase64` | The exact bytes signed. Verify against these, not a re-serialization |
| `signedPayloadSha256` | Hex SHA-256 of those bytes |
| `verify` | The `jq` and `openssl` commands to check integrity by hand |

| Schema | Written for | Key fields |
|---|---|---|
| `fip.manifest/1` | Each acquired target | `caseId` (the run id), `createdAt`, `executionArn`, `source` (account, instance, type, IP, volumes, interfaces as found), `containment` (isolation group, VPC, **original security groups**, Auto Scaling detail), `acquisition.sourceSnapshots`, `evidence[]` (hash of record: snapshot, `sha256`, `blocks`, `bytes`), `sourceAttestation[]` (member-side hash; never compare with `evidence`), `copies` |
| `fip.custody/1` | Each release, revoke and restore | `event` (`RELEASED_TO_ANALYSIS`, `REVOKED_FROM_ANALYSIS`, `RESTORED_NETWORK`), `at`, `actor`, accounts, snapshots, KMS grant ids, `note` |
| `fip.case/1` | Each event of an incident case | `caseId`, `seq` (from 1), `event`, `at`, `actor`, `prev` (`seq`, `key`, `sha256` of the previous record: the chain), plus event data |

Case events: `OPENED` (always and only `seq` 1), `TICKET_ADDED`, `COMMENT`,
`MEMBER_ATTACHED`, `MEMBER_MOVED`, `MERGED`, `ABORTED` (withdraws an earlier record that
did not take effect), `RELEASED`, `REVOKED`, `CLOSED`, `REOPENED`.

The digest in `evidence[].sha256` is a Merkle root over block-range digests, not a
`sha256sum` of a disk image; the manifest carries what a third party needs to recompute
it. Reading and verifying records: [MANUAL.md §7](MANUAL.md#7-reading-a-manifest).

## Storage layout

Evidence bucket `fip-evidence-<evidence account>-<region>`:

| Key | Holds |
|---|---|
| `cases/<run id>/<instance id>/manifest.json` | One signed manifest per target |
| `cases/<run or case id>/custody/<timestamp>-release.json`, `-revoke.json`, `-restore-<instance id>.json` | Custody records |
| `cases/<case id>/log/<seq, 6 digits>.json` | Case log records |

`fip-cases` table (DynamoDB, partition key `caseId`): one row per run and per incident
case, with state, targets, failures, members, tickets and release history. For an incident
case the signed log is authoritative, and a row that lags its log is brought up to date
from it.

## Tags

See [MANUAL.md §11](MANUAL.md#11-tags-and-finding-what-fip-made). In short:
`application=fipv2`, `fip:class` (`infrastructure`, `evidence`, `test`), `fip:component`,
`fip:environment`, `fip:case-id` (the run, on everything a run touched, including your
instance) and `fip:case` (the incident case, on snapshots and copies).

## Lambda actions

`fip-member-action` takes `{ action, caseId, accountId, … }` and runs one action.

| Action | Credentials | Called by |
|---|---|---|
| `tag`, `contain`, `stop`, `snapshot`, `status`, `hash`, `hashPlan`, `hashRange`, `share` | Member (`FipResponderRole`) | `FipAcquisition` |
| `hashCombine` | None | `FipAcquisition` |
| `copy`, `copyStatus`, `hashCopy`, `copyHashPlan`, `copyHashRange`, `manifest` | Evidence (`FipEvidenceRole`) | `FipAcquisition` |
| `caseOpen`, `caseSummary` | Evidence | `FipCase` |
| `case` | Evidence | `fip case` only |
| `release` | Evidence | `fip release` only |
| `restore` | Member; case id read from the instance's own tag | `fip restore` only |

Errors it raises before acting: `unknown action`, `caseId is required`,
`accountId is required for action …`, `instanceId is required for action …`.

## Stack outputs

| Stack | Outputs |
|---|---|
| `FipCoreStack` | `EvidenceRoleArn`, `EvidenceBucketName`, `EvidenceKeyArn`, `CaseTableName`, `ResponderTopicArn`, `RetentionPolicy` |
| `FipOrchestratorStack` | `CaseStateMachineArn`, `StateMachineArn`, `MemberActionFunction`, `ManifestSigningKeyArn` |
| `FipMemberStack` | `InventoryRoleArn`, `ResponderRoleArn` (when deployed) |
| `FipAnalysisStack` | `ToolsBucket`, `ResultsBucket`, `ResultsReaderRoleArn`, `WorkstationInstanceId`, `SessionDocumentName`, `SessionLogBucket`, `ExaminerRoleArn`, `AnalysisVpcId`, `EvidenceAccountId` |

## Errors and states

Run states (`IN_PROGRESS`, `ACQUIRED`, `PARTIAL`, `FAILED`): [MANUAL.md §5.2](MANUAL.md#52-what-a-single-isolation-records).
State machine errors raised by FIP: `FipSnapshotError` (a snapshot entered the error
state) and an evidence-copy failure; AWS errors and their causes:
[MANUAL.md §12](MANUAL.md#12-troubleshooting).
