# Operating FIP

Build, test, deploy, run, monitor, back up, restore and tear down FIP, what fails and how
to recover, and how to maintain the code. Procedures for an incident are in the
[user guide](USER-GUIDE.md); this document is for whoever keeps the install healthy.

## Build and test

There is no build step: the CDK app and the Lambda are plain JavaScript, so nothing can
fail to compile during an incident.

```sh
cd cdk
npm ci
npm test         # node --test test/*.test.js: assertions on the design decisions; no AWS credentials
npm run nag      # cdk-nag; must be clean
```

`npm test` needs no environment. Synth and `npm run nag` go through `bin/fip-app.js`,
which needs account ids; use placeholders, as CI does:

```sh
export FIP_EVIDENCE_ACCOUNT_ID=111111111111 FIP_ORCHESTRATOR_ACCOUNT_ID=222222222222 \
       FIP_ANALYSIS_ACCOUNT_ID=333333333333
```

Setting `FIP_ANALYSIS_ACCOUNT_ID` makes synth include the analysis stack, so nag checks
it too.

### Continuous integration

| Workflow | Runs on | Does |
|---|---|---|
| `.github/workflows/cdk.yml` | PRs touching `cdk/`, and pushes to `main` | `npm ci`, unit tests, `cdk synth`, cdk-nag into a separate output, then fails if `cdk/synth/FipMemberStack.template.json` differs from a clean synth |
| `.github/workflows/secret-scan.yml` | Every PR and pushes to `main` | Gitleaks (fails on any finding) and Kingfisher (reports) over the full history, redacted |

CI holds no AWS credentials and never deploys.

## Deploy and update

| Task | Command |
|---|---|
| First install | [INSTALL.md](INSTALL.md) |
| Update after pulling a new release | `fip deploy` (safe to rerun: bootstrap skipped where present, external IDs reused, unchanged stacks left alone) |
| Preview | `fip deploy --dry-run` |
| One part only | `fip deploy --only core\|orchestrator\|members`, or `--member ID` |
| Add a member account | `fip configure` (add it), then `fip deploy --only members` |
| Analysis account | `npx cdk deploy FipAnalysisStack --profile <analysis profile>`; `fip deploy` does not deploy it ([MANUAL.md §10](MANUAL.md#deploy)) |
| Member accounts you do not control | Hand them `cdk/synth/FipMemberStack.template.json` and the parameters in [CONFIGURATION.md](CONFIGURATION.md#3-member-stack-parameters) |

After any deploy, run `fip doctor`.

## Run

Day to day, an idle install does nothing and costs little: KMS keys, a DynamoDB table
and S3 storage, all billed by use except the two KMS keys **[verify]** current prices for
your region. The analysis stack is the exception: its interface endpoints and workstation
bill hourly while they exist, so deploy it only when needed and remove it after.

Run `fip doctor` on a schedule you choose (for example monthly and before any planned
engagement), so a broken install is found at a time other than incident time.

## Monitor

FIP deploys no alarms. What to watch, and where:

| Signal | Where |
|---|---|
| Run state (`IN_PROGRESS`, `ACQUIRED`, `PARTIAL`, `FAILED`) | `fip status <case or run>`; the `fip-cases` table |
| Execution history per target | Step Functions console, `FipCase` and `FipAcquisition`, orchestrator account (X-Ray tracing is on) |
| Lambda errors and timeouts | `/aws/lambda/fip-member-action` (retained one year) |
| State machine logs | `/aws/vendedlogs/states/FipCase`, `/aws/vendedlogs/states/FipAcquisition` |
| Who did what | CloudTrail in each account (not deployed by FIP) |
| Evidence bucket access | Server access logs in `fip-evidence-access-logs-<account>-<region>` |
| Examiner activity | Session transcripts in the analysis account's session bucket and `/fip/analysis/sessions`; VPC flow logs in `/fip/analysis/vpc-flow-logs` |
| Install health | `fip doctor` |
| What FIP has made, and cost | `fip cleanup --list`; Cost Explorer grouped by the `application` tag once it is activated as a cost allocation tag |

If you want alerts, add CloudWatch alarms on Step Functions `ExecutionsFailed` for both
state machines and on Lambda `Errors` for `fip-member-action`, in your own account
tooling.

## Back up and restore

| Data | Protection in place | Restore |
|---|---|---|
| Evidence snapshots (evidence account) | Copies re-encrypted under your key; FIP's roles cannot delete snapshots | Nothing to restore unless someone deletes them outside FIP. Do not script their deletion |
| Manifests, custody records, case logs (S3) | Versioned bucket; Object Lock retention per object in production | Restore a prior object version. In test mode nothing is locked, so a user with delete rights can remove them |
| `fip-cases` table | Point-in-time recovery enabled; table retained on stack delete | DynamoDB point-in-time restore to a new table, then swap names **[verify]** the procedure against your account's limits |
| Signing key `alias/fip-manifest-signing` | Retained on stack delete. Its private half never leaves KMS | If the key is scheduled for deletion, `aws kms cancel-key-deletion` and re-enable it before the window ends. Once deleted, records stay verifiable with an exported public key (`fip signing-key`), but no new record can carry that key |
| Evidence key `alias/fip-evidence` | Rotation on; retained on stack delete | As above. **Losing it loses every evidence copy**, which is why teardown makes you wait |
| External IDs (SSM, orchestrator) | Reused, never overwritten | If lost, reissue with `fip deploy --only members`, which redeploys each member with the new value |
| `~/.fip/install.env` | None; it is a local file | Rerun `fip configure` |

Export the public signing key with `fip signing-key` and keep it with your case
records, so records can be verified outside AWS for as long as you keep them.

## Tear down and rebuild

[../cdk/RECOVERY.md](../cdk/RECOVERY.md) has the full procedure and what cannot be undone.
In short:

1. Check `/fip/evidence/retention-policy`. Under `COMPLIANCE`, the evidence bucket cannot
   be emptied until retention expires.
2. Withdraw any release, then remove the analysis stack (termination protection off first).
3. `cdk destroy` the orchestrator and core stacks. Evidence-bearing resources are
   `RETAIN`ed and must be removed by hand: the `fip-cases` table, both buckets (every
   version and delete marker), and the two keys (`schedule-key-deletion`, 7 to 30 days).
4. Delete `FipMemberStack` in each member. Isolation groups, `fip:*` tags and evidence
   snapshots stay.
5. `CDKToolkit` bootstrap stacks may be kept for a quick redeploy.

**Rebuilding while keys are pending deletion:** `aws kms cancel-key-deletion --key-id <key id>`,
then `aws kms enable-key --key-id <key id>`, then `fip deploy`, which adopts the keys by
alias. A key coming out of pending deletion has lost its grants; anything relying on a
grant fails with `Client.InvalidKMSKey.InvalidState` until the grant is recreated.
**Rebuilding after deleting buckets:** wait for S3 to release the bucket names (minutes to
an hour) rather than renaming.

## Failure modes and recovery

| Failure | Effect | Recovery |
|---|---|---|
| A target fails mid-run | Run ends `PARTIAL`; other targets' evidence is complete | `fip isolate --case-id <run> <failed targets>` |
| `FipCase` cannot open the row | Run `FAILED` with no target errors | `FipEvidenceRole` must be assumable and `fip-cases` must exist; `fip doctor` |
| Hashing Lambda times out | `HashSnapshots` or `HashEvidenceCopies` fails | Lower `FIP_HASH_RANGE_BLOCKS` ([CONFIGURATION.md](CONFIGURATION.md#4-values-in-aws)) |
| External ID missing or wrong | `AccessDenied` assuming `FipResponderRole`; `NO EXTERNAL ID` from `fip isolate` | `fip deploy --only members` |
| Member KMS key denies the share | `AuthFailure: Not authorized to use key` | Read CloudTrail in the member account; it names the denied action |
| Organization id not recorded | `fip deploy` stops before changing anything | `fip configure --org-id o-…` or `--no-org`, then `fip deploy` |
| CDK credentials in the wrong account | `IncorrectDefaultCredentials` | One profile per account; `fip configure` checks each |
| Two responders move or merge the same case | One is refused; its signed record is followed by a signed `ABORTED` note | Rerun after `fip case show` |
| Orchestrator account unavailable | No new runs, releases or restores. Contained instances stay contained | Restore access to the account. The evidence account holds the record regardless |
| Evidence key deleted | Evidence copies unreadable | None. Never schedule it for deletion while evidence matters |

The full symptom table is [MANUAL.md §12](MANUAL.md#12-troubleshooting).

## Maintaining FIP

### Layout

| Path | Holds |
|---|---|
| `cdk/bin/` | The `fip` dispatcher and one script per subcommand ([README](../cdk/bin/README.md)) |
| `cdk/lib/` | The four stacks and the tagging helper ([README](../cdk/lib/README.md)) |
| `cdk/lambda/member-action/` | The one Lambda ([README](../cdk/lambda/README.md)) |
| `cdk/test/` | `node --test` suites ([README](../cdk/test/README.md)) |
| `cdk/synth/` | The committed member template ([README](../cdk/synth/README.md)) |
| `docs/` | These documents, the manual and the C4 model |

### Rules that keep it correct

- **Every design decision has a test.** A change to a role, key policy or state machine
  comes with an assertion in `cdk/test/`.
- **Regenerate the member template** after any change to `fip-member-stack.js`:
  `npm run synth:member`, then copy `cdk.out/FipMemberStack.template.json` to
  `cdk/synth/`. CI fails if they differ.
- **cdk-nag must stay clean.** A suppression goes in `bin/fip-app.js` with its evidence.
- **No defaults that bind a customer**, such as a retention period, and no refusals of a
  customer's choices other than incoherent configuration and unintended irreversibility
  ([../cdk/README.md](../cdk/README.md)).
- **Never add terminate or snapshot-delete permissions** to any FIP role. The member
  permissions boundary denies them; the tests assert it.
- **Keep the C4 model current**: edit `docs/architecture/fip.dsl` and regenerate the
  diagrams ([architecture/README.md](architecture/README.md#regenerating)).
- **Nothing environment-specific in the repository**: no real account ids, profiles or
  hostnames. Use placeholders such as `111111111111`.

### Release

Releases are git tags (`v2.0.0` is the current one) on `main`. Changes land by pull
request with CI green. `fip version` reports the `version` field of `cdk/package.json`
and the commit; the commit is what identifies a release, because that field has not
tracked the tag. To ship a release: merge to `main`, confirm CI is green on the merge
commit, tag it, and tell operators to pull and run `fip deploy`.
