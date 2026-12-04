# Installing FIP

From nothing to an install you have proven works. Each step names the line that tells you
it worked. The manual has the detail behind each step ([MANUAL.md §2–§3](MANUAL.md#2-before-you-install));
to do the same work with `aws` and `cdk` commands instead of `fip`, use
[Appendix A](MANUAL.md#appendix-a-setup-with-shell-commands).

## 1. Decide the accounts

FIP has three account roles. They may be three accounts or fewer.

| Role | Holds | Required |
|---|---|---|
| Orchestrator | The two state machines, the `fip-member-action` Lambda, the manifest signing key | Yes. May be the same account as Evidence |
| Evidence | Forensic KMS key, Object Lock evidence bucket, `fip-cases` table | Yes |
| Member | The instances FIP may isolate. Receives two IAM roles | One or more |
| Analysis | An isolated examiner workstation | No. May belong to a third party |

Separate orchestrator and evidence accounts are recommended. AWS Organizations is optional:
with one, FIP adds `aws:PrincipalOrgID` conditions as defense in depth. If you run Control
Tower, create accounts through Account Factory ([MANUAL.md §2](MANUAL.md#control-tower)).

FIP is single-region. Install it once per region you want covered.

## 2. Prepare the workstation

| Tool | Version | Check |
|---|---|---|
| Node.js and npm | 20 or later (CI uses 22) | `node --version` |
| AWS CLI | v2 | `aws --version` |
| `jq`, `openssl`, `git` | any current | `jq --version` |

You need credentials (the "source profile", `default` unless you say otherwise) that can
assume an administrative role in every FIP account. `fip configure` asks for that role's
name; the default is `AWSControlTowerExecution`, and accounts created by AWS Organizations
usually have `OrganizationAccountAccessRole`.

## 3. Get the code and configure

```sh
git clone <this repository> fip
cd fip/cdk
npm ci
./bin/fip configure
```

Answer each question; Enter accepts the default shown. Say yes when it offers to put `fip`
on your PATH. It changes nothing in AWS and saves to `~/.fip/install.env`
(every setting: [CONFIGURATION.md](CONFIGURATION.md)).

**Worked when** it prints `All profiles check out.`

## 4. Choose test or production

Test is the default and locks nothing. For production you must choose a retention period;
FIP has no default. Read [MANUAL.md §8](MANUAL.md#8-production-retention--a-decision-not-a-default)
first, because `COMPLIANCE` mode cannot be undone by anyone.

```sh
fip configure --production --retention-days 365 --retention-mode GOVERNANCE
```

## 5. Deploy

```sh
fip deploy --dry-run     # prints every command; changes nothing
fip deploy               # answer y when CDK asks to change IAM permissions
```

It runs a pre-flight, bootstraps CDK in the evidence and orchestrator accounts where
needed, deploys `FipCoreStack`, then `FipOrchestratorStack`, then issues an external ID and
deploys `FipMemberStack` in each member account, checking each step
([MANUAL.md §6.2](MANUAL.md#62-fip-deploy)).

**Worked when** it ends `FIP is deployed and every check passed.`

Member accounts you cannot deploy to yourself can take the committed template
`cdk/synth/FipMemberStack.template.json` with plain CloudFormation or a StackSet
([Appendix A.5](MANUAL.md#a5-deploy-the-member-stack)).

## 6. Verify

```sh
fip doctor
fip doctor --member 444444444444     # once per member account
```

**Worked when** every line reads `ok`.

## 7. Prove it end to end (test installs only)

On a test install, run one isolation against a throwaway instance and remove it again:

```sh
TARGET=$(fip test-instance --quiet)
fip isolate $TARGET --watch          # ends ACQUIRED
fip evidence <run id printed above>  # every record verifies
fip cleanup --test --dry-run
fip cleanup --test
```

**Worked when** the run ends `ACQUIRED`, `fip evidence` verifies every record, and
`fip cleanup --list` afterwards shows only `infrastructure` resources. Never run
`fip cleanup --test` on a production install; it deletes test evidence by design.

## 8. Optional: the analysis account

Deployed separately and only when you have something to analyze, because its endpoints
and workstation bill while they exist. See [MANUAL.md §10](MANUAL.md#10-analysis-access).

## If something fails

Run `fip doctor`, then see [MANUAL.md §12](MANUAL.md#12-troubleshooting) and
[OPERATIONS.md, failure modes](OPERATIONS.md#failure-modes-and-recovery).
