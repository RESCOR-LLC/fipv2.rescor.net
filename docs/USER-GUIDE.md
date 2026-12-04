# FIP user guide

What each person who touches FIP does, and where the procedure for each task is. The
procedures themselves are in [MANUAL.md](MANUAL.md); this guide tells you which ones are
yours.

| Role | Who | Works in |
|---|---|---|
| [Installer](#installer) | Cloud or platform engineer who owns the AWS accounts | Their workstation, every FIP account |
| [Responder](#responder) | Incident responder running a case | Their workstation, as the orchestrator |
| [Examiner](#examiner) | Forensic analyst, possibly a third party | The analysis account's workstation |
| [Reviewer](#reviewer) | Counsel, auditor, insurer, opposing expert | Any machine with the record files |

## Installer

You install FIP, keep it healthy and remove it.

| Task | Procedure |
|---|---|
| Install from nothing | [INSTALL.md](INSTALL.md) |
| Decide test or production retention | [MANUAL.md §8](MANUAL.md#8-production-retention--a-decision-not-a-default) |
| Add a member account | `fip configure`, then `fip deploy --only members` ([§3.5](MANUAL.md#35-add-a-member-account-later)) |
| Install inventory only, before an engagement | `fip configure --responder No`, then `fip deploy`; switch to `Yes` when the engagement starts |
| Give a member's owner a template to deploy | `cdk/synth/FipMemberStack.template.json` and its parameters ([CONFIGURATION.md](CONFIGURATION.md#3-member-stack-parameters)) |
| Prepare an analysis account | [§10 Deploy](MANUAL.md#deploy), naming examiners with `fip:examinerPrincipalArns` |
| Check the install | `fip doctor`, after installing and on a schedule ([§6.3](MANUAL.md#63-fip-doctor)) |
| Update to a new release | Pull, then `fip deploy` ([OPERATIONS.md](OPERATIONS.md#deploy-and-update)) |
| See everything FIP made, and its cost | `fip cleanup --list` ([§11](MANUAL.md#11-tags-and-finding-what-fip-made)) |
| Tear down or rebuild | [../cdk/RECOVERY.md](../cdk/RECOVERY.md) |
| Give responders and examiners access | Grant roles as described in [SECURITY.md](SECURITY.md#authentication-and-authorization) |

## Responder

You contain hosts and collect evidence during an incident. Everything is in
[MANUAL.md §4](MANUAL.md#4-responding-to-an-incident); the steps, in order:

| Step | Command | Reference |
|---|---|---|
| Open or find the incident's case | `fip case list`, `fip case open --ticket T --comment C` | [§4.2](MANUAL.md#42-open-or-find-the-case) |
| Find the instance | `fip instances --name 'web-*'` | [§4.3](MANUAL.md#43-find-the-instance) |
| Isolate and acquire | `fip isolate --case $CASE $TARGET --dry-run`, then without `--dry-run` | [§4.4](MANUAL.md#44-isolate-it) |
| Check progress | `fip status $CASE` | [§4.5](MANUAL.md#45-check-on-it-later) |
| Collect and verify the evidence | `fip evidence $CASE` | [§4.6](MANUAL.md#46-collect-the-evidence) |
| Give an examiner access | `fip release --case $CASE --to <analysis account>` | [§4.7](MANUAL.md#47-give-an-examiner-access) |
| Reconnect hosts once cleared | `fip restore --case $CASE --dry-run`, then without | [§4.8](MANUAL.md#48-restore-the-instances) |
| Withdraw access and close | `fip release … --revoke`, `fip case close $CASE --comment C` | [§4.9](MANUAL.md#49-close-the-case) |

Things to know before you start:

- **Use a case** when the incident may grow; use a bare `fip isolate` only when you know
  exactly what to contain ([§5.1](MANUAL.md#51-two-ways-to-respond)).
- **Containment takes the host off the network** and detaches it from its Auto Scaling
  group without launching a replacement ([§9](MANUAL.md#9-containment-and-auto-scaling)).
  Plan for the capacity loss.
- **`--stop`** stops the instance after containment. Volatile state is lost either way:
  FIP does not capture memory.
- **`PARTIAL` is not a failure** of the successful targets; rerun only the failed ones
  ([§5.2](MANUAL.md#52-what-a-single-isolation-records)).
- **Comments are permanent and signed.** Keep secrets and unnecessary personal data out
  of them.
- **Never run `fip cleanup --test` in a real incident.**

## Examiner

You analyze evidence in an account with no route to the Internet. Everything is in
[MANUAL.md §10](MANUAL.md#10-analysis-access).

| Task | Reference |
|---|---|
| Connect to the workstation with Session Manager | [§10 Connect](MANUAL.md#connect) |
| Mount released evidence read-only | [§10 Mount evidence read-only](MANUAL.md#mount-evidence-read-only) |
| Bring your tools in | [§10 Bring tools in](MANUAL.md#bring-tools-in) |
| Get results out | [§10 Get results out](MANUAL.md#get-results-out) |
| Verify what you were given | `fip verify manifest.json --public-key fip-signing-key.pem`, with the key file the operator gives you ([§7](MANUAL.md#7-reading-a-manifest)) |

Your session is recorded keystroke by keystroke. Tools that need the Internet at run time
will not work there; bring everything they need.

## Reviewer

You need to know whether a record can be relied on. You need the record files and the
operator's public signing key; you do not need AWS access.

| Question | How |
|---|---|
| Has this file changed since it was signed, and did this FIP install sign it? | `fip verify <file> --public-key fip-signing-key.pem` ([§6.9](MANUAL.md#69-fip-verify)) |
| Without FIP installed | `jq` and `openssl`, as in [§7 Integrity by hand](MANUAL.md#integrity-by-hand); then compare the embedded key with the operator's |
| What happened in this incident, in order | `fip case show <case> --verify`, or read the `fip.case/1` records ([§7 Reading a case log](MANUAL.md#reading-a-case-log)) |
| What the record formats mean | [REFERENCE.md](REFERENCE.md#records) |
| What FIP does not claim | [MANUAL.md §13](MANUAL.md#13-what-fip-does-not-do) |
