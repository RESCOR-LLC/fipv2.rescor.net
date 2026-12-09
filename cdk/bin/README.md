# cdk/bin

The `fip` command and the CDK app entry point. Users run `fip <command>`; the dispatcher,
`fip`, runs the matching script. Each script's header comment explains its decisions.
Command options: [manual §6](../../docs/MANUAL.md#6-command-reference); summary table:
[REFERENCE.md](../../docs/REFERENCE.md#commands).

| File | Does |
|---|---|
| `fip` | Dispatcher. Picks the saved orchestrator profile for responder commands; `fip version`, `fip accounts` |
| `fip-configure.sh` | Collect, check and save the install configuration to `~/.fip/install.env` |
| `fip-deploy.sh` | Install or update the core, orchestrator and member stacks, checking each |
| `fip-doctor.sh` | Read-only health check of an install |
| `fip-instances.sh` | List instances in member accounts as targets |
| `fip-test-instance.sh` | Launch a throwaway test instance |
| `fip-isolate.sh` | Start an isolation run (`FipCase`) |
| `fip-status.sh` | Where a case or run stands |
| `fip-evidence.sh` | Download a case's or run's signed records and verify them |
| `fip-verify.sh` | Verify one manifest or custody record |
| `fip-signing-key.sh` | Export the manifest signing public key |
| `fip-release.sh` | Release evidence to an analysis account, or revoke it |
| `fip-restore.sh` | Put contained instances back on their original security groups |
| `fip-cleanup.sh` | List what FIP made; remove what a test made |
| `fip-case.sh` | Incident cases: open, list, show, ticket, comment, move, merge, close, reopen |
| `fip-case-lib.sh` | Shared case lookups for `fip case` and the commands that accept a case |
| `fip-case-log.mjs` | Verify a downloaded case log (used by `fip case show`) |
| `discover-accounts.sh` | Optional: look up the account ids by name in AWS Organizations (source it) |
| `fip-app.js` | CDK app: instantiates the four stacks; holds cdk-nag suppressions |
