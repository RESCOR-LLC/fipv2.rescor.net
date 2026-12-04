# FIP — Forensic Isolation Program

FIP contains a potentially compromised EC2 instance, acquires forensic copies of its
volumes, and lands the evidence in a dedicated forensic account under your own key,
with a signed chain-of-custody manifest.

- **Isolate**: every network interface moved to a security group with no rules;
  detached from its Auto Scaling group without a replacement.
- **Acquire and verify**: crash-consistent snapshots, hashed over the block stream
  without attaching or booting anything.
- **Move and attest**: copies re-encrypted under your forensic key in a separate
  account, with a signed manifest in an Object Lock bucket.
- **Release and restore**: hand evidence to an examiner's account, and put an
  instance back on its original security groups, each as a signed custody record.
- **Examine, optionally**: an isolated workstation in an analysis account, which may be
  a third party's. No route off its VPC, reached only by logged Session Manager
  sessions, with buckets for bringing tools in and getting findings out.
- **Keep an incident together**: an incident case gathers every run, ticket, comment,
  release and restore of one incident in a signed, chained log.

FIP never terminates an instance and never deletes a snapshot.

## Who it is for

Security and cloud teams that run workloads on Amazon EC2 and need to contain a suspect
instance and preserve defensible evidence quickly: the engineer who installs it, the
responder who runs a case, the examiner who analyzes the evidence (who may be a third
party), and whoever later has to rely on the record.

## Status

Version 2.0.0. Acquisition, containment, evidence copy and signed manifests, incident
cases, evidence release and the isolated analysis workstation are built and exercised
against live instances (Linux and Windows, standalone and in Auto Scaling groups).
Fleet-scale runs are built but not yet exercised at scale. Memory capture, detonation and
automatic triggering are not built ([what FIP does not do](docs/MANUAL.md#13-what-fip-does-not-do)).

## Start here

**[docs/INSTALL.md](docs/INSTALL.md)** to install, then
**[docs/USER-GUIDE.md](docs/USER-GUIDE.md)** for the procedures for your role.

| Document | For |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | From nothing to a verified install |
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | Tasks by role: installer, responder, examiner, reviewer |
| [docs/MANUAL.md](docs/MANUAL.md) | Installation and operations in full, with the `fip` command reference |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every setting, its default and source |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Commands, record formats, storage layout, resource names |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flows, trust boundaries, dependencies |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Build, test, deploy, monitor, back up, recover, maintain |
| [docs/SECURITY.md](docs/SECURITY.md) | Authentication, data classification, keys, threats |
| [docs/architecture/](docs/architecture/README.md) | C4 model |
| [cdk/](cdk/README.md) | The stacks and the `fip` CLI, for changing them |
| [cdk/RECOVERY.md](cdk/RECOVERY.md) | Teardown and rebuild |

## Requirements

Node.js 20+, `jq`, `openssl`, AWS CLI v2, and one AWS account or more.
AWS Organizations is optional.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
