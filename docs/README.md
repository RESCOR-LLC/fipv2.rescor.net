# FIP documentation

Start with the document for what you are doing. The manual is the detailed source for
installing and running FIP; the other documents summarize, organize and link into it, and
add what it does not cover.

| Document | Read it to |
|---|---|
| [INSTALL.md](INSTALL.md) | Go from nothing to a verified working install |
| [USER-GUIDE.md](USER-GUIDE.md) | Find the procedures for your role: installer, responder, examiner, reviewer |
| [CONFIGURATION.md](CONFIGURATION.md) | Look up every setting: its default, where it comes from, and whether it is secret |
| [REFERENCE.md](REFERENCE.md) | Look up commands, record formats, storage layout, resource names and errors |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Understand the components, data flows, trust boundaries and dependencies |
| [OPERATIONS.md](OPERATIONS.md) | Build, test, deploy, monitor, back up, restore, tear down and maintain FIP |
| [SECURITY.md](SECURITY.md) | Review authentication, data classification, keys and threats |
| [MANUAL.md](MANUAL.md) | Installation and operations in full, with every command option |
| [architecture/](architecture/README.md) | The C4 model (Structurizr DSL) and its diagrams |
| [../cdk/RECOVERY.md](../cdk/RECOVERY.md) | Teardown and rebuild, including what cannot be undone |

`cdk/RECOVERY.md` stays beside the code because `fip cleanup --help` points to that path.

Statements in these documents were checked against the code at the release they describe.
Anything marked **[verify]** could not be confirmed from the code alone and should be
checked against a live install before you rely on it.
