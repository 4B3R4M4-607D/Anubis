# Documentation guide

Start with the task you want to do. The project keeps short operator guides
separate from detailed references and historical development records.

## Use Anubis

| Task | Document |
| --- | --- |
| Install and run a first bounded scan | [Quick start](quickstart.md) |
| Try wildcard scope, target files, WPScan or local labs | [Scan recipes](recipes.md) |
| Set scope, sessions, TLS, budgets and review findings | [Operator runbook](operations.md) |
| Decide whether an engagement is suitable | [Readiness assessment](readiness.md) |
| Validate a private program's current scope | [External scope gate](scope-validation.md) |
| Find request-file examples, tool details and recovery commands | [Advanced reference](advanced-reference.md) |

The [beta.4 release notes](release-notes-0.2.0-beta.4.md) describe the latest
published changes and limits. Older release notes remain available beside them.

## Develop and verify

| Task | Document |
| --- | --- |
| Understand components and request boundaries | [Architecture](architecture.md) |
| Run labelled and Docker labs | [Labs](labs.md), [Docker labs](docker-lab-todo.md) |
| Interpret the lab coverage matrix | [Lab coverage matrix](lab-coverage-matrix.md) |
| Understand workflows, evidence, and resume behavior | [Workflow guide](provenance-workflow-resume.md) |
| Continue development | [Developer handoff](handoff.md), [developer TODO](developer-todo.md) |

Run `make verify` from the repository root before shipping a build. It tests
local fixtures and release packaging; it does not scan public targets.

## Historical records

The [progress log](progress.md), [checkpoints](checkpoints.md),
[implementation history](implementation-status.md), [Hermes notes](hermes.md),
and [earlier design review](review-next-plan.md) record past decisions and
experiments. They are not the current operator instructions. For feature
availability, use CLI help and the guides above.
