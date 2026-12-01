# AGENTS.md

Ogedakru is a zero-trust agent harness: a core runtime where every capability
is a plugin, gated by a policy allowlist, an audit hash chain and a plugin
envelope. This file is the routing table and the invariants. Project facts live
in `docs/ARCHITECTURE.md`, `docs/PLUGINS.md`, `docs/SECURITY.md` and
`docs/PLAN.md`.

## Startup Workflow

Before writing code:

1. **Confirm working directory** with `pwd` — the repo root is the directory
   holding `pyproject.toml` and the `ogedakru/` package.
2. **Read this file** completely.
3. **Read the project docs** — `docs/ARCHITECTURE.md` (boot order, the loop,
   harness-as-data), `docs/PLUGINS.md` (the envelope rule), `docs/SECURITY.md`
   (controls and honest limitations).
4. **Run `./init.sh`** to verify the environment is healthy. A failing baseline
   is repaired before any new scope is added.
5. **Read `feature_list.json`** for the current feature state, then
   `progress.md` for where the last session stopped.
6. **Review recent work** with `git log --oneline -5` and `git status`.

## Interpreter Invariant

- **Always use `.venv/bin/python`.** Ogedakru requires Python >= 3.11
  (`tomllib`); the system `python3` on a typical macOS host is 3.9 and cannot
  import the package. The venv carries pytest and nothing else.
- **The core is stdlib-only.** `pyproject.toml` declares `dependencies = []`.
  A third-party import inside `ogedakru/` is a bug, not a preference.

## Working Rules

- **One feature at a time.** Pick exactly one unfinished feature from
  `feature_list.json` and work it to completion before starting another.
- **Stay in scope.** Do not modify files unrelated to the active feature. A
  drive-by refactor, a rename or a dependency bump is a separate feature with
  its own entry and its own evidence.
- **Verification required.** Do not claim done without running the verification
  commands and reading their output.
- **Update the state artifacts.** `feature_list.json` and `progress.md` are the
  system of record; chat history is not.
- **Leave clean state.** The next session must be able to run `./init.sh`
  immediately without manual repair.
- **Never commit the local integration tree.** Local integrations that target
  ogedakru live outside this repo, in `~/playground/ogedakru-local-plugins/`,
  and are never committed here.
- **Stage explicit paths.** Never `git add -A` — it sweeps unrelated untracked
  files into a commit.

## Security Invariants

These are load-bearing and are covered by tests. Do not relax one to make a
change convenient.

- **The plugin envelope is enforced in `ogedakru/plugins/loader.py`.** A
  manifest's `entry` file must resolve (by realpath) inside the plugin's own
  directory. A `../` path or an escaping symlink is refused and audited as
  `plugin.envelope_violation`. The manifest is untrusted input.
- **The policy gate is fail-closed.** `check_tool` refuses a tool that the
  catalog records with no declared checks. The generator that writes the
  catalog and the runtime that reads it must move together — changing one
  alone leaves the shipped catalog stale, or denies everything.
- **Credentials are referenced, never stored.** The `auth` builtin resolves a
  descriptor at call time (an env var or an owner-only file).
- **A security fix is proven by reproduction, not by reading.** A live
  adversary that demonstrates the leak, then a demonstration that it fails
  after the fix. A test that only asserts on a helper proves nothing about the
  product path.
- **When a security fix lands in new code, audit the published tree** for the
  same pattern before pushing — read `git show origin/main:<path>`, not the
  working copy.

## Definition of Done

A feature is done only when ALL of the following are true:

- [ ] The target behaviour is implemented
- [ ] `./init.sh` ran and passed on the final tree
- [ ] Evidence is recorded — the command and its output, in `progress.md` and
      in the feature's `evidence` field
- [ ] The suite count claim in any touched doc matches the live run
- [ ] The repository is restartable from `./init.sh` with a clean tree

A feature may only move to `done` when the expected workflow was exercised, the
evidence of success is recorded, no blocking error remains in the tested path,
and the implementation leaves the harness in a working state.

## Scope

- The active feature is the only scope. Scope creep is a scope bug.
- A security invariant above is never "out of scope" — it is a gate.
- If a change would require touching unrelated modules, split it into a second
  feature entry and stop at the first one.
- Escalate rather than guess when the requirement is not derivable from the
  repo: read `docs/`, then the issue tracker, then ask.

## Verification Commands

```bash
# Full verification (recommended, and what CI runs)
./init.sh
```

Required checks, in order:

- `.venv/bin/python -m pytest` — the suite
- `.venv/bin/python -m compileall -q ogedakru tests` — the static syntax check
- `bash -n init.sh` — the verification entrypoint must parse

## End of Session

Before ending a session:

1. Update `progress.md` with the current state, the evidence and the next step.
2. Update `feature_list.json` with the new feature status and evidence.
3. Record unresolved risks or blockers explicitly, even when there are none.
4. Update `session-handoff.md` when the work spans sessions.
5. Commit with a descriptive message once the work is in a safe state, and
   push it — an unpushed commit is unfinished work.
6. Leave the repo clean enough that the next session can run `./init.sh`
   immediately.

## Escalation

- **Architecture decisions** — read `docs/ARCHITECTURE.md`; if the decision is
  not derivable there, ask.
- **Unclear requirements** — read `docs/PLAN.md` and the README; then ask.
- **Repeated test failures** — update `progress.md`, flag for human review, and
  distinguish pre-existing failures from new ones by comparing the two failed
  lists rather than assuming.
- **A green local suite is not a green CI.** The interpreter matrix can fail
  where the local run passes; read the run log, and grep it for the test
  summary rather than trusting the conclusion badge.
