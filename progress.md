# Session Progress Log

## Current State

**Last Updated:** 2026-11-22 01:20
**Session ID:** provider-guard-002
**Active Feature:** none — feat-002 is done, feat-003 is the next open item

## Status

### What's Done

- [x] feat-001 — Agent harness scaffolding: `AGENTS.md`, `feature_list.json`,
      `progress.md`, `init.sh`, `session-handoff.md`. The harness-creator
      validator scores ogedakru 100/100 (25/25 checks), up from 20/100.
- [x] feat-002 — Refuse the fake provider in a production config. The
      scripted provider must now be DECLARED, never inherited:
      - a config file that names it must also say `scripted = true`
      - the command line may name it (`--provider fake`), or declare the run
        with `--scripted`
      - a config that merely omits the provider falls back to it and is
        refused rather than silently replaying a script
      - the check runs at every point where a provider is selected: the run's
        provider, a named API server from a config, a switch to one, and a
        runtime API server (`/api add`)

### What's In Progress

- [ ] Nothing. The next feature is chosen fresh.

### What's Next

1. feat-003 — an external anchor for the audit hash chain, so a truncated
   tail is detectable. The chain verifies a valid prefix clean today.
2. Write the failing test first, and pin the tamper case with a live
   reproduction rather than a reading of the code.

## Blockers / Risks

- [ ] Risk: the scripted provider is still the DEFAULT `provider_kind`, so a
      caller who builds a Config in process and forgets to name a provider
      still gets it. Mitigation: the in-process path is exempt on purpose —
      the caller is in this process and named the fields explicitly — and the
      deployment path (config file or command line) is refused. Accepted
      deliberately; the residual case is a library embedder, not a deployed
      config.
- [ ] Risk: a config file that grants the scripted provider now needs an
      extra key, so an existing config breaks on upgrade. Mitigation: the
      refusal names the exact fix, and the example config and the README
      quick start both show it.
- [ ] Risk: the local integration tree is OUTSIDE this repo. Mitigation: its
      56 tests were run against this change and still pass; its example
      config names a real provider and is unaffected.

## Decisions Made

- **The declaration lives where the grant lives.** A config file that grants
  the scripted provider must declare it in the same file; the command line
  that names it IS the declaration. A file can be copied between
  environments without anyone noticing, so a file must be explicit; a
  command line is read by the person who typed it.
  - Context: the threat is a SILENT scripted model, not a forbidden one.
  - Alternatives considered: refusing `--provider fake` outright was
    rejected — it is explicit, and it is the documented offline workflow.
- **In-process configs are exempt.** A config built by a test or an
  embedding caller is not a deployment; that caller named every field.
  - Context: exempting them keeps the 281-test suite and the out-of-repo
    bridge working without a mass opt-in edit.
  - Alternatives considered: keying on "loaded from a file" alone was
    rejected — it would not catch a command-line run with no config file,
    which is the worst case.
- **The guard sits on the provider-selection points, not on the provider
  factory.** Four sites select a provider (the run's own, a named API server
  at boot, a switch to one, and a runtime API server). The factory cannot
  tell a deployment from an in-process caller.
  - Context: the factory is the wrong layer; the selection sites are where
    the trust context is known.
  - Alternatives considered: guarding inside `provider_registry.create` was
    rejected for the same reason.

## Files Modified This Session

- `ogedakru/config.py` — `ProviderNotPermitted`, the `scripted` and
  `deployment` fields, `[provider].scripted` parsing, and
  `assert_provider_permitted`.
- `ogedakru/kernel.py` — the guard at all four provider-selection points,
  each before any state is mutated.
- `ogedakru/cli.py` — `--scripted`; the command line marks the run as a
  deployment; `--provider fake` is itself a declaration.
- `tests/test_provider_guard.py` — new: 12 tests over every selection path.
- `tests/test_apis.py`, `tests/test_cli.py`, `tests/test_gate.py` — the
  fixtures that write a config granting the scripted provider now declare
  it.
- `docs/SECURITY.md` — the limitation became a control, with the mechanism.
- `ogedakru.toml.example`, `README.md` — the documented scripted run shows
  the declaration; the suite count moved 281 -> 293.

## Evidence of Completion

- [x] RED: `tests/test_provider_guard.py` -> `7 failed, 5 passed`, every
      failure `DID NOT RAISE ValueError` (the guard did not exist, so the
      failure is the missing behaviour and not a broken test)
- [x] GREEN: the same file -> `12 passed`
- [x] Full suite: `.venv/bin/python -m pytest` -> `293 passed in 16.84s`
- [x] The out-of-repo bridge is unaffected:
      `~/playground/ogedakru-local-plugins` -> `56 passed in 9.21s`
- [x] Every test is proven to catch its bug: 9 mutations (each guard site
      removed, the guard made inert, the guard made absolute, the deployment
      marker dropped, the command-line declaration dropped, the config
      declaration dropped) — `VERDICT: all 9 mutations caught`, each failing
      at its own assertion, with the restore verified byte for byte
- [x] Static check clean: `.venv/bin/python -m compileall -q ogedakru tests`

## Notes for Next Session

- The suite count is 293 as of this session. Re-read it from the live run;
  do not quote a remembered number in a doc.
- `docs/SECURITY.md` "Honest limitations (v0.1)" is the source for the open
  feature list. Each entry there is either a limitation to fix or an
  invariant to keep — read it before adding a feature.
- CI runs the suite on Python 3.11, 3.12 and 3.13. A green local run on one
  interpreter is not the CI verdict; read the run log for the summary line.
- The guard's exemption for in-process configs is deliberate. If a future
  feature adds a deployment surface that builds a Config in process, it must
  set `deployment = True` itself.
