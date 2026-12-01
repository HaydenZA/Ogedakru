# Session Handoff

A copy of this file's contents belongs in `progress.md` at the end of every
session that spans more than one sitting. `progress.md` is the durable log;
this file is the shape of the handoff.

## Current Objective

- Goal: the one active feature from `feature_list.json`
- Current status: not-started | in-progress | blocked
- Branch / commit: `<branch>` @ `<sha>`

## Completed This Session

- [ ] item — what changed and where

## Verification Evidence

| Check | Command | Result | Notes |
|---|---|---|---|
| Suite | `.venv/bin/python -m pytest` | | |
| Static check | `.venv/bin/python -m compileall -q ogedakru tests` | | |
| Entry point | `bash -n init.sh` | | |
| Full gate | `./init.sh` | | |

Evidence is the command and its output, not a claim that it passed.

## Files Changed

- `path/to/file` — what changed and why

## Decisions Made

- **Decision** — what was decided
  - Context: why
  - Alternatives considered: what else was on the table

## Blockers / Risks

- Blocker — what is blocked, and what it stops
- Risk — what could go wrong, and the mitigation

## Next Session Startup

1. Read `AGENTS.md`.
2. Read `feature_list.json` and `progress.md`.
3. Review this handoff.
4. Run `./init.sh` and read its output before editing anything. A failing
   baseline is repaired before new scope is added.
5. Review recent work with `git log --oneline -5` and `git status`.

## Recommended Next Step

- The single next action, specific enough to start without re-deriving it.
