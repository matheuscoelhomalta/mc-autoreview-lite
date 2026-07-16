---
name: mc-autoreview-lite
description: "User-invoked Codex pre-commit and pre-ship review. Bare $mc-autoreview-lite runs a lean local review-fix-verify loop until no accepted/actionable findings remain; arguments select local, branch, commit, automatic, dry-run, or validation-only review."
---

# MC Autoreview Lite

Use the bundled helper as a closeout gate. It sends only a validated change bundle to Codex in an empty, read-only workspace; it never gives the reviewer the repository or permission to edit it.

## Run the loop

1. Freeze the request, review target, changed files, intended behavior, and staged state.
2. Resolve the bundled helper from the directory containing this `SKILL.md`, while keeping the target repository as the working directory. On macOS/Linux, set `AUTOREVIEW="<absolute-skill-directory>/scripts/autoreview"`; on PowerShell, set `$AUTOREVIEW = Join-Path "<absolute-skill-directory>" "scripts\autoreview"`.
3. Run `"$AUTOREVIEW" --mode local --engine codex` on macOS/Linux. On Windows, run `python $AUTOREVIEW --mode local --engine codex`.
4. Verify every finding in the real working tree. Reject speculative, out-of-scope, or overcomplicated advice.
5. Apply the smallest confirmed in-scope fix without staging it. Preserve the user's staged state.
6. Run focused tests that exercise the changed behavior.
7. Rerun the same explicit target until the helper prints `autoreview clean: no accepted/actionable findings reported` or a real blocker remains.

The helper reviews; the primary agent alone edits and tests. Do not claim a clean review after validation or reviewer failure.

## Select a target

```bash
"$AUTOREVIEW" --mode local --engine codex
"$AUTOREVIEW" --mode branch --base origin/main --engine codex
"$AUTOREVIEW" --mode commit --commit HEAD --engine codex
"$AUTOREVIEW" --mode auto --engine codex
```

`uncommitted` aliases `local`. `auto` chooses local changes first, then a non-main branch against `--base` or `origin/main`. The helper never fetches.

Preview selection with `--dry-run`. Build and fail-closed validate the complete bundle without contacting Codex with `--validate-only`. Split a change if validation reports binary, gitlink, sensitive, non-UTF-8, symlinked, or oversized input.

## Boundaries

- Run only when the user invokes `$mc-autoreview-lite` or explicitly asks for it.
- Invocation authorizes remote Codex review, in-scope fixes, focused tests, and review reruns. It does not authorize commits, pushes, PRs, installs, migrations, public contract changes, or broader product work.
- Keep the review target fixed between reruns. If a finding requires a new contract, owner boundary, migration, release process, or product decision, stop and report it instead of expanding scope.
- Treat review output as advisory. Inspect the real code path before changing anything.
- Never weaken or bypass bundle validation. A scanner false positive is a helper issue, not a product-code finding.
- A source review does not prove user-visible behavior; run suitable CLI, API, UI, or artifact checks separately.

## Report

Report the exact command and target, validation and focused tests, accepted and rejected findings, review-triggered edits, and the final clean result or precise blocker.
