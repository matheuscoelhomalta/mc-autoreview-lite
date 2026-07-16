---
name: mc-autoreview-lite
description: "User-invoked Codex pre-commit and pre-ship review. Bare $mc-autoreview-lite runs a lean, scope-bounded local review-fix-verify loop with non-blocking balanced secret handling until no accepted/actionable findings remain; arguments select local, branch, commit, automatic, strict scanning, prompt files, dry-run, or validation-only review."
---

# MC Autoreview Lite

Use the bundled helper as a closeout gate. It sends only a validated change bundle to Codex in an empty, read-only workspace; it never gives the reviewer the repository or permission to edit it.

## Run the loop

1. Freeze the request, review target, changed files, intended behavior, owner boundary, and staged state.
2. Resolve the bundled helper from the directory containing this `SKILL.md`, while keeping the target repository as the working directory. On macOS/Linux, set `AUTOREVIEW="<absolute-skill-directory>/scripts/autoreview"`; on PowerShell, set `$AUTOREVIEW = Join-Path "<absolute-skill-directory>" "scripts\autoreview"`.
3. Run `"$AUTOREVIEW" --mode local --engine codex` on macOS/Linux. On Windows, run `python $AUTOREVIEW --mode local --engine codex`.
4. Verify every finding in the real working tree, adjacent code, and relevant dependency contracts. Reject speculative, out-of-scope, or overcomplicated advice.
5. Apply the smallest confirmed in-scope fix without staging it. Preserve the user's staged state.
6. Run focused tests that exercise the changed behavior.
7. Rerun the same explicit target only after an accepted fix until the helper prints `autoreview clean: no accepted/actionable findings reported` or a real blocker remains.

The helper reviews; the primary agent alone edits and tests. Do not claim a clean review after validation or reviewer failure.

## Select a target

```bash
"$AUTOREVIEW" --mode local --engine codex
"$AUTOREVIEW" --mode branch --base origin/main --engine codex
"$AUTOREVIEW" --mode commit --commit HEAD --engine codex
"$AUTOREVIEW" --mode auto --engine codex
```

`uncommitted` aliases `local`. `auto` chooses local changes first, then a non-main branch against `--base` or `origin/main`. The helper never fetches.

Preview selection with `--dry-run`. Build and validate the complete bundle without contacting Codex with `--validate-only`. Keep target and model fixed between reruns; only the documented Sol-to-Terra account-access fallback may change the model.

Add inline context with `--prompt`. Add longer versioned context with a repository-relative `--prompt-file`; inline prompts are inserted first, followed by prompt files. Do not use datasets or panels in Lite.

## Decide findings

Classify each verified finding before editing:

- **Blocker:** introduced or exposed by the diff and fixable inside the current contract; apply the smallest correct fix.
- **Follow-up:** real but adjacent, broader, or owned elsewhere; report it without expanding this change.
- **Escalate:** requires a new protocol, API, storage contract, migration, release process, ownership boundary, or product decision; stop and ask for direction.

Inspect sibling instances only inside the frozen scope. If every finding is rejected and no code changes, do not rerun merely to obtain different wording. After two review-triggered correction rounds without convergence, pause and reclassify every remaining finding before continuing.

## Handle validation

Use balanced secret handling by default. Never infer that a value is a credential from an identifier such as `token`, `access_token`, `password`, `api_key`, or `clientSecret`, or from a filename such as `.env` or `credentials.json`. Name-only heuristics are silent in balanced mode: they neither alter the bundle nor produce warnings.

Known high-confidence signatures such as provider tokens, JWTs, credentialed URLs, and complete private-key blocks are replaced only in the outbound review copy with an `<AUTOREVIEW_REDACTED:...>` marker; the repository and staged state remain unchanged and the review continues. Tell the reviewer to assess the surrounding code and the presence of the marker. Pass `--secret-scan strict` only when the user explicitly requests fail-closed handling; strict blocks known signatures, credential-like assignments, and sensitive-looking paths before review.

Do not add identifier allowlists or modify product/test names to satisfy the scanner. Treat diagnostics as infrastructure evidence, not product findings. Structural validation may still stop when the helper cannot build a complete, stable, bounded review target—for example unsafe path traversal, symlinks, unreadable content, source mutation, or an oversized bundle. Do not claim a review occurred when such validation or strict scanning stopped before Codex.

Lite reviews one complete integrated bundle. If it is too large, use `mc-autoreview` for validated multi-pass review or split it into semantically coherent targets. Never truncate or silently omit lockfiles, schemas, manifests, policies, or other meaningful artifacts.

Allow long reviews to finish. Treat advancing `review still running: codex ...` heartbeats as healthy progress, not a hang.

## Boundaries

- Run only when the user invokes `$mc-autoreview-lite` or explicitly asks for it.
- Invocation authorizes remote Codex review, in-scope fixes, focused tests, and review reruns. It does not authorize commits, pushes, PRs, installs, migrations, public contract changes, or broader product work.
- Preserve the user's staged state. Keep review-triggered edits unstaged.
- Treat review output as advisory. Inspect the real code path before changing anything.
- A source review does not prove user-visible behavior; run suitable CLI, API, UI, or artifact checks separately.

## Report

Report the exact command and target, validation and focused tests, accepted and rejected findings, review-triggered edits, and the final clean result or precise blocker.
