from __future__ import annotations

import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "autoreview"
SKILL = Path(__file__).parents[1] / "SKILL.md"
AGENT = Path(__file__).parents[1] / "agents" / "openai.yaml"
HELPER = runpy.run_path(str(SCRIPT))

CLEAN_REPORT = {
    "findings": [],
    "overall_correctness": "patch is correct",
    "overall_explanation": "clean",
    "overall_confidence": 0.9,
}


def run(command: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def git(repo: Path, *args: str) -> str:
    return run(["git", *args], repo).stdout


def init_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "config", "user.name", "Autoreview Test")
    git(repo, "config", "user.email", "autoreview@example.com")
    (repo / "app.py").write_text("value = 1\n", encoding="utf-8")
    git(repo, "add", "app.py")
    git(repo, "commit", "--quiet", "-m", "base")
    return repo


def autoreview(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return run([sys.executable, str(SCRIPT), *args], repo, check=False)


def fake_codex(
    root: Path,
    report: dict[str, object] | str,
    mutate: Path | None = None,
) -> tuple[Path, Path]:
    record = root / "record.json"
    executable = root / "fake-codex"
    mutation = (
        f"pathlib.Path({str(mutate)!r}).write_text('review mutation\\n', encoding='utf-8')\n"
        if mutate
        else ""
    )
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        f"record = pathlib.Path({str(record)!r})\n"
        "argv = sys.argv[1:]\n"
        "prompt = sys.stdin.read()\n"
        "output = pathlib.Path(argv[argv.index('--output-last-message') + 1])\n"
        f"payload = {report!r}\n"
        "output.write_text(json.dumps(payload) if isinstance(payload, dict) else payload, encoding='utf-8')\n"
        f"{mutation}"
        "record.write_text(json.dumps({'cwd': os.getcwd(), 'argv': argv, 'prompt': prompt}))\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    return executable, record


class AutoreviewWorkflowTests(unittest.TestCase):
    def test_skill_contract_keeps_the_complete_primary_agent_loop(self) -> None:
        skill = SKILL.read_text(encoding="utf-8")
        agent = AGENT.read_text(encoding="utf-8")
        for required in (
            "Freeze the request",
            "Verify every finding in the real working tree",
            "Apply the smallest confirmed in-scope fix without staging it",
            "Run focused tests",
            "Rerun the same explicit target",
            "autoreview clean: no accepted/actionable findings reported",
            "directory containing this `SKILL.md`",
            '"$AUTOREVIEW" --mode local --engine codex',
            "python $AUTOREVIEW --mode local --engine codex",
            "The helper reviews; the primary agent alone edits and tests",
            "does not authorize commits",
        ):
            with self.subTest(required=required):
                self.assertIn(required, skill)
        self.assertIn("allow_implicit_invocation: false", agent)

    def test_skill_never_resolves_the_helper_from_the_target_repository(self) -> None:
        skill = SKILL.read_text(encoding="utf-8")
        self.assertNotIn("`scripts/autoreview", skill)
        self.assertNotIn("\n scripts/autoreview", skill)

    def test_help_works_through_python_for_cross_platform_invocation(self) -> None:
        result = run([sys.executable, str(SCRIPT), "--help"], Path.cwd(), check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--validate-only", result.stdout)
        self.assertIn("local,uncommitted,branch,commit", result.stdout.replace("auto,", ""))

    def test_local_bundle_contains_staged_unstaged_and_untracked_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            git(repo, "add", "app.py")
            (repo / "app.py").write_text("value = 3\n", encoding="utf-8")
            (repo / "new.py").write_text("added = True\n", encoding="utf-8")
            bundle, paths = HELPER["local_bundle"](repo)
        self.assertEqual(paths, {"app.py": "app.py", "new.py": "new.py"})
        self.assertIn("# Staged Diff", bundle)
        self.assertIn("+value = 2", bundle)
        self.assertIn("# Unstaged Diff", bundle)
        self.assertIn("mode: 100644", bundle)
        self.assertIn("+value = 3", bundle)
        self.assertIn('path: "new.py"', bundle)

    def test_balanced_bundle_redacts_common_aws_secret_assignments(self) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "config.yml").write_text(
                f'"AWS_SECRET_ACCESS_KEY": "{secret}"\n',
                encoding="utf-8",
            )
            bundle, _ = HELPER["local_bundle"](repo)
        self.assertNotIn(secret, bundle)
        self.assertIn("AUTOREVIEW_REDACTED:aws-secret-access-key", bundle)

    def test_local_validate_only_supports_unborn_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = Path(tempdir) / "repo"
            repo.mkdir()
            git(repo, "init", "--quiet")
            (repo / "new.py").write_text("value = 1\n", encoding="utf-8")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("validation: passed", result.stdout)

    def test_strict_bundle_blocks_yaml_assignment_in_tracked_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "config.yml").write_text("enabled: true\n", encoding="utf-8")
            git(repo, "add", "config.yml")
            git(repo, "commit", "--quiet", "-m", "add config")
            (repo / "config.yml").write_text(
                "password: test\n  actual-production-secret\n",
                encoding="utf-8",
            )
            original_policy = HELPER["protect_secret_like_content"].__globals__["ACTIVE_SECRET_SCAN_POLICY"]
            HELPER["protect_secret_like_content"].__globals__["ACTIVE_SECRET_SCAN_POLICY"] = "strict"
            try:
                with self.assertRaisesRegex(SystemExit, "yaml-multiline-credential-assignment"):
                    HELPER["local_bundle"](repo)
            finally:
                HELPER["protect_secret_like_content"].__globals__["ACTIVE_SECRET_SCAN_POLICY"] = original_policy

    @unittest.skipIf(os.name == "nt", "POSIX executable mode fixture")
    def test_untracked_executable_mode_is_in_bundle_and_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            script = repo / "new.sh"
            script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            plain, _ = HELPER["local_bundle"](repo)
            script.chmod(script.stat().st_mode | stat.S_IXUSR)
            executable, _ = HELPER["local_bundle"](repo)
        self.assertIn("mode: 100644", plain)
        self.assertIn("mode: 100755", executable)
        self.assertNotEqual(plain, executable)

    def test_validate_only_builds_bundle_without_reviewer(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            result = autoreview(
                repo, "--mode", "local", "--engine", "codex",
                "--codex-bin", "definitely-missing-codex", "--validate-only",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("validation: passed; reviewer: not invoked", result.stdout)

    def test_balanced_validation_allows_trading_domain_token_identifiers(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "market.py").write_text(
                'token_id: str = "yes_token"\n'
                'sell_token_requirements = "required"\n'
                'token_bids = ["yes_token"]\n'
                'yes_token = "YES1"\n',
                encoding="utf-8",
            )
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_strict_validation_blocks_ambiguous_token_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "market.py").write_text('yes_token = "YES1"\n', encoding="utf-8")
            result = autoreview(
                repo, "--mode", "local", "--secret-scan", "strict", "--validate-only",
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("medium/credential-assignment", result.stderr)

    def test_balanced_validation_redacts_known_signature_and_continues(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            provider_value = "gh" + "p_" + "A" * 24
            (repo / "leak.txt").write_text(provider_value, encoding="utf-8")
            preview = autoreview(repo, "--mode", "local", "--dry-run")
            validation = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(validation.returncode, 0, validation.stderr)
        self.assertIn("action=redacted-continued", validation.stderr)
        self.assertNotIn(provider_value, validation.stderr)
        self.assertIn("validation: passed", validation.stdout)

    def test_secret_like_branch_name_is_sanitized_without_blocking_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            provider_value = "gh" + "p_" + "A" * 24
            git(repo, "checkout", "-q", "-b", provider_value)
            result = autoreview(repo, "--mode", "branch", "--base", "HEAD", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(provider_value, result.stdout)
        self.assertNotIn(provider_value, result.stderr)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", result.stdout)
        self.assertIn("action=redacted-continued", result.stderr)

    def test_secret_like_commit_ref_and_untracked_filename_are_sanitized(self) -> None:
        provider_value = "gh" + "p_" + "A" * 24
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            git(repo, "tag", provider_value)
            commit = autoreview(repo, "--mode", "commit", "--commit", provider_value, "--dry-run")
            (repo / f"{provider_value}.txt").write_text("safe content\n", encoding="utf-8")
            git(repo, "add", f"{provider_value}.txt")
            local = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertEqual(commit.returncode, 0, commit.stderr)
        self.assertNotIn(provider_value, commit.stdout)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", commit.stdout)
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertNotIn(provider_value, local.stderr)
        self.assertIn("action=redacted-continued", local.stderr)

    def test_branch_and_commit_modes_validate_complete_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            base = git(repo, "rev-parse", "HEAD").strip()
            git(repo, "checkout", "-q", "-b", "feature")
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            git(repo, "commit", "-qam", "change")
            branch = autoreview(repo, "--mode", "branch", "--base", base, "--validate-only")
            commit = autoreview(repo, "--mode", "commit", "--commit", "HEAD", "--validate-only")
        self.assertEqual(branch.returncode, 0, branch.stderr)
        self.assertEqual(commit.returncode, 0, commit.stderr)
        self.assertIn("autoreview target: branch", branch.stdout)
        self.assertIn("autoreview target: commit", commit.stdout)

    def test_empty_commit_is_not_reported_as_reviewed_code(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            git(repo, "commit", "--quiet", "--allow-empty", "-m", "metadata only")
            result = autoreview(repo, "--mode", "commit", "--commit", "HEAD", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no commit changes to review", result.stderr)
        self.assertNotIn("validation: passed", result.stdout)

    def test_sensitive_filename_continues_while_unreviewable_input_still_stops(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / ".env").write_text("placeholder=true\n", encoding="utf-8")
            sensitive = autoreview(repo, "--mode", "local", "--validate-only")
            (repo / ".env").unlink()
            (repo / "image.bin").write_bytes(b"before\0after")
            binary = autoreview(repo, "--mode", "local", "--validate-only")
            (repo / "image.bin").unlink()
            (repo / "large.txt").write_text("x" * (HELPER["MAX_FILE_BYTES"] + 1), encoding="utf-8")
            large = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertEqual(sensitive.returncode, 0, sensitive.stderr)
        self.assertEqual(sensitive.stderr, "")
        self.assertIn("binary untracked", binary.stderr)
        self.assertIn("too large", large.stderr)

    def test_oversized_bundle_error_routes_without_claiming_review(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            large = repo / "large.txt"
            large.write_text("a" * 240_000 + "\n", encoding="utf-8")
            git(repo, "add", "large.txt")
            git(repo, "commit", "--quiet", "-m", "large base")
            large.write_text("b" * 240_000 + "\n", encoding="utf-8")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("autoreview clean:", result.stdout)
        self.assertIn("no reviewer was invoked", result.stderr)
        self.assertIn("Use mc-autoreview", result.stderr)

    @unittest.skipIf(os.name == "nt", "backslash is a path separator on Windows")
    def test_ambiguous_backslash_filename_is_rejected_before_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / r"foo\bar.py").write_text("value = 2\n", encoding="utf-8")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ambiguous backslash", result.stderr)

    def test_tracked_sensitive_paths_warn_and_continue_in_every_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            base = git(repo, "rev-parse", "HEAD").strip()
            (repo / ".env").write_text("placeholder=true\n", encoding="utf-8")
            git(repo, "add", ".env")
            local = autoreview(repo, "--mode", "local", "--validate-only")
            git(repo, "commit", "--quiet", "-m", "sensitive")
            branch = autoreview(repo, "--mode", "branch", "--base", base, "--validate-only")
            commit = autoreview(repo, "--mode", "commit", "--commit", "HEAD", "--validate-only")
        for result in (local, branch, commit):
            with self.subTest(mode=result.stdout.splitlines()[0]):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")

    def test_strict_scan_blocks_sensitive_paths_and_credential_assignments(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / ".env").write_text('access_token = "ordinary-test-label"\n', encoding="utf-8")
            sensitive_path = autoreview(
                repo, "--mode", "local", "--secret-scan", "strict", "--validate-only",
            )
            (repo / ".env").unlink()
            (repo / "auth.py").write_text('access_token = "ordinary-test-label"\n', encoding="utf-8")
            assignment = autoreview(
                repo, "--mode", "local", "--secret-scan", "strict", "--validate-only",
            )
        self.assertNotEqual(sensitive_path.returncode, 0)
        self.assertIn("sensitive-looking path", sensitive_path.stderr)
        self.assertNotEqual(assignment.returncode, 0)
        self.assertIn("credential-assignment", assignment.stderr)

    def test_tracked_binary_and_gitlink_changes_are_blocked_in_every_mode(self) -> None:
        for kind in ("binary", "gitlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tempdir:
                repo = init_repo(Path(tempdir))
                base = git(repo, "rev-parse", "HEAD").strip()
                if kind == "binary":
                    (repo / "image.bin").write_bytes(b"before\0after")
                    git(repo, "add", "image.bin")
                else:
                    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},vendor/sub")
                local = autoreview(repo, "--mode", "local", "--validate-only")
                git(repo, "commit", "--quiet", "-m", kind)
                branch = autoreview(repo, "--mode", "branch", "--base", base, "--validate-only")
                commit = autoreview(repo, "--mode", "commit", "--commit", "HEAD", "--validate-only")
            expected = "binary changes" if kind == "binary" else "gitlink/submodule"
            for result in (local, branch, commit):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def test_forced_text_attribute_cannot_send_nul_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / ".gitattributes").write_text("blob.bin diff\n", encoding="utf-8")
            (repo / "blob.bin").write_bytes(b"before\0value\n")
            git(repo, "add", ".gitattributes", "blob.bin")
            git(repo, "commit", "--quiet", "-m", "binary base")
            (repo / "blob.bin").write_bytes(b"after\0value\n")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("patch contains NUL bytes", result.stderr)

    def test_secret_like_binary_filename_is_sanitized_in_diagnostics(self) -> None:
        token = "gh" + "p_" + "A" * 24
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / f"{token}.bin").write_bytes(b"x\0y")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(token, result.stderr)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", result.stderr)

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "requires POSIX symlinks")
    def test_untracked_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            os.symlink(repo / "app.py", repo / "link.py")
            result = autoreview(repo, "--mode", "local", "--validate-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-regular untracked file", result.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_clean_review_exit_zero_and_reviewer_cannot_edit_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            executable, record = fake_codex(root, CLEAN_REPORT)
            result = autoreview(
                repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search",
            )
            recorded = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("autoreview clean: no accepted/actionable findings reported", result.stdout)
        self.assertNotIn(str(repo), "\n".join(recorded["argv"]))
        self.assertNotIn(str(repo), recorded["prompt"])
        self.assertFalse(HELPER["is_within"](Path(recorded["cwd"]), repo))

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_balanced_redaction_removes_known_signature_from_codex_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            provider_value = "gh" + "p_" + "A" * 24
            (repo / "app.py").write_text(
                f'fixture_token = "{provider_value}"\n',
                encoding="utf-8",
            )
            executable, record = fake_codex(root, CLEAN_REPORT)
            result = autoreview(
                repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search",
            )
            prompt = json.loads(record.read_text(encoding="utf-8"))["prompt"]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(provider_value, prompt)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", prompt)
        self.assertIn("action=redacted-continued", result.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_balanced_redaction_removes_pgp_private_key_from_codex_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            private_key = (
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                "cGdwLXByaXZhdGUta2V5LWZpeHR1cmU=\n"
                "-----END PGP PRIVATE KEY BLOCK-----"
            )
            (repo / "app.py").write_text(private_key + "\n", encoding="utf-8")
            executable, record = fake_codex(root, CLEAN_REPORT)
            result = autoreview(
                repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search",
            )
            prompt = json.loads(record.read_text(encoding="utf-8"))["prompt"]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(private_key, prompt)
        self.assertIn("AUTOREVIEW_REDACTED:private-key", prompt)
        self.assertIn("action=redacted-continued", result.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_redacted_finding_path_stays_protected_when_printed(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            provider_value = "gh" + "p_" + "A" * 24
            original_path = f"src/{provider_value}.py"
            protected_path = (
                "src/" + HELPER["redaction_marker"]("github-token", provider_value) + ".py"
            )
            (repo / "src").mkdir()
            (repo / original_path).write_text("value = 2\n", encoding="utf-8")
            git(repo, "add", original_path)
            report = dict(CLEAN_REPORT)
            report.update(
                findings=[{
                    "title": f"Broken value in {protected_path}",
                    "body": f"The changed value in {protected_path} breaks behavior.",
                    "priority": "P1",
                    "confidence": 0.95,
                    "category": "bug",
                    "code_location": {"file_path": protected_path, "line": 1},
                }],
                overall_correctness="patch is incorrect",
                overall_explanation=f"The finding in {protected_path} is actionable.",
            )
            executable, record = fake_codex(root, report)
            result = autoreview(
                repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search",
            )
            prompt = json.loads(record.read_text(encoding="utf-8"))["prompt"]
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn(original_path, prompt)
        self.assertIn(protected_path, prompt)
        self.assertNotIn(original_path, result.stdout)
        self.assertIn(f"{protected_path}:1", result.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_prompt_file_is_included_after_inline_context(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            (repo / "review.md").write_text("Check response compatibility.\n", encoding="utf-8")
            executable, record = fake_codex(root, CLEAN_REPORT)
            result = autoreview(
                repo,
                "--mode",
                "local",
                "--codex-bin",
                str(executable),
                "--no-web-search",
                "--prompt",
                "Inline first.",
                "--prompt-file",
                "review.md",
            )
            prompt = json.loads(record.read_text(encoding="utf-8"))["prompt"]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(prompt.index("Inline first."), prompt.index("# Prompt file: review.md"))

    def test_prompt_file_secret_is_redacted_by_default_and_blocked_in_strict(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            provider_value = "gh" + "p_" + "A" * 24
            (repo / "review.md").write_text(provider_value + "\n", encoding="utf-8")
            git(repo, "add", "review.md")
            git(repo, "commit", "--quiet", "-m", "review context")
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            result = autoreview(
                repo, "--mode", "local", "--prompt-file", "review.md", "--validate-only",
            )
            strict = autoreview(
                repo,
                "--mode",
                "local",
                "--prompt-file",
                "review.md",
                "--secret-scan",
                "strict",
                "--validate-only",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("validation: passed", result.stdout)
        self.assertIn("action=redacted-continued", result.stderr)
        self.assertNotIn(provider_value, result.stderr)
        self.assertNotEqual(strict.returncode, 0)
        self.assertNotIn("validation: passed", strict.stdout)
        self.assertIn("prompt file review.md", strict.stderr)

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "requires POSIX symlinks")
    def test_prompt_file_rejects_symlinked_path_components(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            real = repo / "real"
            real.mkdir()
            (real / "review.md").write_text("Safe context.\n", encoding="utf-8")
            os.symlink(real, repo / "alias")
            git(repo, "add", "real/review.md", "alias")
            git(repo, "commit", "--quiet", "-m", "review context")
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            result = autoreview(
                repo,
                "--mode",
                "local",
                "--prompt-file",
                "alias/review.md",
                "--validate-only",
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlinked --prompt-file", result.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_prompt_file_mutation_during_review_prevents_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            (repo / ".gitignore").write_text("review.md\n", encoding="utf-8")
            git(repo, "add", ".gitignore")
            git(repo, "commit", "--quiet", "-m", "ignore review context")
            prompt_file = repo / "review.md"
            prompt_file.write_text("old context\n", encoding="utf-8")
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            executable, _ = fake_codex(root, CLEAN_REPORT, mutate=prompt_file)
            result = autoreview(
                repo,
                "--mode", "local",
                "--prompt-file", "review.md",
                "--codex-bin", str(executable),
                "--no-web-search",
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("autoreview clean:", result.stdout)
        self.assertIn("source changed during review", result.stderr)

    def test_target_snapshot_changes_when_branch_identity_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            before = HELPER["target_snapshot"](repo, "local", None, "HEAD")
            git(repo, "branch", "-m", "renamed")
            after = HELPER["target_snapshot"](repo, "local", None, "HEAD")
        self.assertNotEqual(before, after)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_actionable_finding_and_malformed_report_exit_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            report = dict(CLEAN_REPORT)
            report.update(
                findings=[{
                    "title": "Broken value",
                    "body": "The new value breaks callers.",
                    "priority": "P1",
                    "confidence": 0.95,
                    "category": "bug",
                    "code_location": {"file_path": "app.py", "line": 1},
                }],
                overall_correctness="patch is incorrect",
            )
            executable, _ = fake_codex(root, report)
            found = autoreview(repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search")
            malformed_executable, _ = fake_codex(root, "not json")
            malformed = autoreview(repo, "--mode", "local", "--codex-bin", str(malformed_executable), "--no-web-search")
        self.assertEqual(found.returncode, 1)
        self.assertIn("autoreview findings: 1", found.stdout)
        self.assertNotEqual(malformed.returncode, 0)
        self.assertIn("not structured JSON", malformed.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_source_mutation_during_review_prevents_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            app = repo / "app.py"
            app.write_text("value = 2\n", encoding="utf-8")
            executable, _ = fake_codex(root, CLEAN_REPORT, mutate=app)
            result = autoreview(
                repo, "--mode", "local", "--codex-bin", str(executable), "--no-web-search",
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("autoreview clean:", result.stdout)
        self.assertIn("source changed during review", result.stderr)


if __name__ == "__main__":
    unittest.main()
