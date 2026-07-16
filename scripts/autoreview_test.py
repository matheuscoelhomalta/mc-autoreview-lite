#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("autoreview")
AUTOREVIEW = runpy.run_path(str(SCRIPT))

CLEAN_REPORT = {
    "findings": [],
    "overall_correctness": "patch is correct",
    "overall_explanation": "clean",
    "overall_confidence": 0.9,
}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    ).stdout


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


def finding(path: str = "app.py") -> dict[str, object]:
    return {
        "title": "Broken value",
        "body": "The changed value breaks the documented behavior.",
        "priority": "P1",
        "confidence": 0.95,
        "category": "bug",
        "code_location": {"file_path": path, "line": 1},
    }


def args(codex_bin: str) -> argparse.Namespace:
    return argparse.Namespace(
        codex_bin=codex_bin,
        model=AUTOREVIEW["DEFAULT_MODEL"],
        thinking="high",
        web_search=False,
    )


class AutoreviewCoreTests(unittest.TestCase):
    def test_local_uncommitted_branch_commit_and_auto_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            self.assertEqual(AUTOREVIEW["choose_target"](repo, "commit", None), ("commit", None))
            self.assertEqual(AUTOREVIEW["choose_target"](repo, "branch", "HEAD~1"), ("branch", "HEAD~1"))
            (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
            for mode in ("local", "uncommitted", "auto"):
                with self.subTest(mode=mode):
                    self.assertEqual(AUTOREVIEW["choose_target"](repo, mode, None), ("local", None))

    def test_balanced_redacts_signatures_ignores_assignments_and_separates_path_risk(self) -> None:
        AUTOREVIEW["EMITTED_SECRET_WARNINGS"].clear()
        provider_value = "gh" + "p_" + "A" * 24
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            protected = AUTOREVIEW["protect_secret_like_content"](
                "to" + f"ken={provider_value}", "fixture",
            )
        self.assertNotIn(provider_value, protected)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", protected)
        self.assertIn("action=redacted-continued", stderr.getvalue())
        literal = "correct-" + "horse-battery-staple"
        for sample in (
            '{"pass' + f'word":"{literal}"}}',
            "AWS_SECRET_" + "ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "db_pass" + f'word: str = "{literal}"',
            "STRIPE_KEY=sk_" + "live_" + "A" * 24,
        ):
            with self.subTest(sample=sample.split("=", 1)[0]):
                with contextlib.redirect_stderr(io.StringIO()):
                    AUTOREVIEW["protect_secret_like_content"](sample, "fixture")
        AUTOREVIEW["protect_secret_like_content"]("to" + "ken=os.environ['TOKEN']", "fixture")
        AUTOREVIEW["protect_secret_like_content"]("to" + 'ken=os.environ.get("TOKEN")', "fixture")
        AUTOREVIEW["protect_secret_like_content"]("to" + "ken=generate_token()", "fixture")
        AUTOREVIEW["protect_secret_like_content"]("pass" + 'word="${PASSWORD}"', "fixture")
        for path in ("../escape.py", r"foo\bar.py"):
            with self.subTest(path=path):
                self.assertIsNotNone(AUTOREVIEW["path_risk"](path))
        for path in (
            ".env", ".ssh/id_ed25519", "private.pem", "credentials.json",
            ".env.example", "src/token/parser.py", "credentials/provider.py",
        ):
            with self.subTest(path=path):
                self.assertIsNone(AUTOREVIEW["path_risk"](path))
        for path in (".env", ".ssh/id_ed25519", "private.pem", "credentials.json"):
            with self.subTest(path=path):
                self.assertIsNotNone(AUTOREVIEW["sensitive_path_reason"](path))

    def test_camel_case_credential_assignments_are_silent_by_default_and_block_in_strict(self) -> None:
        literal = "correct-" + "horse-battery-staple"
        cases = (
            ("client" + "Secret", "javascript"),
            ("refresh" + "Token", "json"),
            ("api" + "Key", "javascript"),
            ("service" + "Credentials", "json"),
        )
        for field, syntax in cases:
            with self.subTest(field=field):
                source = (
                    f'{field} = "{literal}"'
                    if syntax == "javascript"
                    else f'"{field}": "{literal}"'
                )
                warning = io.StringIO()
                with contextlib.redirect_stderr(warning):
                    protected = AUTOREVIEW["protect_secret_like_content"](source, "fixture")
                self.assertEqual(protected, source)
                self.assertEqual(warning.getvalue(), "")
                with self.assertRaisesRegex(SystemExit, "strict secret scan blocked"):
                    AUTOREVIEW["protect_secret_like_content"](source, "fixture", policy="strict")

    def test_balanced_secret_scan_allows_trading_identifiers(self) -> None:
        AUTOREVIEW["EMITTED_SECRET_WARNINGS"].clear()
        benign = (
            'token_id: str = "yes_token"',
            '"sell_token_requirements": "required"',
            'token_bids = ["yes_token"]',
        )
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            for source in benign:
                with self.subTest(source=source):
                    AUTOREVIEW["protect_secret_like_content"](source, "fixture", policy="balanced")
        self.assertEqual(stderr.getvalue(), "")

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            AUTOREVIEW["protect_secret_like_content"]('yes_token = "YES1"', "fixture", policy="balanced")
        self.assertEqual(stderr.getvalue(), "")

    def test_strict_secret_scan_blocks_ambiguous_token_fields(self) -> None:
        with self.assertRaisesRegex(SystemExit, r"medium/credential-assignment"):
            AUTOREVIEW["protect_secret_like_content"](
                'yes_token = "YES1"', "fixture", policy="strict",
            )

    def test_secret_diagnostic_has_diff_path_and_source_line_without_value(self) -> None:
        value = "gh" + "p_" + "A" * 24
        patch = (
            "diff --git a/src/trade.py b/src/trade.py\n"
            "--- a/src/trade.py\n"
            "+++ b/src/trade.py\n"
            "@@ -41,1 +42,1 @@\n"
            f'+access_token = "{value}"\n'
        )
        warning = io.StringIO()
        with contextlib.redirect_stderr(warning):
            protected = AUTOREVIEW["protect_secret_like_content"](
                patch, "staged diff", policy="balanced",
            )
        message = warning.getvalue()
        self.assertIn("source=src/trade.py", message)
        self.assertIn("line=42", message)
        self.assertIn("fingerprint=", message)
        self.assertNotIn(value, message)
        self.assertNotIn(value, protected)
        self.assertIn("AUTOREVIEW_REDACTED:github-token", protected)

    def test_complete_private_key_is_redacted_by_default_and_blocked_in_strict(self) -> None:
        private_key = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "cHJpdmF0ZS1rZXktZml4dHVyZQ==\n"
            "-----END RSA PRIVATE KEY-----"
        )
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            protected = AUTOREVIEW["protect_secret_like_content"](private_key, "fixture")
        self.assertNotIn("cHJpdmF0ZS1rZXktZml4dHVyZQ", protected)
        self.assertIn("AUTOREVIEW_REDACTED:private-key", protected)
        self.assertIn("action=redacted-continued", stderr.getvalue())
        with self.assertRaisesRegex(SystemExit, "strict secret scan blocked"):
            AUTOREVIEW["protect_secret_like_content"](private_key, "fixture", policy="strict")

    def test_standard_pgp_private_key_block_is_redacted(self) -> None:
        private_key = (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "cGdwLXByaXZhdGUta2V5LWZpeHR1cmU=\n"
            "-----END PGP PRIVATE KEY BLOCK-----"
        )
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            protected = AUTOREVIEW["protect_secret_like_content"](private_key, "fixture")
        self.assertNotIn(private_key, protected)
        self.assertIn("AUTOREVIEW_REDACTED:private-key", protected)
        self.assertIn("action=redacted-continued", stderr.getvalue())
        with self.assertRaisesRegex(SystemExit, "strict secret scan blocked"):
            AUTOREVIEW["protect_secret_like_content"](private_key, "fixture", policy="strict")

    def test_non_secret_sentinels_placeholders_and_multiline_calls_are_allowed(self) -> None:
        benign = (
            "to" + "ken = None",
            'pass' + 'word = "test"',
            "to" + "ken = generate_token(\n    scope=scope,\n)",
            "SECRET_" + "ASSIGNMENT_PATTERN = re.compile(\n    pattern,\n)",
        )
        for source in benign:
            with self.subTest(source=source.splitlines()[0]):
                AUTOREVIEW["protect_secret_like_content"](source, "fixture")
        AUTOREVIEW["protect_secret_like_content"](
            SCRIPT.read_text(encoding="utf-8"), "bundled helper source",
        )

    def test_bundled_python_sources_pass_their_own_content_gate(self) -> None:
        sources = (SCRIPT, Path(__file__), SCRIPT.parents[1] / "tests" / "test_autoreview.py")
        with contextlib.redirect_stderr(io.StringIO()):
            for source in sources:
                with self.subTest(source=source.name):
                    AUTOREVIEW["protect_secret_like_content"](
                        source.read_text(encoding="utf-8"), f"bundled source {source.name}",
                    )

    def test_report_validation_keeps_changed_and_drops_out_of_scope_findings(self) -> None:
        report = dict(CLEAN_REPORT)
        report.update(
            findings=[finding("app.py"), finding("other.py")],
            overall_correctness="patch is incorrect",
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            validated = AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})
        self.assertEqual(validated["findings"], [finding("app.py")])
        self.assertIn("out-of-scope", stderr.getvalue())

    def test_only_out_of_scope_findings_normalize_to_clean(self) -> None:
        report = dict(CLEAN_REPORT)
        report.update(findings=[finding("other.py")], overall_correctness="patch is incorrect")
        with contextlib.redirect_stderr(io.StringIO()):
            validated = AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})
        self.assertEqual(validated["findings"], [])
        self.assertEqual(validated["overall_correctness"], "patch is correct")

    def test_windows_finding_paths_normalize_without_weakening_scope(self) -> None:
        report = dict(CLEAN_REPORT)
        report["findings"] = [finding(r"src\app.py")]
        validated = AUTOREVIEW["validate_report"](report, {"src/app.py": "src/app.py"})
        self.assertEqual(validated["findings"][0]["code_location"]["file_path"], "src/app.py")
        report = dict(CLEAN_REPORT)
        report["findings"] = [finding(r"C:\src\app.py")]
        with self.assertRaisesRegex(SystemExit, "invalid file path"):
            AUTOREVIEW["validate_report"](report, {"src/app.py": "src/app.py"})

    def test_report_validation_rejects_extra_keys_and_invalid_locations(self) -> None:
        report = dict(CLEAN_REPORT)
        report["extra"] = True
        with self.assertRaisesRegex(SystemExit, "top-level keys"):
            AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})
        report = dict(CLEAN_REPORT)
        report["findings"] = [finding("../app.py")]
        with self.assertRaisesRegex(SystemExit, "invalid file path"):
            AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})

    def test_clean_message_contract(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            AUTOREVIEW["print_report"](dict(CLEAN_REPORT))
        self.assertIn("autoreview clean: no accepted/actionable findings reported", output.getvalue())

    def test_access_fallback_is_narrow(self) -> None:
        model = AUTOREVIEW["DEFAULT_MODEL"]
        denied = subprocess.CompletedProcess([], 1, "", f"model {model} does not exist or you do not have access")
        capacity = subprocess.CompletedProcess([], 1, "", f"model {model} is at capacity")
        self.assertTrue(AUTOREVIEW["access_failure"](denied, model))
        self.assertFalse(AUTOREVIEW["access_failure"](capacity, model))

    def test_access_fallback_accepts_terminal_json_error(self) -> None:
        model = AUTOREVIEW["DEFAULT_MODEL"]
        result = subprocess.CompletedProcess(
            [], 1, json.dumps({
                "type": "turn.failed",
                "error": {"message": f"model {model} does not appear in the list of models available"},
            }), "",
        )
        self.assertTrue(AUTOREVIEW["access_failure"](result, model))
        non_object = subprocess.CompletedProcess([], 1, "[]", "")
        self.assertFalse(AUTOREVIEW["access_failure"](non_object, model))

    def test_reviewer_environment_rejects_credentialed_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            previous = os.environ.get("HTTPS_PROXY")
            os.environ["HTTPS_PROXY"] = "https://user:" + "password@proxy.example"
            try:
                with self.assertRaisesRegex(SystemExit, "credential-bearing proxy"):
                    AUTOREVIEW["safe_reviewer_env"](repo, root / "home")
            finally:
                if previous is None:
                    os.environ.pop("HTTPS_PROXY", None)
                else:
                    os.environ["HTTPS_PROXY"] = previous

    def test_reviewer_environment_preserves_lowercase_proxies_and_windows_keys(self) -> None:
        selected = AUTOREVIEW["reviewer_env_subset"](
            {
                "https_proxy": "http://proxy.example",
                "http_proxy": "http://proxy.example",
                "no_proxy": "localhost,127.0.0.1",
                "SYSTEMROOT": r"C:\Windows",
                "UNSAFE": "discarded",
            },
            windows=True,
        )
        self.assertEqual(selected["https_proxy"], "http://proxy.example")
        self.assertEqual(selected["http_proxy"], "http://proxy.example")
        self.assertEqual(selected["no_proxy"], "localhost,127.0.0.1")
        self.assertEqual(selected["SystemRoot"], r"C:\Windows")
        self.assertNotIn("UNSAFE", selected)

    def test_prompt_file_is_repo_relative_stable_utf8_context(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            (repo / "review.md").write_text("Check the public response contract.\n", encoding="utf-8")
            namespace = argparse.Namespace(prompt=["Inline context."], prompt_file=["review.md"])
            context = AUTOREVIEW["load_prompt_context"](namespace, repo)
            self.assertLess(context.index("Inline context."), context.index("# Prompt file: review.md"))
            namespace.prompt_file = [str((repo / "review.md").resolve())]
            with self.assertRaisesRegex(SystemExit, "repository-relative"):
                AUTOREVIEW["load_prompt_context"](namespace, repo)

    def test_run_with_heartbeat_preserves_output_and_reports_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                result = AUTOREVIEW["run_with_heartbeat"](
                    [
                        sys.executable,
                        "-c",
                        "import sys,time; data=sys.stdin.read(); time.sleep(0.05); print(data)",
                    ],
                    Path(tempdir),
                    dict(os.environ),
                    "bundle",
                    heartbeat_seconds=0.01,
                )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "bundle")
        self.assertIn("review still running: codex", stderr.getvalue())

    def test_validate_only_rejects_changes_during_bundle_construction(self) -> None:
        build = mock.Mock(side_effect=[("first", {"app.py"}), ("second", {"app.py"})])
        replacements = {
            "build_bundle": build,
            "repo_root": mock.Mock(return_value=Path("/repo")),
            "choose_target": mock.Mock(return_value=("local", None)),
            "current_branch": mock.Mock(return_value="main"),
        }
        with mock.patch.dict(AUTOREVIEW["main"].__globals__, replacements):
            with self.assertRaisesRegex(SystemExit, "source changed while building review bundle"):
                with contextlib.redirect_stdout(io.StringIO()):
                    AUTOREVIEW["main"](["--mode", "local", "--validate-only"])
        self.assertEqual(build.call_count, 2)

    def test_codex_command_enforces_empty_read_only_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            workspace = root / "workspace"
            runtime = root / "runtime"
            workspace.mkdir()
            runtime.mkdir()
            command = AUTOREVIEW["codex_command"](
                args(sys.executable), repo, workspace, runtime,
                runtime / "schema.json", runtime / "output.json", "test-model",
            )
        joined = "\n".join(command)
        self.assertIn("--ignore-user-config", command)
        self.assertIn("--ignore-rules", command)
        self.assertIn('permissions.autoreview.filesystem={":minimal"="read",":workspace_roots"="read"}', command)
        self.assertIn(str(workspace), command)
        self.assertNotIn(str(repo), joined)

    @unittest.skipIf(os.name == "nt", "POSIX executable fixture")
    def test_codex_runs_outside_repo_and_receives_bundle_only(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            repo = init_repo(root)
            record = root / "record.json"
            fake = root / "fake-codex"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                f"record = pathlib.Path({str(record)!r})\n"
                "argv = sys.argv[1:]\n"
                "prompt = sys.stdin.read()\n"
                "out = pathlib.Path(argv[argv.index('--output-last-message') + 1])\n"
                f"report = {CLEAN_REPORT!r}\n"
                "out.write_text(json.dumps(report), encoding='utf-8')\n"
                "pathlib.Path('reviewer-write.txt').write_text('isolated')\n"
                "record.write_text(json.dumps({'cwd': os.getcwd(), 'argv': argv, 'prompt': prompt}))\n",
                encoding="utf-8",
            )
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            result = AUTOREVIEW["run_codex"](args(str(fake)), repo, "literal bundle only")
            recorded = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(result), CLEAN_REPORT)
        self.assertFalse(AUTOREVIEW["is_within"](Path(recorded["cwd"]), repo))
        self.assertNotIn(str(repo), "\n".join(recorded["argv"]))
        self.assertNotIn(str(repo), recorded["prompt"])
        self.assertFalse((repo / "reviewer-write.txt").exists())


if __name__ == "__main__":
    unittest.main()
