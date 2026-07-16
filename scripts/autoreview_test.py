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

        payload = "QUJDREVGR0hJSktMTU5PUA=="
        serialized_cases = (
            '"private_key":"-----BEGIN PRIVATE KEY-----\\n'
            + payload
            + '\\n-----END PRIVATE KEY-----"',
            'const pem = "-----BEGIN PRIVATE KEY-----'
            + payload
            + '-----END PRIVATE KEY-----";',
            '"private_key":"-----BEGIN PRIVATE KEY-----\\n'
            + "/////////////////////w==".replace("/", r"\/")
            + '\\n-----END PRIVATE KEY-----"',
            'const decoy = "-----BEGIN PRIVATE KEY----- truncated"; '
            'const pem = "-----BEGIN OPENSSH PRIVATE KEY-----'
            + payload
            + '-----END OPENSSH PRIVATE KEY-----";',
            'const pem = "-----BEGIN PRIVATE KEY-----\\n" +\n'
            + f'  "{payload}\\n" +\n'
            + '  "-----END PRIVATE KEY-----";',
            'const pem = "-----BEGIN PRIVATE KEY-----\\n" + "'
            + "/////////////////////w=="
            + '\\n" + "-----END PRIVATE KEY-----";',
        )
        for source in serialized_cases:
            with self.subTest(source=source[:20]):
                with contextlib.redirect_stderr(io.StringIO()):
                    protected = AUTOREVIEW["protect_secret_like_content"](source, "fixture")
                self.assertNotIn(payload, protected)
                self.assertIn("AUTOREVIEW_REDACTED:private-key", protected)
                with self.assertRaisesRegex(SystemExit, "strict secret scan blocked"):
                    AUTOREVIEW["protect_secret_like_content"](
                        source, "fixture", policy="strict",
                    )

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

    def test_rfc_bearer_and_canonical_aws_secret_are_redacted(self) -> None:
        bearer = "Bearer abcd+efghijklmnopqrstuvwxyz0123456789=="
        aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        source = (
            bearer + "\n"
            "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n"
            f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
            f"AWS_SECRET_ACCESS_KEY='{aws_secret}'\n"
            f'"AWS_SECRET_ACCESS_KEY": "{aws_secret}"\n'
            f"AWS_SECRET_ACCESS_KEY: {aws_secret}\n"
            f'AWS_SECRET_ACCESS_KEY="{aws_secret}\n'
            + "unrelated=" + "z" * 40
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected = AUTOREVIEW["protect_secret_like_content"](source, "fixture")
        self.assertNotIn(bearer, protected)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", protected)
        self.assertNotIn(aws_secret, protected)
        self.assertIn("z" * 40, protected)

    def test_private_key_redaction_is_file_scoped_and_preserves_diff_lines(self) -> None:
        pgp = (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "Version: GnuPG v2.2.40 (GNU/Linux)\n"
            "Comment: https://www.gnupg.org (generated test)\n\n"
            "cGF5bG9hZHBheWxvYWRwYXlsb2Fk\n"
            "-----END PGP PRIVATE KEY BLOCK-----"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_pgp = AUTOREVIEW["protect_secret_like_content"](pgp, "fixture")
        self.assertNotIn("cGF5bG9hZHBheWxvYWRwYXlsb2Fk", protected_pgp)

        openssh = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + "A" * 70 + "\n"
            + "B" * 70 + "\n"
            + "C" * 70 + "\n"
            + "D" * 6 + "\n"
            "-----END OPENSSH PRIVATE KEY-----"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_openssh = AUTOREVIEW["protect_secret_like_content"](openssh, "fixture")
        self.assertNotIn("A" * 70, protected_openssh)
        self.assertNotIn("\n-\n", protected_openssh)

        embedded = f'PRIVATE_KEY = """{openssh}"""'
        with contextlib.redirect_stderr(io.StringIO()):
            protected_embedded = AUTOREVIEW["protect_secret_like_content"](embedded, "fixture")
        self.assertNotIn("A" * 70, protected_embedded)
        self.assertTrue(protected_embedded.startswith('PRIVATE_KEY = """'))
        self.assertTrue(protected_embedded.endswith('"""'))

        narrowly_wrapped = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + "\n".join(["A" * 8] * 8)
            + "\n-----END OPENSSH PRIVATE KEY-----"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_narrow = AUTOREVIEW["protect_secret_like_content"](
                narrowly_wrapped, "fixture",
            )
        self.assertNotIn("A" * 8, protected_narrow)

        unrelated_config = (
            "diff --git a/app.properties b/app.properties\n"
            "--- a/app.properties\n"
            "+++ b/app.properties\n"
            "@@ -0,0 +1,3 @@\n"
            "+banner=-----BEGIN PRIVATE KEY-----\n"
            "+security: disabled\n"
            "+-----END PRIVATE KEY-----=ignored\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_config = AUTOREVIEW["protect_patch_secret_like_content"](
                unrelated_config, "patch",
            )
        self.assertIn("+security: disabled", protected_config)

        header_only_decoy = (
            "diff --git a/app.properties b/app.properties\n"
            "--- a/app.properties\n"
            "+++ b/app.properties\n"
            "@@ -0,0 +1,3 @@\n"
            "+-----BEGIN PRIVATE KEY-----\n"
            "+security: disabled\n"
            "+-----END PRIVATE KEY-----\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_decoy = AUTOREVIEW["protect_patch_secret_like_content"](
                header_only_decoy, "patch",
            )
        self.assertIn("+security: disabled", protected_decoy)

        separate_hunks = (
            "diff --git a/notes.txt b/notes.txt\n"
            "--- a/notes.txt\n"
            "+++ b/notes.txt\n"
            "@@ -1 +1 @@\n"
            "+-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "@@ -100 +100 @@\n"
            "+-----END PGP PRIVATE KEY BLOCK-----\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_hunks = AUTOREVIEW["protect_patch_secret_like_content"](
                separate_hunks, "patch",
            )
        self.assertEqual(protected_hunks.count("@@ "), 2)

        replaced_payload = (
            "diff --git a/key.pem b/key.pem\n"
            "--- a/key.pem\n"
            "+++ b/key.pem\n"
            "@@ -1,3 +1,3 @@\n"
            " -----BEGIN PRIVATE KEY-----\n"
            "-QUJDREVGR0hJSktMTU5PUA==\n"
            "+QUJDREVGR0hJSktMTU5PUQ==\n"
            " -----END PRIVATE KEY-----\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected_replacement = AUTOREVIEW["protect_patch_secret_like_content"](
                replaced_payload, "patch",
            )
        self.assertNotIn("QUJDREVGR0hJSktMTU5PUA==", protected_replacement)
        self.assertNotIn("QUJDREVGR0hJSktMTU5PUQ==", protected_replacement)
        self.assertIn("AUTOREVIEW_REDACTED:private-key", protected_replacement)

        cross_file = (
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1 @@\n"
            "+-----BEGIN PRIVATE KEY-----\n"
            "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-old\n+defect\n"
            "diff --git a/c.txt b/c.txt\n--- a/c.txt\n+++ b/c.txt\n@@ -0,0 +1 @@\n"
            "+-----END PRIVATE KEY-----\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            protected = AUTOREVIEW["protect_patch_secret_like_content"](cross_file, "patch")
        self.assertIn("diff --git a/b.py b/b.py", protected)
        self.assertIn("+defect", protected)
        self.assertNotIn("AUTOREVIEW_REDACTED:private-key", protected)

        complete = (
            "diff --git a/key.pem b/key.pem\nnew file mode 100644\n--- /dev/null\n+++ b/key.pem\n"
            "@@ -0,0 +1,3 @@\n"
            "+-----BEGIN PRIVATE KEY-----\n+cGF5bG9hZHBheWxvYWRwYXlsb2Fk\n"
            "+-----END PRIVATE KEY-----\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            redacted = AUTOREVIEW["protect_patch_secret_like_content"](complete, "patch")
        hunk_lines = redacted.split("@@ -0,0 +1,3 @@\n", 1)[1].splitlines()
        self.assertEqual(len(hunk_lines), 3)
        self.assertTrue(all(line.startswith("+") for line in hunk_lines))
        self.assertNotIn("cGF5bG9hZHBheWxvYWRwYXlsb2Fk", redacted)
        with tempfile.TemporaryDirectory() as tempdir:
            subprocess.run(
                ["git", "init", "--quiet"], cwd=tempdir, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            checked = subprocess.run(
                ["git", "apply", "--check", "-"], cwd=tempdir, input=redacted,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_strict_yaml_assignments_use_the_complete_scalar(self) -> None:
        blocked = (
            "password: my very-long-real-secret",
            "password: test actual-production-secret",
            "password: |",
            "password: >-",
        )
        for source in blocked:
            with self.subTest(source=source):
                with self.assertRaisesRegex(SystemExit, "yaml-credential-assignment"):
                    AUTOREVIEW["protect_secret_like_content"](source, "fixture", policy="strict")
        AUTOREVIEW["protect_secret_like_content"]("password: test", "fixture", policy="strict")

        patch_lines = (
            "+password: test actual-production-secret",
            "+password: |",
            "+- password: my very-long-real-secret",
        )
        for line in patch_lines:
            patch = (
                "diff --git a/config.yml b/config.yml\n"
                "--- a/config.yml\n"
                "+++ b/config.yml\n"
                "@@ -0,0 +1 @@\n"
                f"{line}\n"
            )
            with self.subTest(line=line):
                with self.assertRaisesRegex(SystemExit, "yaml-credential-assignment"):
                    AUTOREVIEW["protect_secret_like_content"](patch, "fixture", policy="strict")

        extended_yaml = (
            "+- {password: test actual-production-secret}",
            "+config: {access_token: test actual-production-token}",
            "+[password: test actual-production-secret]",
            "+{ ? password : test actual-production-secret }",
            '+{"pass\\u0077ord": "actual-production-secret"}',
            "+{password: 'te''actual-production-secret'}",
            '+{password: "te\\"actual-production-secret"}',
            "+password: test\n+  actual-production-secret",
        )
        for content in extended_yaml:
            patch = (
                "diff --git a/config.yml b/config.yml\n"
                "--- a/config.yml\n"
                "+++ b/config.yml\n"
                "@@ -0,0 +1,2 @@\n"
                f"{content}\n"
            )
            with self.subTest(content=content):
                with self.assertRaisesRegex(
                    SystemExit, "yaml-(?:flow|multiline)-credential-assignment",
                ):
                    AUTOREVIEW["protect_secret_like_content"](
                        patch, "fixture", policy="strict",
                    )

        for placeholder in ('${PASSWORD}', '{{ secrets.PASSWORD }}'):
            with self.subTest(placeholder=placeholder):
                AUTOREVIEW["protect_secret_like_content"](
                    f'{{password: "{placeholder}"}}', "fixture", policy="strict",
                )
        AUTOREVIEW["protect_secret_like_content"](
            "{password: ${PASSWORD}}", "fixture", policy="strict",
        )
        AUTOREVIEW["protect_secret_like_content"](
            "{password: ${PASSWORD:-test}}", "fixture", policy="strict",
        )
        AUTOREVIEW["protect_secret_like_content"](
            "{password: ${PASSWORD:?required}}", "fixture", policy="strict",
        )
        AUTOREVIEW["protect_secret_like_content"](
            "config: {password: ${PASSWORD:-test}}", "fixture", policy="strict",
        )
        AUTOREVIEW["protect_secret_like_content"](
            "config: {password: ${PASSWORD:?required}}", "fixture", policy="strict",
        )

    def test_deleted_secret_diagnostic_uses_old_file_and_line(self) -> None:
        value = "gh" + "p_" + "A" * 24
        patch = (
            "diff --git a/first.py b/first.py\n--- a/first.py\n+++ b/first.py\n@@ -12 +12 @@\n-old\n+new\n"
            "diff --git a/leak.py b/leak.py\n--- a/leak.py\n+++ /dev/null\n@@ -41 +0,0 @@\n"
            f"-{value}\n"
        )
        warning = io.StringIO()
        with contextlib.redirect_stderr(warning):
            AUTOREVIEW["protect_patch_secret_like_content"](patch, "patch")
        self.assertIn("source=leak.py", warning.getvalue())
        self.assertIn("line=41", warning.getvalue())

    def test_literal_redaction_marker_is_not_treated_as_helper_evidence(self) -> None:
        literal = "<AUTOREVIEW_REDACTED:private-key:0123456789ab>"
        with contextlib.redirect_stderr(io.StringIO()):
            protected = AUTOREVIEW["protect_secret_like_content"](literal, "fixture")
        self.assertNotEqual(protected, literal)
        self.assertIn("AUTOREVIEW_REDACTED:literal-marker", protected)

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
        self.assertIn("authoritative changed-path manifest", validated["overall_explanation"])

    def test_report_accepts_unique_diff_prefix_alias(self) -> None:
        report = dict(CLEAN_REPORT)
        report["findings"] = [finding("b/app.py")]
        validated = AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})
        self.assertEqual(validated["findings"][0]["code_location"]["file_path"], "app.py")
        self.assertEqual(validated["overall_correctness"], "patch is incorrect")

        report = dict(CLEAN_REPORT)
        report["findings"] = [finding(" app.py ")]
        validated = AUTOREVIEW["validate_report"](report, {"app.py": "app.py"})
        self.assertEqual(validated["findings"][0]["code_location"]["file_path"], "app.py")

        report = dict(CLEAN_REPORT)
        report["findings"] = [finding(" app.py ")]
        validated = AUTOREVIEW["validate_report"](
            report, {"app.py": "app.py", " app.py ": " app.py "},
        )
        self.assertEqual(validated["findings"][0]["code_location"]["file_path"], " app.py ")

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
                "OPENAI_ORGANIZATION": "org-test",
                "OPENAI_PROJECT": "project-test",
                "SYSTEMROOT": r"C:\Windows",
                "UNSAFE": "discarded",
            },
            windows=True,
        )
        self.assertEqual(selected["https_proxy"], "http://proxy.example")
        self.assertEqual(selected["http_proxy"], "http://proxy.example")
        self.assertEqual(selected["no_proxy"], "localhost,127.0.0.1")
        self.assertEqual(selected["OPENAI_ORGANIZATION"], "org-test")
        self.assertEqual(selected["OPENAI_PROJECT"], "project-test")
        self.assertEqual(selected["SystemRoot"], r"C:\Windows")
        self.assertNotIn("UNSAFE", selected)

    def test_strict_scan_requires_explicit_cli_opt_in(self) -> None:
        with mock.patch.dict(os.environ, {"AUTOREVIEW_SECRET_SCAN": "strict"}):
            self.assertEqual(AUTOREVIEW["parse_args"]([]).secret_scan, "balanced")
        self.assertEqual(
            AUTOREVIEW["parse_args"](["--secret-scan", "strict"]).secret_scan,
            "strict",
        )

    def test_proxy_validation_rejects_malformed_or_query_bearing_urls(self) -> None:
        self.assertTrue(AUTOREVIEW["safe_proxy_url"]("http://proxy.example:8080"))
        self.assertFalse(AUTOREVIEW["safe_proxy_url"]("http://[invalid"))
        self.assertFalse(AUTOREVIEW["safe_proxy_url"]("https://proxy.example/?token=value"))
        self.assertFalse(AUTOREVIEW["safe_proxy_url"]("ftp://proxy.example"))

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

    def test_prompt_file_snapshot_changes_with_content_or_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            repo = init_repo(Path(tempdir))
            prompt_file = repo / "review.md"
            prompt_file.write_text("old\n", encoding="utf-8")
            namespace = argparse.Namespace(prompt=[], prompt_file=["review.md"])
            before = AUTOREVIEW["load_prompt_context_snapshot"](namespace, repo)
            prompt_file.write_text("new\n", encoding="utf-8")
            after = AUTOREVIEW["load_prompt_context_snapshot"](namespace, repo)
        self.assertNotEqual(before, after)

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
            "target_snapshot": mock.Mock(return_value=("main", "head", "index")),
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
            codex_home = root / "codex-home"
            workspace.mkdir()
            runtime.mkdir()
            codex_home.mkdir()
            (codex_home / "config.toml").write_text(
                'cli_auth_credentials_store = "auto"\n'
                'forced_login_method = "chatgpt"\n'
                'forced_chatgpt_workspace_id = [" workspace-one ", "workspace-two"]\n'
                'model = "must-not-leak"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(codex_home)}):
                command = AUTOREVIEW["codex_command"](
                    args(sys.executable), repo, workspace, runtime,
                    runtime / "schema.json", runtime / "output.json", "test-model",
                )
            (codex_home / "config.toml").write_bytes(b"\xff\xfe")
            self.assertEqual(
                AUTOREVIEW["load_codex_auth_config"](codex_home / "config.toml"),
                {},
            )
        joined = "\n".join(command)
        self.assertIn("--ignore-user-config", command)
        self.assertIn("--ignore-rules", command)
        self.assertIn('permissions.autoreview.filesystem={":minimal"="read",":workspace_roots"="read"}', command)
        self.assertIn('cli_auth_credentials_store="auto"', command)
        self.assertIn('forced_login_method="chatgpt"', command)
        self.assertIn('forced_chatgpt_workspace_id=["workspace-one", "workspace-two"]', command)
        self.assertNotIn('model="must-not-leak"', command)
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
