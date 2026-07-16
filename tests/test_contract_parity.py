from __future__ import annotations

import runpy
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LITE = runpy.run_path(str(ROOT / "mc-autoreview-lite" / "scripts" / "autoreview"))
SYNC = ROOT / "mc-autoreview-lite" / "scripts" / "sync_autoreview_contract.py"
SOURCE = runpy.run_path(str(SYNC))

INTENTIONAL_DIVERGENCES = {
    "engines": "Lite remains Codex-only.",
    "chunking": "Lite fails closed and routes oversized work to mc-autoreview.",
    "datasets": "Lite accepts prompt context but not datasets.",
    "panels": "Lite does not run reviewer panels.",
    "parallel_tests": "The primary agent runs focused tests outside the Lite helper.",
    "outputs": "Lite keeps one human-readable stdout format.",
    "prompt_anti_injection": "Lite explicitly treats bundle text as untrusted source data.",
}


class AutoreviewContractParityTests(unittest.TestCase):
    def test_generated_contract_is_current(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SYNC), "--check"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_named_contract_components_match(self) -> None:
        components = (
            "SCHEMA",
            "REVIEW_PROMPT_INTRO",
            "REVIEW_HARD_RULES",
            "REVIEW_SCOPE_POLICY",
            "CODEX_ESSENTIAL_STATIC_CONFIG",
            "CODEX_TOOL_GIT_CONFIG",
            "CODEX_EXEC_ISOLATION_FLAGS",
            "REPORT_CONTRACT",
        )
        for component in components:
            with self.subTest(component=component):
                self.assertEqual(
                    SOURCE[component],
                    LITE[component],
                    f"Lite drift from original autoreview in component: {component}",
                )

    def test_generator_writes_only_inside_lite(self) -> None:
        self.assertEqual(
            SOURCE["TARGETS"],
            (ROOT / "mc-autoreview-lite" / "scripts" / "autoreview",),
        )

    def test_intentional_divergences_are_small_and_documented(self) -> None:
        self.assertEqual(
            set(INTENTIONAL_DIVERGENCES),
            {
                "engines",
                "chunking",
                "datasets",
                "panels",
                "parallel_tests",
                "outputs",
                "prompt_anti_injection",
            },
        )
        self.assertTrue(all(reason.endswith(".") for reason in INTENTIONAL_DIVERGENCES.values()))


if __name__ == "__main__":
    unittest.main()
