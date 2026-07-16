#!/usr/bin/env python3
from __future__ import annotations

import argparse
import pprint
import re
import runpy
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "mc-autoreview" / "scripts" / "autoreview"
TARGETS = (
    ROOT / "mc-autoreview-lite" / "scripts" / "autoreview",
)
BEGIN = "# BEGIN GENERATED AUTOREVIEW CONTRACT"
END = "# END GENERATED AUTOREVIEW CONTRACT"
LITE_PROMPT_REPLACEMENTS = (
    ("explicit prompt or datasets", "explicit prompt context"),
    ("explicit datasets", "explicit caller context"),
)


def _replace_all(value: str, replacements: tuple[tuple[str, str], ...]) -> str:
    for source, target in replacements:
        value = value.replace(source, target)
    return value


def load_reference_contract() -> dict[str, Any]:
    if not REFERENCE.is_file():
        raise SystemExit(f"original autoreview reference not found: {REFERENCE}")
    reference = runpy.run_path(str(REFERENCE))
    render_prompt = reference["render_review_prompt"]
    original_current_branch = render_prompt.__globals__["current_branch"]
    render_prompt.__globals__["current_branch"] = lambda _repo: "main"
    try:
        prompt = render_prompt(
            Path("/autoreview-reference"),
            "local",
            None,
            reference["ReviewChunk"]("REFERENCE_BUNDLE"),
            "",
            "",
        )
    finally:
        render_prompt.__globals__["current_branch"] = original_current_branch

    lines = [line.strip() for line in prompt.splitlines()]
    try:
        rules_start = lines.index("Hard rules:") + 1
        rules_end = next(
            index for index in range(rules_start, len(lines))
            if lines[index].startswith("Review target:")
        )
    except (ValueError, StopIteration) as exc:
        raise SystemExit("could not extract the original autoreview prompt contract") from exc
    schema_rule = "The JSON object must match this schema exactly:"
    reference_rules = tuple(
        line[2:]
        for line in lines[rules_start:rules_end]
        if line.startswith("- ") and line[2:] != schema_rule
    )
    if not reference_rules:
        raise SystemExit("original autoreview prompt has no extractable hard rules")
    hard_rules = tuple(
        _replace_all(rule, LITE_PROMPT_REPLACEMENTS) for rule in reference_rules
    )

    with tempfile.TemporaryDirectory(prefix="autoreview-contract.") as tempdir:
        root = Path(tempdir)
        isolation_flags = reference["codex_config_isolation_flags"](
            root / "repo", root / "runtime",
        )
    if len(isolation_flags) % 2 or any(flag != "-c" for flag in isolation_flags[::2]):
        raise SystemExit("unexpected original autoreview Codex isolation flag shape")
    dynamic_prefixes = (
        "sqlite_home=",
        "log_dir=",
        "projects.",
        "shell_environment_policy.set=",
    )
    static_config = tuple(
        setting for setting in isolation_flags[1::2]
        if not setting.startswith(dynamic_prefixes)
    )

    schema = reference["SCHEMA"]
    finding_schema = schema["properties"]["findings"]["items"]
    location_schema = finding_schema["properties"]["code_location"]
    report_contract = {
        "top_level_keys": tuple(schema["required"]),
        "finding_keys": tuple(finding_schema["required"]),
        "location_keys": tuple(location_schema["required"]),
        "correctness": tuple(schema["properties"]["overall_correctness"]["enum"]),
        "priorities": tuple(
            schema["properties"]["findings"]["items"]["properties"]["priority"]["enum"]
        ),
        "categories": tuple(
            schema["properties"]["findings"]["items"]["properties"]["category"]["enum"]
        ),
        "title_max": schema["properties"]["findings"]["items"]["properties"]["title"]["maxLength"],
        "body_max": schema["properties"]["findings"]["items"]["properties"]["body"]["maxLength"],
        "explanation_max": schema["properties"]["overall_explanation"]["maxLength"],
    }
    return {
        "SCHEMA": schema,
        "REVIEW_PROMPT_INTRO": lines[0],
        "REVIEW_HARD_RULES": hard_rules,
        "REVIEW_SCOPE_POLICY": reference["review_scope_policy"](),
        "CODEX_ESSENTIAL_STATIC_CONFIG": static_config,
        "CODEX_TOOL_GIT_CONFIG": tuple(reference["ENGINE_GIT_CONFIG_OVERRIDES"]),
        "CODEX_EXEC_ISOLATION_FLAGS": tuple(reference["codex_exec_isolation_flags"]()),
        "REPORT_CONTRACT": report_contract,
    }


REFERENCE_CONTRACT = load_reference_contract()
SCHEMA = REFERENCE_CONTRACT["SCHEMA"]
REVIEW_PROMPT_INTRO = REFERENCE_CONTRACT["REVIEW_PROMPT_INTRO"]
REVIEW_HARD_RULES = REFERENCE_CONTRACT["REVIEW_HARD_RULES"]
REVIEW_SCOPE_POLICY = REFERENCE_CONTRACT["REVIEW_SCOPE_POLICY"]
CODEX_ESSENTIAL_STATIC_CONFIG = REFERENCE_CONTRACT["CODEX_ESSENTIAL_STATIC_CONFIG"]
CODEX_TOOL_GIT_CONFIG = REFERENCE_CONTRACT["CODEX_TOOL_GIT_CONFIG"]
CODEX_EXEC_ISOLATION_FLAGS = REFERENCE_CONTRACT["CODEX_EXEC_ISOLATION_FLAGS"]
REPORT_CONTRACT = REFERENCE_CONTRACT["REPORT_CONTRACT"]


def literal(name: str, value: Any) -> str:
    rendered = pprint.pformat(value, width=100, sort_dicts=False)
    return f"{name} = {rendered}"


def generated_block() -> str:
    values = (
        ("SCHEMA: dict[str, Any]", SCHEMA),
        ("REVIEW_PROMPT_INTRO", REVIEW_PROMPT_INTRO),
        ("REVIEW_HARD_RULES", REVIEW_HARD_RULES),
        ("REVIEW_SCOPE_POLICY", REVIEW_SCOPE_POLICY),
        ("CODEX_ESSENTIAL_STATIC_CONFIG", CODEX_ESSENTIAL_STATIC_CONFIG),
        ("CODEX_TOOL_GIT_CONFIG", CODEX_TOOL_GIT_CONFIG),
        ("CODEX_EXEC_ISOLATION_FLAGS", CODEX_EXEC_ISOLATION_FLAGS),
        ("REPORT_CONTRACT", REPORT_CONTRACT),
    )
    lines = [
        BEGIN,
        "# Generated by mc-autoreview-lite/scripts/sync_autoreview_contract.py; do not edit by hand.",
    ]
    lines.extend(literal(name, value) for name, value in values)
    lines.append(END)
    return "\n\n".join(lines)


def replace_block(text: str, block: str, path: Path) -> str:
    if BEGIN in text or END in text:
        pattern = re.compile(rf"{re.escape(BEGIN)}.*?{re.escape(END)}", re.DOTALL)
        replaced, count = pattern.subn(lambda _match: block, text)
        if count != 1:
            raise SystemExit(f"expected one generated contract block in {path}")
        return replaced
    pattern = re.compile(r"SCHEMA: dict\[str, Any\] = \{.*?\n\}\n", re.DOTALL)
    replaced, count = pattern.subn(lambda _match: block + "\n", text, count=1)
    if count != 1:
        raise SystemExit(f"could not bootstrap generated contract block in {path}")
    return replaced


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronize the shared autoreview contract.")
    parser.add_argument("--check", action="store_true", help="Fail when a generated block is stale.")
    args = parser.parse_args()
    block = generated_block()
    stale: list[Path] = []
    for path in TARGETS:
        current = path.read_text(encoding="utf-8")
        expected = replace_block(current, block, path)
        if current == expected:
            continue
        if args.check:
            stale.append(path)
        else:
            path.write_text(expected, encoding="utf-8")
            print(f"updated {path.relative_to(ROOT)}")
    if stale:
        joined = ", ".join(str(path.relative_to(ROOT)) for path in stale)
        print(f"stale generated autoreview contract: {joined}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
