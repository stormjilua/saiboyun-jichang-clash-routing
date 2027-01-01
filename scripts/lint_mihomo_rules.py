#!/usr/bin/env python3
"""Offline structural linter for the local Mihomo rule fragment."""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FILE = ROOT / "rules" / "mihomo_ai_dev_split.yaml"
TOP_KEY = re.compile(r"^[A-Za-z0-9_-]+:\s*.*$")
MAPPING_LINE = re.compile(r"^[A-Za-z0-9_.-]+:\s*.*$")
QUOTED_KEY = re.compile(r"^[\"'][^\"']+[\"']:\s*.*$")


class LintError(ValueError):
    pass


def read_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise LintError(f"file not found: {path}") from exc
    except UnicodeDecodeError as exc:
        raise LintError(f"file is not valid UTF-8: {path}") from exc


def without_comment(line: str) -> str:
    single = False
    double = False
    escaped = False
    for index, char in enumerate(line):
        if char == "\\" and double and not escaped:
            escaped = True
            continue
        if char == '"' and not single and not escaped:
            double = not double
        elif char == "'" and not double:
            single = not single
        elif char == "#" and not single and not double and (index == 0 or line[index - 1].isspace()):
            return line[:index]
        escaped = False
    return line


def syntax_lines(text: str) -> list[str]:
    if not text.strip():
        raise LintError("file is empty")
    if "\t" in text:
        raise LintError("tabs are not allowed")
    if "\x00" in text:
        raise LintError("NUL byte found")
    result = [without_comment(line).rstrip() for line in text.splitlines()]
    for number, line in enumerate(result, start=1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent % 2:
            raise LintError(f"line {number}: indentation must use two spaces")
        body = line[indent:]
        if body.startswith("-"):
            if body == "-" or body.startswith("- "):
                continue
            raise LintError(f"line {number}: malformed list item")
        if indent == 0 and not TOP_KEY.match(body):
            raise LintError(f"line {number}: expected a top-level key")
        if not (MAPPING_LINE.match(body) or QUOTED_KEY.match(body)):
            raise LintError(f"line {number}: expected a mapping entry")
    return result


def section(lines: list[str], name: str) -> list[tuple[int, str]]:
    start = None
    for index, line in enumerate(lines):
        if line == f"{name}:" or line.startswith(f"{name}: "):
            start = index + 1
            break
    if start is None:
        raise LintError(f"missing section: {name}")
    found: list[tuple[int, str]] = []
    for line in lines[start:]:
        if line and not line.startswith(" "):
            break
        if line.strip():
            indent = len(line) - len(line.lstrip(" "))
            found.append((indent, line.strip()))
    if not found:
        raise LintError(f"empty section: {name}")
    return found


def unique(items: list[str], label: str) -> None:
    duplicates = [item for item, count in Counter(items).items() if count > 1]
    if duplicates:
        raise LintError(f"duplicate {label}: {', '.join(duplicates)}")


def parse_proxy_groups(lines: list[str]) -> set[str]:
    rows = section(lines, "proxy-groups")
    names: list[str] = []
    for indent, line in rows:
        if indent == 2 and line.startswith("- name:"):
            name = line.split(":", 1)[1].strip().strip("'\"")
            if not name:
                raise LintError("empty proxy-group name")
            names.append(name)
    if not names:
        raise LintError("proxy-groups must define named groups")
    unique(names, "proxy-group")
    return set(names)


def parse_providers(lines: list[str]) -> set[str]:
    rows = section(lines, "rule-providers")
    names: list[str] = []
    current: str | None = None
    fields: dict[str, set[str]] = {}
    for indent, line in rows:
        if indent == 2 and line.endswith(":"):
            current = line[:-1]
            names.append(current)
            fields[current] = set()
        elif indent == 4 and current and ":" in line:
            fields[current].add(line.split(":", 1)[0])
    if not names:
        raise LintError("rule-providers must define named providers")
    unique(names, "rule-provider")
    for name, present in fields.items():
        required = {"type", "behavior", "path"}
        missing = required - present
        if missing:
            raise LintError(f"provider {name} missing: {', '.join(sorted(missing))}")
    return set(names)


def parse_rules(lines: list[str], groups: set[str], providers: set[str]) -> None:
    rows = section(lines, "rules")
    values: list[str] = []
    valid_targets = groups | {"PROXY", "DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    for indent, line in rows:
        if indent != 2 or not line.startswith("- "):
            raise LintError("rules must be a two-space-indented list")
        value = line[2:].strip()
        values.append(value)
        parts = [part.strip() for part in value.split(",")]
        if len(parts) < 2 or any(not part for part in parts):
            raise LintError(f"malformed rule: {value}")
        kind = parts[0].upper()
        if kind == "RULE-SET":
            if len(parts) != 3:
                raise LintError(f"RULE-SET needs provider and target: {value}")
            provider, target = parts[1], parts[2]
            if provider not in providers:
                raise LintError(f"unknown rule provider: {provider}")
        elif kind == "MATCH":
            if len(parts) != 2:
                raise LintError(f"MATCH needs one target: {value}")
            target = parts[1]
        elif kind.startswith("IP-CIDR"):
            target = parts[2] if len(parts) >= 3 else ""
        else:
            target = parts[2] if len(parts) >= 3 else ""
        if target not in valid_targets:
            raise LintError(f"unknown policy target: {value}")
    unique(values, "rule")
    if not any(value.upper().startswith("MATCH,") for value in values):
        raise LintError("rules must contain a final MATCH rule")
    if not values[-1].upper().startswith("MATCH,"):
        raise LintError("MATCH must be the last rule")


def lint(path: Path) -> None:
    lines = syntax_lines(read_file(path))
    groups = parse_proxy_groups(lines)
    providers = parse_providers(lines)
    parse_rules(lines, groups, providers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint a local Mihomo rule fragment.")
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE, help="YAML file to lint")
    args = parser.parse_args(argv)
    try:
        lint(args.file)
    except LintError as exc:
        print(f"lint failed: {exc}", file=sys.stderr)
        return 1
    print(f"lint passed: {args.file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
