"""Offline secret & high-entropy credential scanner with redacted reporting."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Sequence, Tuple

__version__ = "1.0.0"

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so",
    ".pyc", ".pyo", ".db", ".sqlite", ".mp3", ".mp4", ".woff", ".woff2",
}

ALLOW_MARKER = "seg:allow"


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    description: str
    pattern: Pattern[str]
    min_entropy: float = 0.0


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    description: str
    file: str
    line: int
    match_preview: str
    entropy: float
    source: str  # "signature" | "entropy"


DEFAULT_RULES: Tuple[SecretRule, ...] = (
    SecretRule(
        "AWS_ACCESS_KEY",
        "CRITICAL",
        "AWS access key ID detected",
        re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
    ),
    SecretRule(
        "GITHUB_TOKEN",
        "CRITICAL",
        "GitHub personal or app access token detected",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b"),
    ),
    SecretRule(
        "GOOGLE_API_KEY",
        "HIGH",
        "Google API key detected",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
    ),
    SecretRule(
        "STRIPE_SECRET_KEY",
        "CRITICAL",
        "Stripe live or restricted secret key detected",
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"),
    ),
    SecretRule(
        "SLACK_TOKEN",
        "HIGH",
        "Slack API token detected",
        re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,})\b"),
    ),
    SecretRule(
        "PRIVATE_KEY_HEADER",
        "CRITICAL",
        "PEM private key block header detected",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
    ),
    SecretRule(
        "DATABASE_URL_CREDENTIALS",
        "HIGH",
        "Database connection URI with embedded credentials detected",
        re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"`]+:[^@\s'\"`]{6,}@[^\s'\"`]+)"),
    ),
    SecretRule(
        "JWT_TOKEN",
        "MEDIUM",
        "Hardcoded JSON Web Token (JWT) detected",
        re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
    ),
)

ASSIGNMENT_RE = re.compile(
    r"""(?i)\b[a-z0-9_]*(?:api_?key|secret|password|passwd|access_?token|auth_?token|client_?secret|private_?key)\b\s*[:=]\s*["']([^"'\s]{16,})["']"""
)


def shannon_entropy(value: str) -> float:
    """Computes Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact(value: str) -> str:
    """Redacts a matched secret so reports never leak raw credentials."""
    clean = value.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}...{clean[-4:]} (len={len(clean)})"


def is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(
        tok in low
        for tok in (
            "example", "placeholder", "changeme", "your_", "your-",
            "dummy", "sample", "redacted", "xxxx", "0000", "test_key",
            "<", ">", "${", "{{",
        )
    )


def scan_text(
    text: str,
    file_label: str = "<stdin>",
    entropy_threshold: float = 4.2,
    rules: Sequence[SecretRule] = DEFAULT_RULES,
) -> List[Finding]:
    """Scans text content and returns redacted secret findings."""
    findings: List[Finding] = []
    seen: set[Tuple[int, str]] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARKER in line.lower():
            continue

        for rule in rules:
            for m in rule.pattern.finditer(line):
                secret_val = m.group(1) if m.groups() else m.group(0)
                if rule.rule_id != "PRIVATE_KEY_HEADER" and is_placeholder(secret_val):
                    continue
                ent = round(shannon_entropy(secret_val), 2)
                if ent < rule.min_entropy:
                    continue
                key = (line_no, rule.rule_id)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        description=rule.description,
                        file=file_label,
                        line=line_no,
                        match_preview=redact(secret_val),
                        entropy=ent,
                        source="signature",
                    )
                )

        # Entropy check on secret-like variable assignments
        for m in ASSIGNMENT_RE.finditer(line):
            val = m.group(1)
            if is_placeholder(val):
                continue
            ent = round(shannon_entropy(val), 2)
            if ent >= entropy_threshold:
                if any(f.line == line_no and f.source == "signature" for f in findings):
                    continue
                key = (line_no, "HIGH_ENTROPY_ASSIGNMENT")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id="HIGH_ENTROPY_ASSIGNMENT",
                        severity="MEDIUM",
                        description="High-entropy value assigned to sensitive variable name",
                        file=file_label,
                        line=line_no,
                        match_preview=redact(val),
                        entropy=ent,
                        source="entropy",
                    )
                )

    return findings


def iter_files(target: Path, max_bytes: int = 2_000_000) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS)
        for fname in sorted(files):
            fp = Path(root) / fname
            if fp.suffix.lower() in BINARY_EXTS:
                continue
            try:
                if fp.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield fp


def scan_path(target: Path, entropy_threshold: float = 4.2) -> List[Finding]:
    all_findings: List[Finding] = []
    base = target if target.is_dir() else target.parent
    for fp in iter_files(target):
        try:
            content = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(fp.relative_to(base)) if fp.is_relative_to(base) else str(fp)
        all_findings.extend(scan_text(content, file_label=rel, entropy_threshold=entropy_threshold))
    return all_findings


def to_markdown(findings: Sequence[Finding]) -> str:
    if not findings:
        return "### secrets-entropy-guard\n\nNo hardcoded secrets or high-entropy credentials detected.\n"
    lines = [
        "### secrets-entropy-guard Report",
        "",
        f"Found **{len(findings)}** potential secret(s):",
        "",
        "| Severity | Rule | Location | Preview | Entropy |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]
    for f in findings:
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | `{f.match_preview}` | {f.entropy:.2f} |")
    return "\n".join(lines) + "\n"


def to_sarif(findings: Sequence[Finding]) -> Dict[str, object]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secrets-entropy-guard",
                        "version": __version__,
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.description} ({f.match_preview}, entropy={f.entropy:.2f})"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline secret & high-entropy credential scanner.")
    parser.add_argument("path", help="File or directory to scan.")
    parser.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    parser.add_argument("--entropy-threshold", type=float, default=4.2)
    parser.add_argument("--fail-on", choices=("none", "medium", "high", "critical"), default="high")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target, entropy_threshold=args.entropy_threshold)
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif args.format == "markdown":
        print(to_markdown(findings), end="")
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        if not findings:
            print("OK: No secrets detected.")
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file}:{f.line} -> {f.match_preview} (H={f.entropy:.2f})")

    sev_rank = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    gate_map = {"none": 99, "medium": 1, "high": 2, "critical": 3}
    gate = gate_map[args.fail_on]
    if any(sev_rank.get(f.severity, 0) >= gate for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
