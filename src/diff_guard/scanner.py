"""Stage 1 (<1ms) deterministic security scanner, risk classifier & secret redactor."""

from __future__ import annotations

from dataclasses import dataclass
import re

from .parser import DiffHunk


@dataclass
class Finding:
    rule_id: str
    severity: str  # "HIGH" | "MEDIUM" | "LOW"
    message: str
    file_path: str
    line_preview: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "file_path": self.file_path,
            "line_preview": self.line_preview,
        }


_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SEC-001", "Hardcoded OpenAI/Anthropic-style API key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("SEC-002", "Hardcoded AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-003", "Hardcoded GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SEC-004", "Embedded private key PEM block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "SEC-005",
        "Hardcoded credential literal",
        re.compile(r"""(?i)\b(?:password|passwd|api_key|secret_key|auth_token)\s*[:=]\s*["'][^"'\s]{8,}["']"""),
    ),
]

_HIGH_CODE_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "SQLI-001",
        "Potential SQL injection via string interpolation in query",
        re.compile(r"""(?i)\b(?:execute|executemany|raw|query)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|%|\.format))"""),
    ),
    (
        "CMD-001",
        "Command injection risk: shell=True or os.system() invocation",
        re.compile(r"""\b(?:subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\()"""),
    ),
    (
        "EVAL-001",
        "Arbitrary code execution via eval() or exec()",
        re.compile(r"""\b(?:eval|exec)\s*\("""),
    ),
    (
        "XSS-001",
        "Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML)",
        re.compile(r"""\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=)"""),
    ),
    (
        "TLS-001",
        "TLS certificate verification disabled (verify=False)",
        re.compile(r"""\bverify\s*=\s*False\b"""),
    ),
]

_MEDIUM_CODE_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "ERR-001",
        "Swallowed exception (bare except: pass)",
        re.compile(r"""^\s*except\s*:\s*(?:pass|\.\.\.)\s*$"""),
    ),
    (
        "CORS-001",
        "Wildcard CORS header on sensitive handler",
        re.compile(r"""Access-Control-Allow-Origin['":\s]+\*"""),
    ),
]

_SENSITIVE_PATH_TOKENS = ("auth", "login", "payment", "billing", "security", "crypto", "token", "migration", "sql", "iam", "rbac")


def redact_secrets(text: str) -> str:
    """Deterministically masks any secret tokens before optional cloud escalation."""
    scrubbed = text
    for _rule_id, _msg, pat in _SECRET_PATTERNS:
        scrubbed = pat.sub("[REDACTED_SECRET]", scrubbed)
    return scrubbed


def classify_hunk(hunk: DiffHunk) -> tuple[str, list[Finding]]:
    """Classifies a DiffHunk into LOW / MEDIUM / HIGH risk in <1ms."""
    findings: list[Finding] = []
    risk = "LOW"

    for line in hunk.added_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue

        for rule_id, msg, pat in _SECRET_PATTERNS:
            if pat.search(stripped):
                findings.append(Finding(rule_id, "HIGH", msg, hunk.file_path, "[redacted line]"))
                risk = "HIGH"
                break

        for rule_id, msg, pat in _HIGH_CODE_PATTERNS:
            if pat.search(stripped):
                findings.append(Finding(rule_id, "HIGH", msg, hunk.file_path, stripped[:120]))
                risk = "HIGH"

        for rule_id, msg, pat in _MEDIUM_CODE_PATTERNS:
            if pat.search(stripped):
                findings.append(Finding(rule_id, "MEDIUM", msg, hunk.file_path, stripped[:120]))
                if risk == "LOW":
                    risk = "MEDIUM"

    # Multi-line swallowed exception detection (`except:\n    pass`)
    added_block = "\n".join(hunk.added_lines)
    if (
        not any(f.rule_id == "ERR-001" for f in findings)
        and re.search(r"(?m)^\s*except(?:\s+Exception)?\s*:\s*\n\s*(?:pass|\.\.\.)\s*$", added_block)
    ):
        findings.append(Finding("ERR-001", "MEDIUM", "Swallowed exception (except: pass)", hunk.file_path, "except: pass"))
        if risk == "LOW":
            risk = "MEDIUM"

    lower_path = hunk.file_path.lower()
    is_doc_or_test = (
        lower_path.endswith((".md", ".txt", ".rst"))
        or "/tests/" in f"/{lower_path}"
        or lower_path.startswith("test_")
        or "_test." in lower_path
        or ".test." in lower_path
    )

    if risk == "LOW" and not is_doc_or_test:
        if any(tok in lower_path for tok in _SENSITIVE_PATH_TOKENS) or len(hunk.added_lines) >= 35:
            risk = "MEDIUM"

    return risk, findings
