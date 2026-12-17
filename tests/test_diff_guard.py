from pathlib import Path

from diff_guard.cli import DEMO_DIFF, main as cli_main
from diff_guard.parser import parse_unified_diff
from diff_guard.router import HybridReviewer, ReviewConfig
from diff_guard.scanner import classify_hunk, redact_secrets


def test_parse_unified_diff_skips_lockfiles():
    hunks = parse_unified_diff(DEMO_DIFF)
    files = [h.file_path for h in hunks]
    assert "README.md" in files
    assert "src/auth/middleware.py" in files
    assert "src/payments/checkout.py" in files
    assert "package-lock.json" not in files


def test_classify_hunk_detects_secrets_sqli_and_swallowed_errors():
    hunks = {h.file_path: h for h in parse_unified_diff(DEMO_DIFF)}

    doc_risk, doc_findings = classify_hunk(hunks["README.md"])
    assert doc_risk == "LOW"
    assert doc_findings == []

    auth_risk, auth_findings = classify_hunk(hunks["src/auth/middleware.py"])
    assert auth_risk == "MEDIUM"
    assert any(f.rule_id == "ERR-001" for f in auth_findings)

    pay_risk, pay_findings = classify_hunk(hunks["src/payments/checkout.py"])
    assert pay_risk == "HIGH"
    rule_ids = {f.rule_id for f in pay_findings}
    assert "SEC-001" in rule_ids
    assert "SQLI-001" in rule_ids


def test_hybrid_router_redacts_secrets_before_cloud_escalation():
    cloud_payloads: list[str] = []
    local_files: list[str] = []

    def fake_local(hunk, _risk):
        local_files.append(hunk.file_path)
        return "- Log the exception instead of bare except: pass."

    def fake_cloud(redacted_diff, _file_path, _risk):
        cloud_payloads.append(redacted_diff)
        return "- Use parameterized SQL and load API keys from environment."

    reviewer = HybridReviewer(
        ReviewConfig(mode="hybrid"),
        local_caller=fake_local,
        cloud_caller=fake_cloud,
    )
    report = reviewer.review_diff(DEMO_DIFF)

    assert report.passed is False
    assert report.static_hunks == 1  # README.md
    assert report.local_hunks == 1   # src/auth/middleware.py
    assert report.cloud_hunks == 1   # src/payments/checkout.py
    assert local_files == ["src/auth/middleware.py"]
    assert len(cloud_payloads) == 1
    assert "sk-live-example-1234567890abcdef" not in cloud_payloads[0]
    assert "[REDACTED_SECRET]" in cloud_payloads[0]
    assert report.cloud_savings_pct > 40


def test_redact_secrets_masks_multiple_formats():
    sample = 'token = "ghp_1234567890abcdefghijklmno" and aws = "AKIAIOSFODNN7EXAMPLE"'
    scrubbed = redact_secrets(sample)
    assert "ghp_" not in scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
    assert scrubbed.count("[REDACTED_SECRET]") == 2


def test_cli_scan_file_and_fail_on_high(tmp_path: Path, capsys):
    diff_file = tmp_path / "sample.diff"
    diff_file.write_text(DEMO_DIFF, encoding="utf-8")

    rc = cli_main(["scan", "--file", str(diff_file), "--mode", "static", "--fail-on-high", "--json"])
    assert rc == 2
    out = capsys.readouterr().out
    assert '"passed": false' in out
    assert '"high_findings": 2' in out
