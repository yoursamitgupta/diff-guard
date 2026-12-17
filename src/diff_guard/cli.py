"""CLI entrypoint for diff-guard (Hybrid Local + Cloud Pre-Push PR Reviewer)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from .router import HybridReviewer, HybridReviewReport, ReviewConfig


DEMO_DIFF = """diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,3 +1,5 @@
 # Demo Service
+Updated installation instructions and quickstart notes.
+Added troubleshooting tips for local development.
diff --git a/src/auth/middleware.py b/src/auth/middleware.py
--- a/src/auth/middleware.py
+++ b/src/auth/middleware.py
@@ -12,6 +12,11 @@ def verify_session(token: str):
     if not token:
         return None
+    try:
+        return decode_token(token)
+    except:
+        pass
diff --git a/src/payments/checkout.py b/src/payments/checkout.py
--- a/src/payments/checkout.py
+++ b/src/payments/checkout.py
@@ -40,4 +40,8 @@ def charge_customer(cursor, user_id, amount):
-    return cursor.execute("SELECT * FROM accounts WHERE id = %s", (user_id,))
+    api_key = "sk-live-example-1234567890abcdef"
+    cursor.execute(f"SELECT * FROM accounts WHERE id = {user_id}")
+    return True
diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,2 +1,3 @@
 {
+  "lockfileVersion": 3
 }
"""


def _read_git_diff(staged: bool, base: str | None) -> str:
    cmd = ["git", "diff", "--unified=3"]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(f"{base}...HEAD")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "git diff failed")
    return res.stdout


def _format_report(report: HybridReviewReport) -> str:
    lines = [
        "=== diff-guard Hybrid PR Review Report ===",
        f"Mode               : {report.mode}",
        f"Hunks Inspected    : {report.total_hunks} (static={report.static_hunks}, local={report.local_hunks}, cloud={report.cloud_hunks})",
        f"Findings           : {report.high_findings} HIGH | {report.medium_findings} MEDIUM",
        f"Cloud Token Budget : {report.cloud_tokens_sent} sent / {report.total_tokens} total ({report.cloud_savings_pct}% saved locally)",
        f"Elapsed            : {report.elapsed_ms:.2f} ms",
        "",
    ]
    for rev in report.reviews:
        lines.append(f"[{rev.risk:6s}] {rev.file_path}:{rev.new_start}  (route={rev.route}, ~{rev.tokens} tok)")
        for f in rev.findings:
            lines.append(f"   - [{f.rule_id}] {f.message}")
            if f.line_preview:
                lines.append(f"     > {f.line_preview}")
        if rev.ai_feedback:
            for fb_line in rev.ai_feedback.splitlines():
                lines.append(f"   AI: {fb_line}")
    return "\n".join(lines)


def _cmd_demo(args: argparse.Namespace) -> int:
    cfg = ReviewConfig.from_env(mode=args.mode)
    reviewer = HybridReviewer(cfg)
    report = reviewer.review_diff(DEMO_DIFF)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_format_report(report))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.file:
        diff_text = Path(args.file).read_text(encoding="utf-8")
    else:
        diff_text = _read_git_diff(staged=args.staged, base=args.base)

    if not diff_text.strip():
        if args.json:
            print(json.dumps({"passed": True, "total_hunks": 0, "message": "No diff changes to review."}))
        else:
            print("diff-guard: No diff changes found.")
        return 0

    cfg = ReviewConfig.from_env(mode=args.mode)
    if args.local_url:
        cfg.local_url = args.local_url
    if args.local_model:
        cfg.local_model = args.local_model
    if args.cloud_url:
        cfg.cloud_url = args.cloud_url
    if args.cloud_model:
        cfg.cloud_model = args.cloud_model

    reviewer = HybridReviewer(cfg)
    report = reviewer.review_diff(diff_text)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_format_report(report))

    if args.fail_on_high and not report.passed:
        return 2
    return 0


def _cmd_install_hook(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    hook_path = repo / ".git" / "hooks" / "pre-push"
    if not hook_path.parent.is_dir():
        print(f"Error: {repo} is not a git repository.", file=sys.stderr)
        return 1
    hook_script = (
        "#!/usr/bin/env sh\n"
        "# Installed by diff-guard\n"
        "diff-guard scan --mode static --fail-on-high\n"
    )
    hook_path.write_text(hook_script, encoding="utf-8")
    hook_path.chmod(0o755)
    print(f"Installed pre-push hook at {hook_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="diff-guard",
        description="Hybrid local + cloud pre-push PR & security reviewer CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run a zero-config hybrid review demo")
    p_demo.add_argument("--mode", choices=["static", "local", "hybrid"], default="static")
    p_demo.add_argument("--json", action="store_true")
    p_demo.set_defaults(func=_cmd_demo)

    p_scan = sub.add_parser("scan", help="Review a git diff or .diff file")
    p_scan.add_argument("--staged", action="store_true", help="Review staged git changes")
    p_scan.add_argument("--base", default=None, help="Compare against base branch (e.g. main)")
    p_scan.add_argument("--file", default=None, help="Read unified diff from a file")
    p_scan.add_argument("--mode", choices=["static", "local", "hybrid"], default="hybrid")
    p_scan.add_argument("--local-url", default="")
    p_scan.add_argument("--local-model", default="")
    p_scan.add_argument("--cloud-url", default="")
    p_scan.add_argument("--cloud-model", default="")
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--fail-on-high", action="store_true", help="Exit 2 if HIGH findings exist")
    p_scan.set_defaults(func=_cmd_scan)

    p_hook = sub.add_parser("install-hook", help="Install a git pre-push diff-guard hook")
    p_hook.add_argument("--repo", default=".", help="Path to git repository")
    p_hook.set_defaults(func=_cmd_install_hook)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
