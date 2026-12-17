"""Reproducible benchmark for diff-guard Stage 1 risk classification & hybrid routing."""

from __future__ import annotations

import statistics
import time

from diff_guard.cli import DEMO_DIFF
from diff_guard.router import HybridReviewer, ReviewConfig


def main() -> None:
    # Build a realistic 10-hunk PR diff (7 routine/doc hunks, 2 medium auth hunks, 1 high-risk SQLi hunk)
    big_diff = DEMO_DIFF + "\n" + "\n".join(
        f"diff --git a/docs/guide_{i}.md b/docs/guide_{i}.md\n"
        f"--- a/docs/guide_{i}.md\n"
        f"+++ b/docs/guide_{i}.md\n"
        f"@@ -1,2 +1,4 @@\n"
        f" # Guide {i}\n"
        f"+Added reproducible usage example {i}.\n"
        f"+Documented CLI flags and expected output.\n"
        for i in range(7)
    )

    reviewer = HybridReviewer(
        ReviewConfig(mode="hybrid"),
        local_caller=lambda _h, _r: "- Check error handling.",
        cloud_caller=lambda _d, _f, _r: "- Parameterize SQL query and remove hardcoded secret.",
    )

    latencies_ms: list[float] = []
    last_report = None
    for _ in range(500):
        t0 = time.perf_counter()
        last_report = reviewer.review_diff(big_diff)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
    assert last_report is not None

    print("=== diff-guard Hybrid Routing Benchmark (500 runs, 10-hunk PR) ===")
    print(f"Static + Routing Overhead : p50 = {p50:.3f} ms | p95 = {p95:.3f} ms")
    print(f"Hunk Distribution         : static={last_report.static_hunks}, local={last_report.local_hunks}, cloud={last_report.cloud_hunks}")
    print(f"Cloud Token Reduction     : {last_report.cloud_tokens_sent} sent / {last_report.total_tokens} total ({last_report.cloud_savings_pct}% saved)")
    print(f"Security Findings Caught  : {last_report.high_findings} HIGH | {last_report.medium_findings} MEDIUM")


if __name__ == "__main__":
    main()
