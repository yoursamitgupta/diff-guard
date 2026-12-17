"""3-Stage Hybrid Local + Cloud PR Reviewer Engine.

Stage 1 (<1ms deterministic): Static secret/SQLi/XSS/risk classifier.
Stage 2 (Local LLM — $0): Ollama / LocalFoundry reviews MEDIUM (and optional LOW) hunks.
Stage 3 (Cloud LLM — optional, secret-redacted): Escalates ONLY HIGH-risk hunks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import time
from typing import Any, Callable
import urllib.request

from .parser import DiffHunk, parse_unified_diff
from .scanner import Finding, classify_hunk, redact_secrets


@dataclass
class ReviewConfig:
    local_url: str = ""
    local_model: str = "qwen2.5-coder:7b"
    cloud_url: str = ""
    cloud_api_key: str = ""
    cloud_model: str = "gpt-4o-mini"
    mode: str = "hybrid"  # "static" | "local" | "hybrid"
    review_low_locally: bool = False
    timeout_seconds: int = 45

    @classmethod
    def from_env(cls, *, mode: str = "hybrid") -> "ReviewConfig":
        return cls(
            local_url=os.environ.get("LOCAL_LLM_URL")
            or os.environ.get("LOCALFOUNDRY_URL")
            or "http://127.0.0.1:11434/v1/chat/completions",
            local_model=os.environ.get("LOCAL_LLM_MODEL", "qwen2.5-coder:7b"),
            cloud_url=os.environ.get("CLOUD_LLM_URL", ""),
            cloud_api_key=os.environ.get("CLOUD_API_KEY", ""),
            cloud_model=os.environ.get("CLOUD_LLM_MODEL", "gpt-4o-mini"),
            mode=mode,
        )


@dataclass
class HunkReview:
    file_path: str
    new_start: int
    risk: str
    route: str  # "static" | "local" | "cloud"
    tokens: int
    findings: list[Finding] = field(default_factory=list)
    ai_feedback: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "new_start": self.new_start,
            "risk": self.risk,
            "route": self.route,
            "tokens": self.tokens,
            "findings": [f.to_dict() for f in self.findings],
            "ai_feedback": self.ai_feedback,
            "latency_ms": round(self.latency_ms, 2),
        }


@dataclass
class HybridReviewReport:
    mode: str
    total_hunks: int
    static_hunks: int
    local_hunks: int
    cloud_hunks: int
    total_tokens: int
    cloud_tokens_sent: int
    cloud_tokens_saved: int
    cloud_savings_pct: int
    high_findings: int
    medium_findings: int
    elapsed_ms: float
    reviews: list[HunkReview] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.high_findings == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "passed": self.passed,
            "total_hunks": self.total_hunks,
            "static_hunks": self.static_hunks,
            "local_hunks": self.local_hunks,
            "cloud_hunks": self.cloud_hunks,
            "total_tokens": self.total_tokens,
            "cloud_tokens_sent": self.cloud_tokens_sent,
            "cloud_tokens_saved": self.cloud_tokens_saved,
            "cloud_savings_pct": self.cloud_savings_pct,
            "high_findings": self.high_findings,
            "medium_findings": self.medium_findings,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "reviews": [r.to_dict() for r in self.reviews],
        }


def _default_chat_call(
    url: str,
    model: str,
    api_key: str,
    hunk_text: str,
    file_path: str,
    risk: str,
    timeout: int,
) -> str:
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 220,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a concise senior code & security reviewer. "
                    "Given a git diff hunk, reply in 2-3 short bullet points: "
                    "(1) Concrete bug/security risk if any, (2) Exact fix. No filler."
                ),
            },
            {
                "role": "user",
                "content": f"File: {file_path} (Risk: {risk})\n```diff\n{hunk_text[:4000]}\n```",
            },
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    msg = data.get("choices", [{}])[0].get("message", {})
    return str(msg.get("content") or msg.get("reasoning") or "").strip()


class HybridReviewer:
    """Routes each git diff hunk to static, local LLM, or secret-redacted cloud LLM."""

    def __init__(
        self,
        config: ReviewConfig | None = None,
        *,
        local_caller: Callable[[DiffHunk, str], str] | None = None,
        cloud_caller: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.config = config or ReviewConfig.from_env()
        self._local_caller = local_caller
        self._cloud_caller = cloud_caller

    def _call_local(self, hunk: DiffHunk, risk: str) -> str:
        if self._local_caller is not None:
            return self._local_caller(hunk, risk)
        if not self.config.local_url:
            return ""
        return _default_chat_call(
            self.config.local_url,
            self.config.local_model,
            "",
            hunk.raw_text,
            hunk.file_path,
            risk,
            self.config.timeout_seconds,
        )

    def _call_cloud(self, hunk: DiffHunk, risk: str) -> str:
        redacted_diff = redact_secrets(hunk.raw_text)
        if self._cloud_caller is not None:
            return self._cloud_caller(redacted_diff, hunk.file_path, risk)
        if not self.config.cloud_url or not self.config.cloud_api_key:
            return ""
        return _default_chat_call(
            self.config.cloud_url,
            self.config.cloud_model,
            self.config.cloud_api_key,
            redacted_diff,
            hunk.file_path,
            risk,
            self.config.timeout_seconds,
        )

    def review_diff(self, diff_text: str) -> HybridReviewReport:
        t0 = time.perf_counter()
        hunks = parse_unified_diff(diff_text)
        reviews: list[HunkReview] = []
        static_count = 0
        local_count = 0
        cloud_count = 0
        total_tokens = 0
        cloud_tokens = 0
        high_findings = 0
        medium_findings = 0

        cloud_ready = bool(self._cloud_caller or (self.config.cloud_url and self.config.cloud_api_key))
        local_ready = bool(self._local_caller or self.config.local_url)

        for hunk in hunks:
            ht0 = time.perf_counter()
            risk, findings = classify_hunk(hunk)
            toks = hunk.estimated_tokens
            total_tokens += toks
            high_findings += sum(1 for f in findings if f.severity == "HIGH")
            medium_findings += sum(1 for f in findings if f.severity == "MEDIUM")

            route = "static"
            ai_feedback = ""

            if self.config.mode == "static":
                static_count += 1
            elif risk == "HIGH" and self.config.mode == "hybrid" and cloud_ready:
                try:
                    ai_feedback = self._call_cloud(hunk, risk)
                    route = "cloud"
                    cloud_count += 1
                    cloud_tokens += toks
                except Exception as exc:  # noqa: BLE001
                    ai_feedback = f"(Cloud escalation unavailable: {exc}; local static findings preserved)"
                    static_count += 1
            elif (
                (risk in {"HIGH", "MEDIUM"} or (risk == "LOW" and self.config.review_low_locally))
                and self.config.mode in {"local", "hybrid"}
                and local_ready
            ):
                try:
                    ai_feedback = self._call_local(hunk, risk)
                    route = "local"
                    local_count += 1
                except Exception as exc:  # noqa: BLE001
                    ai_feedback = f"(Local LLM unavailable: {exc}; static findings preserved)"
                    static_count += 1
            else:
                static_count += 1

            reviews.append(
                HunkReview(
                    file_path=hunk.file_path,
                    new_start=hunk.new_start,
                    risk=risk,
                    route=route,
                    tokens=toks,
                    findings=findings,
                    ai_feedback=ai_feedback,
                    latency_ms=(time.perf_counter() - ht0) * 1000.0,
                )
            )

        saved = max(0, total_tokens - cloud_tokens)
        pct = int(round((saved / total_tokens) * 100)) if total_tokens > 0 else 100

        return HybridReviewReport(
            mode=self.config.mode,
            total_hunks=len(hunks),
            static_hunks=static_count,
            local_hunks=local_count,
            cloud_hunks=cloud_count,
            total_tokens=total_tokens,
            cloud_tokens_sent=cloud_tokens,
            cloud_tokens_saved=saved,
            cloud_savings_pct=pct,
            high_findings=high_findings,
            medium_findings=medium_findings,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            reviews=reviews,
        )
