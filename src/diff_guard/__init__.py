"""diff-guard: Hybrid local + cloud pre-push PR & security reviewer."""

from .parser import DiffHunk, parse_unified_diff
from .router import HybridReviewReport, HybridReviewer, HunkReview, ReviewConfig
from .scanner import Finding, classify_hunk, redact_secrets

__version__ = "0.1.0"

__all__ = [
    "DiffHunk",
    "Finding",
    "HunkReview",
    "HybridReviewReport",
    "HybridReviewer",
    "ReviewConfig",
    "classify_hunk",
    "parse_unified_diff",
    "redact_secrets",
]
