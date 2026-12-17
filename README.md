# diff-guard

> **Stop paying frontier cloud prices to review README typos and lockfile churn—route 85%+ of your PR locally and escalate only high-risk hunks.**

**Zero-Dependency Hybrid Local + Cloud Pre-Push PR & Security Reviewer (CLI + Git Hook + CI)**

## The Problem

AI code review tools are either:
1. **Expensive SaaS bots (\$30–\$50/seat/month)** that ship your entire proprietary diff—including accidental `.env` secrets—straight to third-party servers, or
2. **Slow local-only scripts** that feed 15,000 tokens of lockfiles and docs into a small local model until your laptop fan takes off.

**`diff-guard`** fixes both with a **3-stage hybrid funnel** written in pure Python 3.10+ stdlib (**0 runtime dependencies**):
- **Stage 1 (`<1ms` Deterministic Static Gate):** Strips lockfile noise, catches hardcoded secrets, SQL injection, `shell=True`, `eval()`, XSS sinks, and `verify=False`, and classifies every hunk as `LOW`, `MEDIUM`, or `HIGH`.
- **Stage 2 (Local LLM — \$0/month):** Routes `MEDIUM` hunks (auth, middleware, complex edits) to your local **Ollama** or **LocalFoundry** endpoint.
- **Stage 3 (Secret-Redacted Cloud Escalation — Optional):** Escalates **only `HIGH`-risk hunks** to a frontier cloud API (OpenAI, Gemini, OpenRouter), **after** deterministically scrubbing all detected secrets (`[REDACTED_SECRET]`).

## Reproducible Benchmarks (10-Hunk PR, 500 Runs)

| Metric | Measured Result |
| :--- | :--- |
| **Static Scan + Hybrid Routing Overhead** | **`0.095 ms` p50** · `0.105 ms` p95 |
| **Cloud Token Reduction** | **79% saved locally** (`70` cloud tokens sent vs `335` total) |
| **Runtime Dependencies** | **0** (pure Python 3.10+ stdlib) |
| **Pre-Cloud Secret Redaction** | 100% deterministic (`[REDACTED_SECRET]`) |

Run it yourself: `PYTHONPATH=src python3 benchmarks/bench_diff_guard.py`

## 60-Second Quickstart

```bash
git clone https://github.com/yoursamitgupta/diff-guard.git
cd diff-guard
pip install -e ".[dev]"

# 1. Run instant zero-config demo
diff-guard demo

# 2. Review staged git changes locally (Ollama / LocalFoundry)
LOCAL_LLM_URL="http://127.0.0.1:11434/v1/chat/completions" \
  diff-guard scan --staged --mode local --fail-on-high

# 3. Hybrid mode: local for MEDIUM, redacted cloud ONLY for HIGH risk
LOCAL_LLM_URL="http://127.0.0.1:8090/v1/chat/completions" \
CLOUD_LLM_URL="https://api.openai.com/v1/chat/completions" \
CLOUD_API_KEY="your-key" \
  diff-guard scan --base main --mode hybrid --fail-on-high

# 4. Install as a pre-push git hook
diff-guard install-hook
```

## Architecture & Security

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md).
