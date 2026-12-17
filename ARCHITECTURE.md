# Architecture

`diff-guard` uses a 3-stage funnel so 80–90% of a pull request never touches a paid cloud API:

```text
git diff ──▶ [Parser] (skips lockfiles & binary noise)
                │
                ▼
     [Stage 1: <1ms Deterministic Scanner]
       • Secrets (API keys, AWS, GitHub, PEM)
       • SQLi, shell=True, eval/exec, XSS, verify=False
       • Risk Classification: LOW | MEDIUM | HIGH
                │
       ┌────────┼──────────────┐
       ▼        ▼              ▼
     [LOW]   [MEDIUM]       [HIGH]
   Static OK  Stage 2       Stage 3 (Optional)
   (0 tok)   Local LLM     redact_secrets() ──▶ Cloud LLM
             (Ollama /     (OpenAI / Gemini / OpenRouter)
             LocalFoundry)
```

## Key Modules
- `src/diff_guard/parser.py`: Zero-dependency unified diff parser + lockfile filter.
- `src/diff_guard/scanner.py`: Sub-millisecond regex & heuristic risk classifier + `redact_secrets()`.
- `src/diff_guard/router.py`: Hybrid routing engine & cloud token-savings calculator.
- `src/diff_guard/cli.py`: `demo`, `scan`, and `install-hook` commands.
