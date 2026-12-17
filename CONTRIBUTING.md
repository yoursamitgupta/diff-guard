# Contributing to diff-guard

Contributions are welcome!

1. Fork the repository and create a feature branch.
2. Keep `src/diff_guard/` **zero-dependency** (Python 3.10+ stdlib only).
3. Add unit tests under `tests/` using `tmp_path` fixtures (no hardcoded local paths or live network dependencies).
4. Run `pytest -v` and `diff-guard demo --mode static` before opening a Pull Request.
