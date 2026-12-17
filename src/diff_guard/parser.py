"""Zero-dependency unified git diff parser with lockfile noise filtering."""

from __future__ import annotations

from dataclasses import dataclass, field
import re


IGNORED_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "pubspec.lock",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "gemfile.lock",
}

IGNORED_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".ico")

_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")


@dataclass
class DiffHunk:
    file_path: str
    old_start: int
    new_start: int
    header_context: str
    raw_lines: list[str] = field(default_factory=list)
    added_lines: list[str] = field(default_factory=list)
    removed_lines: list[str] = field(default_factory=list)

    @property
    def raw_text(self) -> str:
        return "\n".join(self.raw_lines)

    @property
    def estimated_tokens(self) -> int:
        text = self.raw_text
        return max(1, (len(text) + 3) // 4) if text else 0


def is_ignored_file(file_path: str) -> bool:
    lower = file_path.strip().lower()
    base = lower.rsplit("/", 1)[-1]
    if base in IGNORED_FILENAMES:
        return True
    return any(lower.endswith(sfx) for sfx in IGNORED_SUFFIXES)


def parse_unified_diff(diff_text: str, *, skip_ignored: bool = True) -> list[DiffHunk]:
    """Parses `git diff` unified output into structured DiffHunk objects."""
    hunks: list[DiffHunk] = []
    current_file = ""
    current_hunk: DiffHunk | None = None

    def flush() -> None:
        nonlocal current_hunk
        if current_hunk is not None and current_hunk.file_path:
            if not (skip_ignored and is_ignored_file(current_hunk.file_path)):
                hunks.append(current_hunk)
        current_hunk = None

    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git "):
            flush()
            parts = line.split()
            if len(parts) >= 4:
                current_file = parts[3].removeprefix("b/")
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target != "/dev/null":
                current_file = target.removeprefix("b/")
            continue
        if line.startswith("--- "):
            continue

        m = _HUNK_HEADER_RE.match(line)
        if m:
            flush()
            current_hunk = DiffHunk(
                file_path=current_file,
                old_start=int(m.group(1)),
                new_start=int(m.group(3)),
                header_context=m.group(5).strip(),
                raw_lines=[line],
            )
            continue

        if current_hunk is not None:
            current_hunk.raw_lines.append(line)
            if line.startswith("+") and not line.startswith("+++"):
                current_hunk.added_lines.append(line[1:])
            elif line.startswith("-") and not line.startswith("---"):
                current_hunk.removed_lines.append(line[1:])

    flush()
    return hunks
