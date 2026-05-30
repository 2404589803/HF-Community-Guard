"""Load scan targets into a normalized ``FileChange`` representation.

Two input modes are supported, both fully local:

* A unified diff / patch file (``.diff`` / ``.patch``) -- the high-value path,
  because it isolates exactly what a PR *adds*.
* A directory tree -- treats every file as "added" so the same scanners work
  for a freshly cloned repo or Space.
"""

from __future__ import annotations

import json
import os
import subprocess
import re
from html import unescape
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import quote, unquote, urlparse
from urllib.request import Request, urlopen

# Files we never scan as code; reduces noise and avoids huge binaries.
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
_BINARY_HINT_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".gz", ".7z",
    ".bin", ".safetensors", ".pt", ".pth", ".onnx", ".gguf", ".ckpt", ".h5",
}
_TEXT_HINT_EXTS = {
    "",
    ".txt", ".md", ".rst", ".py", ".pyw", ".sh", ".bash", ".zsh",
    ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".dockerfile",
    ".js", ".ts", ".tsx", ".jsx", ".html", ".css", ".csv",
}
_MAX_FILE_BYTES = 2_000_000
_MAX_REMOTE_FILES = 200
_MAX_REMOTE_BYTES = 1_000_000


@dataclass
class AddedLine:
    """A single added line with its 1-based line number in the new file."""

    number: int
    text: str


@dataclass
class FileChange:
    """Normalized view of one changed/added file.

    For diffs, ``added_lines`` holds only the inserted lines. For directory
    scans, every line is treated as added so the same rules apply.
    """

    path: str
    added_lines: list[AddedLine] = field(default_factory=list)
    is_new_file: bool = False

    @property
    def added_text(self) -> str:
        return "\n".join(al.text for al in self.added_lines)

    @property
    def ext(self) -> str:
        return os.path.splitext(self.path)[1].lower()

    @property
    def basename(self) -> str:
        return os.path.basename(self.path)


def _looks_binary(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in _BINARY_HINT_EXTS


def load_from_diff(diff_text: str) -> list[FileChange]:
    """Parse a unified diff into per-file added lines.

    Handles standard ``git diff`` output: ``diff --git`` headers,
    ``+++ b/<path>`` target paths, and ``@@`` hunk markers to track line
    numbers in the new file.
    """

    changes: list[FileChange] = []
    current: Optional[FileChange] = None
    new_line_no = 0

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git"):
            current = None
            continue

        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current = None
                continue
            # Strip a leading "b/" prefix produced by git.
            if target.startswith("b/"):
                target = target[2:]
            current = FileChange(path=target)
            changes.append(current)
            continue

        if raw.startswith("--- "):
            # Track whether the source was /dev/null (new file).
            if current is not None and raw.strip() == "--- /dev/null":
                current.is_new_file = True
            continue

        if raw.startswith("@@"):
            # Format: @@ -a,b +c,d @@
            new_line_no = _parse_hunk_new_start(raw)
            continue

        if current is None:
            continue

        if raw.startswith("+") and not raw.startswith("+++"):
            current.added_lines.append(AddedLine(number=new_line_no, text=raw[1:]))
            new_line_no += 1
        elif raw.startswith("-"):
            # Removed line: does not advance the new-file counter.
            continue
        else:
            # Context line.
            new_line_no += 1

    return changes


def _parse_hunk_new_start(hunk: str) -> int:
    try:
        plus = hunk.split("+", 1)[1]
        nums = plus.split("@@", 1)[0].strip()
        start = nums.split(",", 1)[0]
        return int(start)
    except (IndexError, ValueError):
        return 1


def load_from_directory(root: str) -> list[FileChange]:
    """Walk a directory and treat each text file as fully added."""

    changes: list[FileChange] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _looks_binary(rel):
                continue
            try:
                if os.path.getsize(full) > _MAX_FILE_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            change = FileChange(
                path=rel,
                added_lines=[AddedLine(i + 1, t) for i, t in enumerate(lines)],
                is_new_file=True,
            )
            changes.append(change)
    return changes


def load_target(path: str) -> list[FileChange]:
    """Auto-detect whether ``path`` is a diff file or a directory."""

    if path.startswith(("https://", "http://")):
        return load_from_url(path)
    if os.path.isdir(path):
        return load_from_directory(path)
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.endswith((".diff", ".patch")) or text.lstrip().startswith(
            ("diff --git", "--- ", "Index: ")
        ):
            return load_from_diff(text)
        # A single non-diff file: scan it directly.
        lines = text.splitlines()
        return [
            FileChange(
                path=os.path.basename(path),
                added_lines=[AddedLine(i + 1, t) for i, t in enumerate(lines)],
                is_new_file=True,
            )
        ]
    raise FileNotFoundError(f"Target not found: {path}")


def load_from_url(url: str) -> list[FileChange]:
    """Fetch a public URL and scan its visible text or repository files.

    Hugging Face repository URLs are expanded to repository-level scans. A
    discussion URL also includes the visible discussion page text, so community
    abuse signals are not lost.
    """

    hf_repo = parse_hf_repo_url(url)
    if hf_repo:
        return load_from_hf_repo_url(url, hf_repo)

    return [_load_single_url_page(url)]


def load_from_hf_repo_url(url: str, repo: "HfRepoRef") -> list[FileChange]:
    """Load visible page text plus text-like files from a public HF repo."""

    changes: list[FileChange] = []
    if "/discussions/" in url or "/posts/" in url:
        changes.append(_load_single_url_page(url))

    metadata = _fetch_json(repo.api_url)
    siblings = metadata.get("siblings", [])
    for sibling in siblings[:_MAX_REMOTE_FILES]:
        filename = sibling.get("rfilename")
        if not filename or not _is_remote_text_file(filename):
            continue
        try:
            content = _fetch_text(repo.raw_url(filename), max_bytes=_MAX_REMOTE_BYTES)
        except OSError:
            continue
        lines = content.splitlines()
        changes.append(
            FileChange(
                path=f"{repo.display_id}/{filename}",
                added_lines=[AddedLine(i + 1, t) for i, t in enumerate(lines)],
                is_new_file=True,
            )
        )
    return changes


@dataclass(frozen=True)
class HfRepoRef:
    """Parsed Hugging Face repository reference."""

    repo_type: str
    namespace: str
    name: str

    @property
    def repo_id(self) -> str:
        if not self.namespace:
            return self.name
        return f"{self.namespace}/{self.name}"

    @property
    def display_id(self) -> str:
        if self.repo_type == "model":
            return self.repo_id
        return f"{self.repo_type}s/{self.repo_id}"

    @property
    def api_url(self) -> str:
        quoted = quote(self.repo_id, safe="/")
        if self.repo_type == "space":
            return f"https://huggingface.co/api/spaces/{quoted}"
        if self.repo_type == "dataset":
            return f"https://huggingface.co/api/datasets/{quoted}"
        return f"https://huggingface.co/api/models/{quoted}"

    def raw_url(self, filename: str) -> str:
        quoted_name = quote(filename, safe="/")
        if self.repo_type == "space":
            return f"https://huggingface.co/spaces/{self.repo_id}/resolve/main/{quoted_name}"
        if self.repo_type == "dataset":
            return f"https://huggingface.co/datasets/{self.repo_id}/resolve/main/{quoted_name}"
        return f"https://huggingface.co/{self.repo_id}/resolve/main/{quoted_name}"


def parse_hf_repo_url(url: str) -> HfRepoRef | None:
    """Parse a Hugging Face model/dataset/Space URL into a repository ref."""

    parsed = urlparse(url)
    if parsed.netloc.lower() != "huggingface.co":
        return None
    parts = [unquote(p) for p in parsed.path.strip("/").split("/") if p]
    if not parts:
        return None

    if parts[0] == "spaces" and len(parts) >= 3:
        return HfRepoRef("space", parts[1], parts[2])
    if parts[0] == "datasets" and len(parts) >= 3:
        return HfRepoRef("dataset", parts[1], parts[2])
    if parts[0] == "datasets" and len(parts) == 2:
        return HfRepoRef("dataset", "", parts[1])
    if parts[0] in {"models", "collections", "docs"}:
        return None
    if len(parts) == 1:
        return HfRepoRef("model", "", parts[0])
    return HfRepoRef("model", parts[0], parts[1])


def _load_single_url_page(url: str) -> FileChange:
    request = Request(url, headers={"User-Agent": "hf-community-guard/0.1"})
    with urlopen(request, timeout=20) as response:
        raw = response.read().decode("utf-8", errors="replace")
    text = _html_to_text(raw)
    lines = text.splitlines()
    return FileChange(
        path=url,
        added_lines=[AddedLine(i + 1, t) for i, t in enumerate(lines)],
        is_new_file=True,
    )


def _fetch_json(url: str) -> dict:
    text = _fetch_text(url, max_bytes=_MAX_REMOTE_BYTES)
    return json.loads(text)


def _fetch_text(url: str, max_bytes: int) -> str:
    request = Request(url, headers={"User-Agent": "hf-community-guard/0.1"})
    with urlopen(request, timeout=20) as response:
        raw = response.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise OSError(f"Remote file too large: {url}")
    return raw.decode("utf-8", errors="replace")


def _is_remote_text_file(filename: str) -> bool:
    if _looks_binary(filename):
        return False
    ext = os.path.splitext(filename)[1].lower()
    basename = os.path.basename(filename).lower()
    return ext in _TEXT_HINT_EXTS or basename in {
        "readme", "license", "dockerfile", "requirements.txt", "makefile",
    }


def _html_to_text(raw: str) -> str:
    raw = re.sub(r"(?is)<(script|style).*?</\1>", "\n", raw)
    raw = re.sub(r"(?is)<[^>]+>", "\n", raw)
    raw = unescape(raw)
    return "\n".join(line.strip() for line in raw.splitlines() if line.strip())


def load_from_git_diff(base: str = "HEAD") -> list[FileChange]:
    """Load changes from `git diff`.

    This is the professional/default CI path. It keeps scanning local and
    avoids needing GitHub/HF credentials.
    """

    proc = subprocess.run(
        ["git", "diff", "--no-ext-diff", "--unified=0", base],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff failed")
    return load_from_diff(proc.stdout)


def iter_by_extension(changes: Iterable[FileChange], exts: set[str]) -> list[FileChange]:
    return [c for c in changes if c.ext in exts]
