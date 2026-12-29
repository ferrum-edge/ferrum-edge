#!/usr/bin/env python3
"""Validate first-party Markdown relative links, heading slugs, and table rows.

Checks first-party `*.md` files for relative file targets and `#fragment` anchors
using GitHub's heading-slug algorithm (GFM / html-pipeline TableOfContentsFilter):

1. lowercase
2. strip punctuation (keep Unicode word characters, hyphens, spaces, underscores)
3. spaces → hyphens
4. duplicate headings get `-1`, `-2`, …

A table row must not have text in more cells than its header. GitHub ends a cell
at every unescaped `|`, also inside a code span, and drops the cells beyond the
header, so the rest of such a row is missing from the rendered page.

External URLs (`http(s):`, `mailto:`, …) are ignored. Vendored and other
generated trees are excluded explicitly rather than skipped silently.

Usage:
  python3 -I .github/scripts/check_markdown_links.py --self-test
  python3 -I .github/scripts/check_markdown_links.py
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]

# Explicit exclusions — keep this list intentional and greppable.
# `.git/` is skipped so a local checkout never scans the object store; CI
# checkouts otherwise match first-party tracked Markdown under the root.
EXCLUDE_PREFIXES: tuple[str, ...] = (
    ".git/",
    "vendor/",
    "target/",
    "node_modules/",
)

FIXTURE_RELATIVE = Path("tests/fixtures/markdown_link_check/github_heading_slugs.md")

PUNCTUATION_RE = re.compile(r"[^\w\- ]", re.UNICODE)
ATX_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
INLINE_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)]+)\)")
INLINE_CODE_RE = re.compile(r"`([^`]+)`")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
HTML_TAG_RE = re.compile(r"<[^>]+>")
BOLD_RE = re.compile(r"(\*\*|__)(.+?)\1")
ITALIC_STAR_RE = re.compile(r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)")
CUSTOM_HEADING_ID_RE = re.compile(r"\s*\{#([A-Za-z0-9_-]+)\}\s*$")
GITHUB_LINE_FRAGMENT_RE = re.compile(r"^L\d+(?:-L\d+)?$")
FENCE_RE = re.compile(r"^(```|~~~)")
TABLE_DELIMITER_RE = re.compile(r"^\|\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?$")
# The marker that opens a fenced code block, without its info string.
CODE_FENCE_RE = re.compile(r"`{3,}(?=[^`]*$)|~{3,}")
# HTML that GitHub passes through up to its end marker, blank lines included.
RAW_HTML_RE = re.compile(r"<(!--|(?:pre|script|style|textarea)\b)", re.IGNORECASE)
# A line that starts another block, and so ends a table: a block quote, heading,
# HTML, footnote, list item, or thematic break.
BLOCK_START_RE = re.compile(
    r"[>#<]|\[\^|(?:[-+*]|\d{1,9}[.)])(?:\s|$)|([-_*])(?:\s*\1){2,}$"
)

_WHITESPACE_RUN_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class LinkRef:
    source: Path
    line: int
    target: str


@dataclass(frozen=True)
class LinkError:
    source: Path
    line: int
    target: str
    reason: str

    def format(self) -> str:
        rel = self.source.as_posix()
        return f"{rel}:{self.line}: unresolved target `{self.target}` ({self.reason})"


@dataclass(frozen=True)
class TableRowError:
    source: Path
    line: int
    cells: int
    columns: int

    def format(self) -> str:
        rel = self.source.as_posix()
        return (
            f"{rel}:{self.line}: table row has {self.cells} cells but its header has "
            f"{self.columns}; write a literal `|` inside a cell as `\\|`"
        )


def posix_rel(path: Path, root: Path = REPO_ROOT) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def is_excluded(rel_posix: str) -> bool:
    return any(rel_posix == prefix.rstrip("/") or rel_posix.startswith(prefix) for prefix in EXCLUDE_PREFIXES)


def is_nested_git_root(directory: Path) -> bool:
    """Return True when `directory` is the root of another Git checkout.

    A nested clone has a `.git/` directory; a linked worktree (for example an
    agent worktree under `.claude/worktrees/<name>/`) or a submodule has a
    `.git` file. Either way its contents belong to a different working tree,
    and the root-anchored `EXCLUDE_PREFIXES` no longer match inside it.
    """
    marker = directory / ".git"
    return marker.is_symlink() or marker.exists()


def first_party_markdown_files(root: Path = REPO_ROOT) -> list[Path]:
    """List first-party `*.md` files under root without process execution.

    Repository automation avoids dynamic process argv (for example
    `git -C <computed-root> ls-files`), so discovery walks the tree with
    explicit exclusions instead of shelling out. On a clean CI checkout this
    matches the tracked first-party Markdown set. Excluded directories and
    nested Git checkouts/worktrees are pruned rather than descended into.
    """

    root = root.resolve()
    files: list[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            rel = entry.relative_to(root).as_posix()
            if is_excluded(rel):
                continue
            # Never follow checkout symlinks. A directory link can escape the
            # repository or create a cycle, and a file link would make an
            # external Markdown document look first-party.
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if not is_nested_git_root(entry):
                    stack.append(entry)
                continue
            if entry.is_file() and entry.suffix.lower() == ".md":
                files.append(entry)
    return sorted(files)


def heading_plain_text(raw: str) -> str:
    """Approximate GFM heading text (code spans keep content; underscores stay)."""
    text = raw.strip()
    text = CUSTOM_HEADING_ID_RE.sub("", text)
    text = INLINE_CODE_RE.sub(r"\1", text)
    text = MD_IMAGE_RE.sub(r"\1", text)
    text = MD_LINK_RE.sub(r"\1", text)
    text = HTML_TAG_RE.sub("", text)
    text = BOLD_RE.sub(r"\2", text)
    text = ITALIC_STAR_RE.sub(r"\1", text)
    return text.strip()


def github_slug(text: str) -> str:
    slug = text.lower()
    slug = PUNCTUATION_RE.sub("", slug)
    return slug.replace(" ", "-")


def collect_heading_slugs(content: str) -> set[str]:
    seen: dict[str, int] = {}
    slugs: set[str] = set()
    in_fence = False
    for line in content.splitlines():
        if FENCE_RE.match(line.strip()):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = ATX_HEADING_RE.match(line)
        if not match:
            continue
        raw_heading = match.group(2).strip()
        custom = CUSTOM_HEADING_ID_RE.search(raw_heading)
        if custom:
            slugs.add(custom.group(1))
        base = github_slug(heading_plain_text(raw_heading))
        if not base:
            continue
        count = seen.get(base, 0)
        slug = base if count == 0 else f"{base}-{count}"
        seen[base] = count + 1
        slugs.add(slug)
    return slugs


def iter_inline_links(content: str, source: Path) -> Iterable[LinkRef]:
    in_fence = False
    for lineno, line in enumerate(content.splitlines(), 1):
        if FENCE_RE.match(line.strip()):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in INLINE_LINK_RE.finditer(line):
            yield LinkRef(source=source, line=lineno, target=match.group(2).strip())


def table_cells(row: str) -> list[str]:
    return row.replace("\\|", "\\").removeprefix("|").removesuffix("|").split("|")


def iter_table_row_errors(content: str, source: Path) -> Iterable[TableRowError]:
    """Yield table rows with text in a cell that the header has no column for.

    Only the plain layout is read: a blank line, then a header and a delimiter row
    that start with `|` at the same indentation, below that of a code block. A
    table in any other layout is skipped, because a missed row is better than an
    error for a row that GitHub renders in full.
    """
    fence = ""
    html_end = ""
    above = previous = ""
    # Column count and indentation of the table being read; 0 columns outside one.
    columns = table_indent = 0
    for lineno, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.expandtabs(4).rstrip()
        row = line.lstrip()
        indent = len(line) - len(row)
        if fence:
            if indent < 4 and row.startswith(fence) and not row.strip(fence[0]):
                fence = ""
            continue
        if html_end:
            if html_end in row.lower():
                html_end = ""
            continue
        if indent < 4:
            if opening := CODE_FENCE_RE.match(row):
                fence = opening.group()
            elif opening := RAW_HTML_RE.match(row):
                tag = opening.group(1).lower()
                end = "-->" if tag == "!--" else f"</{tag}>"
                html_end = "" if end in row.lower() else end
        if not row or indent != table_indent or fence or BLOCK_START_RE.match(row):
            columns = 0
        if columns:
            cells = table_cells(row)
            if any(cell.strip() for cell in cells[columns:]):
                yield TableRowError(source=source, line=lineno, cells=len(cells), columns=columns)
        elif (
            indent < 4
            and TABLE_DELIMITER_RE.match(row)
            and previous.startswith(" " * indent + "|")
            and not above
            and len(table_cells(previous.lstrip())) == len(table_cells(row))
        ):
            columns = len(table_cells(row))
            table_indent = indent
        above, previous = previous, line


def normalize_link_destination(raw: str) -> str | None:
    target = raw.strip()
    if not target or target in {"#", "/"}:
        return None
    if target.startswith("<") and ">" in target:
        target = target[1:].split(">", 1)[0].strip()
    else:
        target = _WHITESPACE_RUN_RE.split(target, maxsplit=1)[0]
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme in {"http", "https", "mailto", "ftp", "tel"}:
        return None
    if target.startswith("//"):
        return None
    return target


def check_file(
    path: Path,
    *,
    root: Path,
    slug_cache: dict[Path, set[str]],
) -> list[LinkError | TableRowError]:
    errors: list[LinkError | TableRowError] = []
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [
            LinkError(
                source=path,
                line=1,
                target=posix_rel(path, root),
                reason=f"unreadable: {exc}",
            )
        ]

    def slugs_for(target_path: Path) -> set[str]:
        cached = slug_cache.get(target_path)
        if cached is not None:
            return cached
        try:
            text = target_path.read_text(encoding="utf-8")
        except OSError:
            slug_cache[target_path] = set()
            return slug_cache[target_path]
        slug_cache[target_path] = collect_heading_slugs(text)
        return slug_cache[target_path]

    for ref in iter_inline_links(content, path):
        target = normalize_link_destination(ref.target)
        if target is None:
            continue

        file_part, frag = target, ""
        if "#" in target:
            file_part, frag = target.split("#", 1)
            frag = unquote(frag)

        if file_part == "":
            dest = path
        else:
            if file_part.startswith("/"):
                # Site-root paths are not first-party repo-relative links.
                continue
            dest = (path.parent / file_part).resolve()
            try:
                dest.relative_to(root.resolve())
            except ValueError:
                errors.append(
                    LinkError(ref.source, ref.line, target, "path escapes repository root")
                )
                continue
            if is_excluded(posix_rel(dest, root)):
                continue
            if not dest.exists():
                errors.append(LinkError(ref.source, ref.line, target, "missing file"))
                continue
            if dest.is_dir():
                continue
            if dest.suffix.lower() != ".md":
                # Non-markdown first-party files: existence only.
                continue

        if not frag or GITHUB_LINE_FRAGMENT_RE.fullmatch(frag):
            continue
        if frag not in slugs_for(dest):
            errors.append(
                LinkError(
                    ref.source,
                    ref.line,
                    target,
                    f"missing heading slug `#{frag}`",
                )
            )
    errors.extend(iter_table_row_errors(content, path))
    return errors


def check_repository(root: Path = REPO_ROOT) -> list[LinkError | TableRowError]:
    slug_cache: dict[Path, set[str]] = {}
    errors: list[LinkError | TableRowError] = []
    for path in first_party_markdown_files(root):
        errors.extend(check_file(path, root=root, slug_cache=slug_cache))
    return errors


def run_self_test(root: Path = REPO_ROOT) -> None:
    fixture = root / FIXTURE_RELATIVE
    if not fixture.is_file():
        raise AssertionError(f"missing regression fixture: {FIXTURE_RELATIVE.as_posix()}")

    content = fixture.read_text(encoding="utf-8")
    slugs = collect_heading_slugs(content)
    expected = {
        "markdown-link-check-github-slug-fixture",
        "punctuation-hello-world",
        "code-with-foo_bar-underscores",
        "name_with_underscores",
        "duplicate-heading",
        "duplicate-heading-1",
        "a-parens--ampersand",
    }
    missing = expected - slugs
    unexpected = slugs - expected
    if missing or unexpected:
        raise AssertionError(
            "fixture slug mismatch: "
            f"missing={sorted(missing)} unexpected={sorted(unexpected)} got={sorted(slugs)}"
        )

    # Punctuation, inline code, underscores, and duplicate suffix behavior.
    assert github_slug(heading_plain_text("Punctuation: Hello, World!")) == "punctuation-hello-world"
    assert (
        github_slug(heading_plain_text("Code with `foo_bar` underscores"))
        == "code-with-foo_bar-underscores"
    )
    assert github_slug(heading_plain_text("name_with_underscores")) == "name_with_underscores"
    assert github_slug(heading_plain_text("A (parens) & ampersand!")) == "a-parens--ampersand"

    errors = check_file(fixture, root=root, slug_cache={})
    if errors:
        details = "\n".join(err.format() for err in errors)
        raise AssertionError(f"fixture links must resolve:\n{details}")

    # Negative checks: broken fragment/file must report source file + line + target.
    synthetic = (
        "# Synthetic\n\n"
        "[missing file](./no-such-doc.md)\n"
        "[missing slug](#no-such-heading)\n"
    )
    with tempfile.TemporaryDirectory(prefix="md-link-check-") as tmp:
        synth_path = Path(tmp) / "synthetic.md"
        synth_path.write_text(synthetic, encoding="utf-8")
        synth_errors = check_file(synth_path, root=Path(tmp), slug_cache={})
    assert any(err.line == 3 and "missing file" in err.reason for err in synth_errors), (
        synth_errors
    )
    assert any(
        err.line == 4 and "missing heading slug" in err.reason for err in synth_errors
    ), synth_errors
    assert all(":" in err.format() and err.target in err.format() for err in synth_errors)

    # Each case follows a two-column header, so its first line is line 3.
    header = "| Key | Meaning |\n|---|---|\n"
    split = "| `a|b` | split |\n"
    row_cases: tuple[tuple[str, str, list[int]], ...] = (
        ("split row", split, [3]),
        ("escaped pipe", "| `a\\|b` | escaped |\n", []),
        ("escaped pipe in an extra cell", "| a | b | \\| |\n", [3]),
        ("empty extra cell", "| a | b | |\n", []),
        ("row after a one-cell row", "short\n" + split, [4]),
        ("block quote after the table", "> a | b | c\n" + split, []),
        ("list item after the table", "- a | b | c\n", []),
        ("text after the table", "\na | b | c\n", []),
        ("deeper code block after the table", "    a | b | c\n", []),
        ("fenced example", f"````text\n```\n\n{header}{split}````\n", []),
        ("commented-out table", f"<!--\n\n{header}{split}-->\n", []),
        ("table after a comment", f"<!-- note -->\n\n{header}{split}", [7]),
    )
    for name, body, expected_lines in row_cases:
        found = [err.line for err in iter_table_row_errors(header + body, fixture)]
        assert found == expected_lines, (name, found)

    # Discovery stays inside the checkout even when it contains a symlink to
    # an external Markdown tree. Directory symlinks must not be traversed.
    with tempfile.TemporaryDirectory(prefix="md-link-discovery-") as tmp:
        temp_root = Path(tmp)
        repo = temp_root / "repo"
        external = temp_root / "external"
        repo.mkdir()
        external.mkdir()
        first_party = (repo / "README.md").resolve()
        first_party.write_text("# First party\n", encoding="utf-8")
        (external / "outside.md").write_text("# Outside\n", encoding="utf-8")
        (repo / "external-link").symlink_to(external, target_is_directory=True)
        discovered = first_party_markdown_files(repo)
    assert discovered == [first_party], discovered

    # Discovery canonicalizes the repository root; a root reached through a
    # symlink alias (for example macOS `/var` → `/private/var`) must return
    # the same resolved first-party markdown set.
    with tempfile.TemporaryDirectory(prefix="md-link-canonical-") as tmp:
        temp_root = Path(tmp)
        canonical_repo = temp_root / "repo"
        canonical_repo.mkdir()
        only_md = (canonical_repo / "notes.md").resolve()
        only_md.write_text("# Notes\n", encoding="utf-8")
        via_canonical = first_party_markdown_files(canonical_repo)
        assert via_canonical == [only_md], via_canonical
        alias = temp_root / "alias"
        try:
            alias.symlink_to(canonical_repo, target_is_directory=True)
        except OSError:
            pass
        else:
            via_alias = first_party_markdown_files(alias)
            assert via_alias == via_canonical, (via_alias, via_canonical)

    # Nested Git checkouts are not first-party documentation. A linked
    # worktree (`.git` file) or nested clone (`.git/` directory) inside the
    # checkout is pruned, including its `vendor/`/`target/` trees, which the
    # root-anchored exclusions would otherwise miss.
    with tempfile.TemporaryDirectory(prefix="md-link-nested-") as tmp:
        repo = Path(tmp).resolve()
        main_readme = repo / "README.md"
        main_readme.write_text("# Main repository\n", encoding="utf-8")
        broken = "# Vendored\n[missing](./not-in-vendored-package.md)\n"
        worktree = repo / ".claude" / "worktrees" / "worker"
        (worktree / "vendor" / "package").mkdir(parents=True)
        (worktree / ".git").write_text(
            "gitdir: /unused/common/git/worktrees/worker\n", encoding="utf-8"
        )
        (worktree / "README.md").write_text(broken, encoding="utf-8")
        (worktree / "vendor" / "package" / "README.md").write_text(broken, encoding="utf-8")
        clone = repo / "scratch" / "clone"
        (clone / ".git").mkdir(parents=True)
        (clone / "target").mkdir()
        (clone / "target" / "doc.md").write_text(broken, encoding="utf-8")
        # A first-party directory without a `.git` marker is still scanned.
        (repo / "docs").mkdir()
        docs_page = repo / "docs" / "page.md"
        docs_page.write_text("# Page\n[home](../README.md)\n", encoding="utf-8")
        nested_discovered = first_party_markdown_files(repo)
        nested_errors = check_repository(repo)
    assert nested_discovered == sorted([main_readme, docs_page]), nested_discovered
    assert nested_errors == [], [err.format() for err in nested_errors]
    print("markdown link-check self-test passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run the GitHub-slug regression fixture and exit",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root (default: inferred from script location)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if args.self_test:
        try:
            run_self_test(root)
        except AssertionError as exc:
            print(f"::error::{exc}", file=sys.stderr)
            return 1
        return 0

    errors = check_repository(root)
    if not errors:
        checked = len(first_party_markdown_files(root))
        print(
            f"Checked {checked} first-party Markdown files; "
            "all first-party relative links and GitHub heading slugs resolved, "
            "and no checked table row has text beyond its header."
        )
        return 0

    for err in errors:
        print(f"::error file={err.source.as_posix()},line={err.line}::{err.format()}")
    print(
        f"markdown link-check failed with {len(errors)} problem(s)",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
