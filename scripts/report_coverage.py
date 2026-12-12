"""Summarize Windows LCOV reports against zero-context Git diff hunks."""

import re
from collections import defaultdict
from pathlib import Path

TARGET = 80
OUTPUT = Path("target/coverage")


def changed_ranges(diff):
    """Track new-side ranges without allocating one object per changed line."""
    ranges = defaultdict(list)
    path = None
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = None
            in_hunk = False
        elif not in_hunk and line.startswith("+++ b/"):
            path = line[6:].rstrip("\t")
        elif path and line.startswith("@@ "):
            in_hunk = True
            start, _, count = line.split()[2].removeprefix("+").partition(",")
            first = int(start)
            ranges[path].append(range(first, first + int(count or 1)))
    return ranges


def read_lcov(report):
    """Count a line once even when multiple records contribute hits."""
    files = defaultdict(dict)
    path = None
    for line in report.splitlines():
        if line.startswith("SF:"):
            path = line[3:].replace("\\", "/")
            if not re.fullmatch(r"(?:crates|scripts)/[\w./-]+", path) or ".." in path.split("/"):
                raise ValueError("Expected a repository-relative coverage path")
        elif line.startswith("DA:"):
            if not path:
                raise ValueError("Missing LCOV source path")
            number, hits, *_ = line[3:].split(",")
            files[path][int(number)] = int(hits) > 0 or files[path].get(int(number), False)
        elif line == "end_of_record":
            path = None
    if not files:
        raise ValueError("No executable lines in coverage report")
    return files


def percentage(hits):
    if not hits:
        return "N/A"
    return f"{sum(hits)}/{len(hits)} ({sum(hits) / len(hits):.2%})"


def summarize(reports, changed):
    rows = ["| Scope | All executable lines | Changed executable lines |", "| --- | ---: | ---: |"]
    details = []
    delta = []
    for language, files in reports.items():
        total = []
        new = []
        for path, lines in sorted(files.items()):
            hits = list(lines.values())
            ranges = changed.get(path, [])
            edited = [hit for number, hit in lines.items() if any(number in span for span in ranges)]
            total.extend(hits)
            new.extend(edited)
            details.append(f"| `{path}` | {percentage(hits)} | {percentage(edited)} |")
        rows.append(f"| **{language}** | {percentage(total)} | {percentage(new)} |")
        delta.extend(new)
    passed = sum(delta) * 100 >= TARGET * len(delta)
    result = "passed" if passed else "failed"
    if not delta:
        result = "no changed executable lines measured"
    heading = f"## Windows line coverage\n\nChanged lines: {percentage(delta)}. Target {TARGET}% ({result})."
    return "\n".join([heading, "", *rows, *details, ""]), passed


def main():
    reports = {}
    for language in ("Rust", "Python"):
        path = OUTPUT / f"{language.lower()}.lcov"
        report = path.read_text(encoding="utf-8")
        reports[language] = read_lcov(report)
        # Linux scanners need checkout-relative paths with forward slashes.
        normalized = [line.replace("\\", "/") if line.startswith("SF:") else line
                      for line in report.splitlines()]
        path.write_text("\n".join(normalized) + "\n", encoding="utf-8", newline="\n")
    diff = (OUTPUT / "changes.diff").read_text(encoding="utf-8", errors="replace")
    summary, passed = summarize(reports, changed_ranges(diff))
    (OUTPUT / "summary.md").write_text(summary, encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
