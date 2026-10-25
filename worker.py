"""Offline static analysis of a bounded tar stream."""
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

RULES = {
    "download-to-shell": r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b",
    "credential-path": r"(?:~/|\$HOME/)\.(?:ssh|aws)/",
    "encoded-execution": r"\b(?:eval|exec)\s*\(.*(?:base64|atob)\b",
}
SKILL_RULES = {
    "instruction-override": r"ignore\s+(?:all\s+)?(?:prior|previous|system)\s+instructions",
    "hidden-unicode": r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]",
    "broad-tools": r"^\s*allowed-tools:.*(?:\*|\bBash\b)",
}
MAX_BYTES = 64 * 1024 * 1024


def unpack(root):
    total = 0
    files = []
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
        for member in archive:
            if member.isdir():
                continue
            total += member.size
            if (not member.isfile() or member.size < 0 or total > MAX_BYTES
                    or len(files) >= 5000 or member.name.startswith("/")
                    or ".." in member.name.split("/") or "\\" in member.name):
                raise ValueError("unsupported archive")
            path = root / member.name
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open("xb") as target:
                target.write(archive.extractfile(member).read())
            files.append(path)
    return files


def scan(root, files):
    findings = []
    skipped = 0
    for path in files:
        if path.stat().st_size > 2 * 1024 * 1024:
            skipped += 1
            continue
        try:
            content = path.read_text(encoding="utf-8-sig")
        except UnicodeError:
            skipped += 1
            continue
        rules = RULES.copy()
        if path.name.lower() == "skill.md":
            rules.update(SKILL_RULES)
        if path.name == "package.json":
            rules["install-hook"] = r'"(?:preinstall|install|postinstall)"\s*:'
        for number, line in enumerate(content.splitlines(), 1):
            for rule, pattern in rules.items():
                if re.search(pattern, line, re.I):
                    findings.append(dict(rule=rule, file=str(path.relative_to(root)), line=number))
                    if len(findings) >= 500:
                        return findings, skipped, False

    report = Path("/tmp/leaks.json")
    result = subprocess.run(
        ["gitleaks", "dir", str(root), "--redact=100", "--no-banner",
         "--report-path", str(report), "--ignore-gitleaks-allow",
         "--gitleaks-ignore-path", "/dev/null"],
        cwd="/app", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if result.returncode not in (0, 1) or not report.is_file():
        return findings, skipped, False
    leaks = json.loads(report.read_bytes())
    for leak in leaks:
        name = Path(leak["File"])
        if name.is_absolute():
            name = name.relative_to(root)
        findings.append(dict(rule="secret/" + leak["RuleID"], file=str(name), line=leak["StartLine"]))
    return findings[:500], skipped, len(findings) <= 500 and bool(leaks) == bool(result.returncode)


if __name__ == "__main__":
    directory = Path("/tmp/input")
    directory.mkdir()
    paths = unpack(directory)
    hits, omitted, finished = scan(directory, paths)
    report = dict(findings=hits, files=len(paths), skipped=omitted,
                  complete=finished and bool(paths) and not omitted)
    while len(json.dumps(report)) >= 1024 * 1024:
        report["complete"] = False
        del hits[len(hits) // 2:]
    print(json.dumps(report))
