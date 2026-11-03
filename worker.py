"""Offline static analysis of a bounded tar stream."""
import ast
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


def contextual_checks(path, content):
    if path.name.lower() == "skill.md" and content.startswith("---"):
        header, separator, _ = content[3:].partition("\n---")
        if separator:
            in_tools = False
            for number, line in enumerate(header.splitlines(), 1):
                if line and not line[0].isspace() and not line.startswith("-"):
                    in_tools = line.startswith("allowed-tools:")
                value = line.split("#")[0]
                if in_tools and re.search(r"\*|\bBash\b(?!\()|\b(?:Write|Edit)\b", value):
                    yield "broad-tools", number
    if path.suffix == ".py":
        for node in ast.walk(ast.parse(content)):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in ("eval", "exec") and node.args
                    and not isinstance(node.args[0], ast.Constant)):
                yield "dynamic-python", node.lineno


def semgrep(root):
    result = subprocess.run([
        "semgrep", "scan", "--config=/app/rules.yml", "--json", "--jobs=1",
        "--metrics=off", "--disable-version-check", "--no-git-ignore",
        "--disable-nosem", "--no-rewrite-rule-ids", "--max-target-bytes=2097152", ".",
    ], cwd=root, capture_output=True)
    if result.returncode:
        return [], False
    data = json.loads(result.stdout)
    hits = [dict(rule=hit["check_id"], file=hit["path"], line=hit["start"]["line"])
            for hit in data["results"]]
    return hits, not data["errors"]


def scan(root, files, pins):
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
        relative = str(path.relative_to(root))
        try:
            for rule, line in contextual_checks(path, content):
                findings.append(dict(rule=rule, file=relative, line=line))
        except (SyntaxError, RecursionError, ValueError):
            skipped += 1
        if path.name == "requirements.txt":
            for line, value in enumerate(content.splitlines(), 1):
                match = re.fullmatch(r"([\w.-]{1,100})==([\w.+!-]{1,80})", value.split("#")[0].strip(), re.ASCII)
                if match and len(pins) < 101:
                    pins.append([*match.groups(), relative, line])
        rules = RULES.copy()
        if path.suffix not in (".sh", ".bash", ".ps1") and path.name not in ("package.json", "SKILL.md"):
            del rules["download-to-shell"]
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
    success = bool(leaks) == bool(result.returncode)
    if any(path.suffix in {".py", ".js", ".jsx", ".ts", ".tsx"} for path in files):
        matches, valid = semgrep(root)
        findings.extend(matches)
        success = success and valid
    return findings[:500], skipped, len(findings) <= 500 and success


if __name__ == "__main__":
    directory = Path("/tmp/input")
    directory.mkdir()
    paths = unpack(directory)
    pins = []
    hits, omitted, finished = scan(directory, paths, pins)
    report = dict(findings=hits, files=len(paths), skipped=omitted, pins=pins,
                  complete=finished and bool(paths) and not omitted)
    while hits and len(json.dumps(report)) >= 1024 * 1024:
        report["complete"] = False
        del hits[len(hits) // 2:]
    print(json.dumps(report))
