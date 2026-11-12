"""GitGuard command-line scanner."""
import argparse
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import tarfile
import uuid
from contextlib import closing
from pathlib import Path
from urllib.request import urlopen

LIMIT = 64 * 1024 * 1024
from analysis_rules import check_advisories, describe

IMAGE = "gitguard-worker:2"


def local_snapshot(root):
    if not root.is_dir():
        raise ValueError("Expected a skill directory")
    output = io.BytesIO()
    count = 0
    with tarfile.open(fileobj=output, mode="w") as archive:
        def check_error(error):
            raise error

        for folder, dirs, names in os.walk(root, onerror=check_error):
            for name in sorted(dirs + names):
                path = Path(folder) / name
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                    raise ValueError("Links and reparse points are unsupported")
                if stat.S_ISDIR(info.st_mode):
                    continue
                count += 1
                if not stat.S_ISREG(info.st_mode) or count > 5000 or output.tell() + info.st_size > LIMIT:
                    raise ValueError("Unsupported input or snapshot limit exceeded")
                entry = tarfile.TarInfo(path.relative_to(root).as_posix())
                entry.size = info.st_size
                with path.open("rb") as stream:
                    archive.addfile(entry, stream)
            dirs.sort()
    data = output.getvalue()
    return hashlib.sha256(data).hexdigest(), data


def github_snapshot(url):
    match = re.fullmatch(r"https://github\.com/([\w-]+/[\w.-]+)/?", url, re.ASCII)
    if not match or match[1].split("/")[1] in (".", ".."):
        raise ValueError("Expected https://github.com/owner/repo")
    repo = match[1].removesuffix(".git")
    with urlopen(f"https://api.github.com/repos/{repo}/commits/HEAD", timeout=20) as response:
        payload = json.loads(response.read(8 * 1024 * 1024))
    revision = payload.get("sha") if isinstance(payload, dict) else None
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid commit")

    def download():
        with urlopen(f"https://codeload.github.com/{repo}/tar.gz/{revision}", timeout=30) as response:
            data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("Archive exceeds 64 MiB")
        return data

    return revision, download


def validate(raw):
    if len(raw) > 1024 * 1024:
        raise ValueError("Report too large")
    report = json.loads(raw)
    if not isinstance(report, dict) or not isinstance(report.get("pins"), list) or len(report["pins"]) > 101:
        raise ValueError("Invalid dependencies")
    for pin in report["pins"]:
        if (not isinstance(pin, list) or len(pin) != 4 or type(pin[3]) is not int
                or not all(isinstance(value, str) for value in pin[:3])
                or not re.fullmatch(r"[\w.-]{1,100}", pin[0], re.ASCII)
                or not re.fullmatch(r"[\w.+!-]{1,80}", pin[1], re.ASCII)):
            raise ValueError("Invalid dependency")
    if (set(report) != {"files", "skipped", "complete", "findings", "pins"}
            or type(report["complete"]) is not bool
            or any(type(report[k]) is not int for k in ("files", "skipped"))
            or not 0 <= report["skipped"] <= report["files"] <= 5000
            or (report["complete"] and (report["skipped"] or not report["files"]))
            or not isinstance(report["findings"], list) or len(report["findings"]) > 500):
        raise ValueError("Invalid scan report")
    for item in report["findings"]:
        if (not isinstance(item, dict) or set(item) != {"rule", "file", "line"}
                or type(item["line"]) is not int or item["line"] < 1
                or not isinstance(item["file"], str) or not isinstance(item["rule"], str)):
            raise ValueError("Invalid finding")
    return report


def docker_scan(image, data):
    name = "gitguard-" + uuid.uuid4().hex
    command = [
        "docker", "run", "--rm", "-i", "--name", name, "--network=none",
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--memory=512m", "--cpus=2", "--pids-limit=64",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=128m,mode=1777", image,
    ]
    try:
        result = subprocess.run(command, input=data, capture_output=True, timeout=90)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=10)
        raise
    if result.returncode:
        raise ValueError("Worker failed. Check Docker availability and snapshot limits")
    return validate(result.stdout)


def scan(source, revision, data):
    image = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE],
        stderr=subprocess.PIPE, timeout=15, text=True,
    ).strip()
    base = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".cache") / "gitguard"
    base.mkdir(exist_ok=True, parents=True)
    key = json.dumps([source, revision, image, 1])
    with closing(sqlite3.connect(base / "reports.db")) as db:
        db.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, body TEXT)")
        row = db.execute("SELECT body FROM reports WHERE id=?", (key,)).fetchone()
        if row:
            return validate(row[0]), True
        report = docker_scan(image, data())
        if report["complete"]:
            db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?)", (key, json.dumps(report)))
            db.commit()
        return report, False


def main():
    parser = argparse.ArgumentParser(prog="gitguard")
    parser.add_argument("command", choices=["scan-skill", "scan"])
    parser.add_argument("source")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--osv", action="store_true", help="Send exact PyPI pins to OSV")
    args = parser.parse_args()
    result = dict(source=args.source, verdict="Incomplete", complete=False, findings=[])
    try:
        if args.command == "scan":
            revision, download = github_snapshot(args.source)
            result["scope"] = "GitHub source archive"
        else:
            revision, snapshot = local_snapshot(Path(args.source))
            def download():
                return snapshot

        result["revision"] = revision
        report, cached = scan(args.source, revision, download)
        pins = report.pop("pins")
        result["pinned_dependencies"] = len(pins)
        if args.osv:
            try:
                check_advisories(report, pins)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                result["error"] = "OSV check incomplete. Check connectivity and exact PyPI pins (1–100)."
                report["complete"] = False
        report["findings"] = [describe(item) for item in report["findings"]]
        result.update(report, cached=cached, osv=args.osv)
        if report["complete"]:
            result["verdict"] = "Review required" if report["findings"] else "No findings"
    except subprocess.CalledProcessError:
        result["error"] = "Start Docker and build gitguard-worker:2"
    except subprocess.TimeoutExpired:
        result["error"] = "Docker timed out"
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, tarfile.TarError) as error:
        result["error"] = str(error)
    if args.json:
        print(json.dumps(result))
    else:
        print(result["verdict"], result.get("scope", "Local snapshot"), result.get("revision", ""))
        if "error" in result:
            print(ascii(result["error"]))
        else:
            print("Files:", result["files"], "Skipped:", result["skipped"], "Cached:", result["cached"])
        for hit in result["findings"]:
            print(f"{hit['severity']} {ascii(hit['file'])}:{hit['line']} {ascii(hit['rule'])}", hit["explanation"])
    return 2 if not result["complete"] else int(bool(result["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
