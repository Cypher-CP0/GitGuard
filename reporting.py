"""Local scan history, comparison and presentation."""
import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text


def database():
    base = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".cache") / "gitguard"
    base.mkdir(exist_ok=True, parents=True)
    db = sqlite3.connect(base / "reports.db")
    db.execute("CREATE TABLE IF NOT EXISTS history (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
    return db


def record(report):
    report["scan_id"] = uuid.uuid4().hex
    report["created"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(database()) as db, db:
        db.execute("INSERT INTO history VALUES (?, ?)", (report["scan_id"], json.dumps(report)))
    return report


def get_report(scan_id):
    with closing(database()) as db:
        row = db.execute("SELECT body FROM history WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise ValueError("Unknown scan ID")
    return json.loads(row[0])


def list_scans(limit=20):
    with closing(database()) as db:
        rows = db.execute("SELECT body FROM history ORDER BY rowid DESC LIMIT ?", (max(1, min(limit, 100)),))
        keys = ("scan_id", "created", "source", "verdict")
        return [{key: report[key] for key in keys} for report in map(json.loads, (r[0] for r in rows))]


def compare(before, after):
    def index(scan_id):
        report = get_report(scan_id)
        if not report["complete"]:
            raise ValueError("Comparison requires two complete scans")
        return {(item["file"], item["line"], item["rule"]): item for item in report["findings"]}

    old, new = index(before), index(after)
    return {"added": [new[k] for k in sorted(new.keys() - old.keys())],
            "removed": [old[k] for k in sorted(old.keys() - new.keys())]}


def display(report):
    console = Console()
    color = {"No findings": "green", "Review required": "yellow", "Incomplete": "red"}
    console.print(Text(report["verdict"], style="bold " + color[report["verdict"]]))
    console.print(Text(f'{report["scan_id"]}  {report.get("scope", "Local snapshot")}  {report.get("revision", "")}'))
    if "files" in report:
        console.print(Text(f'{report["files"]} files   {report["skipped"]} skipped   Cached {report["cached"]}'))
    if "error" in report:
        console.print(Text(ascii(report["error"]), style="red"))
    if report["findings"]:
        table = Table("Severity", "Location", "Rule", "Explanation")
        for hit in report["findings"]:
            table.add_row(Text(hit["severity"], style="red" if hit["severity"] == "high" else "yellow"),
                          Text(f'{ascii(hit["file"])}:{hit["line"]}'), Text(ascii(hit["rule"])),
                          Text(hit["explanation"]))
        console.print(table)


def write_html(report, destination):
    rows = []
    for item in report["findings"]:
        cells = (item["severity"], f'{item["file"]}:{item["line"]}', item["rule"], item["explanation"])
        rows.append("<tr>" + "".join(f"<td>{escape(value)}</td>" for value in cells) + "</tr>")
    metadata = {key: value for key, value in report.items() if key not in ("findings", "verdict")}
    details = "".join(f"<dt>{escape(k)}</dt><dd>{escape(str(v))}</dd>" for k, v in metadata.items())
    page = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GitGuard scan</title><style>
body{{font:16px/1.5 system-ui;color:#152732;max-width:68rem;margin:5% auto;padding:1rem;overflow-wrap:anywhere}}
h1{{border-top:5px solid #127566;padding-top:1rem}}table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;padding:.7rem;border-bottom:1px solid #ddd}}th{{background:#edf6f4}}
dl{{display:grid;grid-template-columns: minmax(7rem,20%) 1fr}}dt{{color:#456}}dd{{margin:0}}
</style><h1>GitGuard · {escape(report["verdict"])}</h1><dl>{details}</dl>
<h2>Findings ({len(rows)})</h2><table><thead><tr><th>Severity</th><th>Location</th>
<th>Rule</th><th>Explanation</th></tr></thead><tbody>{''.join(rows)}</tbody></table></html>"""
    with Path(destination).open("x", encoding="utf-8") as output:
        output.write(page)
