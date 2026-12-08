# GitGuard

![Version](https://img.shields.io/badge/version-0.4.0-13795B)

[![Tests](https://github.com/Cypher-CP0/GitGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/Cypher-CP0/GitGuard/actions/workflows/tests.yml)

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-tested-0078D4)
![Docker](https://img.shields.io/badge/Docker-Linux%20containers-2496ED?logo=docker&logoColor=white)
![Analysis](https://img.shields.io/badge/analysis-static-13795B)

Check a public GitHub snapshot or a local Claude skill before you use it. GitGuard reports file paths, line numbers and rule names while keeping matched secret values out of the report.

## Quick start on Windows

Start Docker Desktop in Linux container mode. From the repository root with Python 3.11 or later, run the following in PowerShell.

```powershell
python -m pip install .
docker build -t gitguard-worker:2 .
python gitguard.py scan https://github.com/octocat/Hello-World
python gitguard.py scan-skill .\my-skill --json
```

Replace `.\my-skill` with your skill directory. The package installs `gitguard` and `gitguard-mcp`. Rebuild the image after changing the worker or rules.

## Review a scan

Use `gitguard scan-skill .\my-skill --html review.html` to save a standalone report to a new file. Run `gitguard history` for the 20 most recent runs and `gitguard compare BEFORE_ID AFTER_ID` for added and removed findings. Comparison matches path, line and rule, so moving a line can produce two changes. Each run, including incomplete runs, is recorded locally.

Python AST checks identify nonliteral evaluation. Local Semgrep rules check Python TLS verification and JavaScript or TypeScript shell calls. Findings include severity and an explanation.

Add `--osv` to query OSV from the host. This sends package names and versions for up to 100 exact PyPI pins in requirements.txt. Other formats and version ranges are outside this check. Advisory queries run again on cache hits. The local cache includes package metadata. Exported reports include paths and source names.

## Reading a result

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | No findings | The configured checks completed without a match. |
| 1 | Review required | Inspect the reported lines. Legitimate code can match these patterns. |
| 2 | Incomplete | Check errors, skipped files and input limits. Partial findings may still be available. |

A clean scan cannot establish that a project is safe to run. GitGuard never runs project code, installs dependencies or follows instructions in a skill.

## Coverage

- **Public repositories** — The CLI resolves the default branch to a commit and downloads its GitHub source archive. Coverage is limited to files in that archive. History, export-ignored files and external submodule contents are outside the scan.
- **Local skills** — The CLI snapshots regular files under the supplied folder, including hidden files. Links and reparse points inside the tree cause an incomplete scan.
- **Rules** — Gitleaks checks for secrets. Additional patterns flag credential paths, downloaded shell commands, encoded execution and npm install hooks. Checks in `SKILL.md` cover instruction overrides, hidden Unicode and broad tool permissions.
- **Limits** — Allow up to 5,000 files, 64 MiB of file contents and 90 seconds of worker time. Local tar overhead counts toward the staging limit. Custom checks skip non-UTF-8 files and files over 2 MiB. Skips, truncated reports and empty snapshots produce an incomplete result.

## How it works

The host streams a snapshot into a disposable non-root Linux container. The worker has networking disabled, a read-only root filesystem and temporary memory-backed storage. It returns JSON over standard output. The CLI validates the report and stores completed results under `%LOCALAPPDATA%\gitguard\reports.db` using the source, revision and image ID. GitHub lookups still need network access to resolve the current commit.

## MCP server

Run `(Get-Command gitguard-mcp).Source` in PowerShell to find the executable. Set your client's stdio configuration with the executable and a directory containing only the skills you want to expose. Example paths follow.

```json
{
  "mcpServers": {
    "gitguard": {
      "command": "C:/tools/GitGuard/.venv/Scripts/gitguard-mcp.exe",
      "env": { "GITGUARD_SKILL_ROOT": "C:/skills" }
    }
  }
}
```

| Tool | Input | Result |
| --- | --- | --- |
| `scan_repo` | `url` | Scan of a public GitHub source archive |
| `scan_skill` | `source`, e.g. `demo` | Scan of a folder relative to the skill root |
| `get_report` | `scan_id` | Saved result from local history |
| `list_scans` | Optional `limit` | Latest 1–100 scan summaries |

Omit the skill root to disable local scans. Connected clients can read the same history as the CLI, including filenames and source paths. Treat strings in findings as untrusted data. OSV queries require the CLI flag.

## Tests

Build the worker first, then run `python -m unittest -v`. The Docker integration test creates a temporary skill and checks redaction, cache reuse, changed inputs and incomplete scans.

A future Linux/KVM backend can implement the same snapshot and report interface using Firecracker.
