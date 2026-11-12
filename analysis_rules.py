"""Host-side descriptions and optional public advisory lookups."""
import json
import re
from urllib.request import Request, urlopen

DETAILS = {
    "download-to-shell": ("high", "Check the source and integrity of code piped to a shell."),
    "credential-path": ("medium", "Check why this file references a credential directory."),
    "encoded-execution": ("high", "Review the decoded input before execution."),
    "instruction-override": ("high", "Review instructions that try to override earlier guidance."),
    "hidden-unicode": ("medium", "Inspect invisible or direction-changing characters."),
    "broad-tools": ("medium", "Review shell access, wildcard permissions or file edits."),
    "install-hook": ("medium", "Review commands triggered during installation."),
    "dynamic-python": ("high", "Python evaluates a nonliteral expression. Verify its source."),
    "unverified-tls": ("high", "Certificate verification is disabled for this request."),
    "shell-process": ("medium", "Check how the shell command is constructed."),
}


def describe(hit):
    rule = hit["rule"]
    if rule.startswith("secret/"):
        severity, reason = "high", "Potential secret detected. Verify privately and rotate if exposed."
    elif rule.startswith("osv/"):
        severity, reason = "review", "Check the advisory for impact and fixed versions."
    else:
        severity, reason = DETAILS.get(rule, ("review", "Review this match."))
    return dict(hit, severity=severity, explanation=reason)


def check_advisories(report, pins):
    if not pins or len(pins) > 100:
        raise ValueError("OSV requires 1–100 exact requirements.txt pins")
    queries = [{"package": {"ecosystem": "PyPI", "name": name}, "version": version}
               for name, version, _, _ in pins]
    request = Request("https://api.osv.dev/v1/querybatch", json.dumps({"queries": queries}).encode(),
                      {"Content-Type": "application/json"})
    with urlopen(request, timeout=15) as response:
        results = json.loads(response.read(2**20))["results"]
    for result, (_, _, path, line) in zip(results, pins, strict=True):
        if result.get("next_page_token"):
            report["complete"] = False
        for vulnerability in result.get("vulns", []):
            advisory = vulnerability["id"]
            if not re.fullmatch(r"[\w.-]{1,128}", advisory):
                raise ValueError("Invalid advisory ID")
            if len(report["findings"]) >= 500:
                report["complete"] = False
                return
            report["findings"].append(dict(rule="osv/" + advisory, file=path, line=line))
