import re
from pathlib import Path

import yaml


def audit_actions(path: str) -> list[dict]:
    """Inspect one local GitHub workflow YAML file without running or fetching anything.

    Check remote action and reusable workflow references for full commit SHA
    pins, flag pull_request_target and explicit workflow/job write-all grants.
    These are review hints, not proof of unsafe execution. Local paths are not
    followed; Docker references and inherited permissions are outside scope.
    """
    # BaseLoader keeps GitHub's `on` and unquoted SHA strings intact.
    doc = yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=yaml.BaseLoader)
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        raise ValueError("Expected workflow with a jobs mapping")
    findings = []

    triggers = doc.get("on", [])
    if isinstance(triggers, str):
        triggers = [triggers]
    if isinstance(triggers, (dict, list)) and "pull_request_target" in triggers:
        findings.append({"type": "pull_request_target", "severity": "HIGH", "resource": "on",
                         "message": "Review privileged pull_request_target handling of untrusted PR data."})

    def check_permissions(entry, location):
        if entry.get("permissions") == "write-all":
            findings.append({"type": "write_all_permissions", "severity": "HIGH", "resource": location,
                             "message": "Specify only the token permissions this workflow needs."})

    check_permissions(doc, "permissions")

    def check_uses(entry, location):
        if "uses" not in entry:
            return
        ref = entry["uses"]
        if not isinstance(ref, str):
            raise ValueError(f"Expected uses string at {location}")
        if not ref.startswith(("./", "docker://")) and not re.search(r"@[0-9a-fA-F]{40}\Z", ref):
            findings.append({"type": "unpinned_action", "severity": "MEDIUM", "resource": location,
                             "message": "Remote uses reference is not pinned to a full commit SHA."})

    for name, job in doc["jobs"].items():
        location = f"jobs.{name}"
        if not isinstance(job, dict) or not isinstance(job.get("steps", []), list):
            raise ValueError(f"Invalid workflow job at {location}")
        check_uses(job, location)
        check_permissions(job, f"{location}.permissions")
        for index, step in enumerate(job.get("steps", [])):
            if not isinstance(step, dict):
                raise ValueError(f"Expected step mapping at {location}.steps[{index}]")
            check_uses(step, f"{location}.steps[{index}]")
    return findings
