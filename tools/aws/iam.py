import json
from pathlib import Path


def audit_iam_policy(path: str) -> list[dict]:
    """Inspect one local IAM JSON document for broad Allow statements.

    Flags globbed actions, all resources, wildcard principals and Allow with
    NotAction or NotResource. Findings are review hints,
    not effective access: conditions, boundaries and other policies are not
    evaluated. Does not contact AWS or modify the file.
    """
    policy = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    statements = policy.get("Statement") if isinstance(policy, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValueError("Expected an IAM Statement object or nonempty list")
    findings = []
    for index, statement in enumerate(statements):
        if not isinstance(statement, dict) or statement.get("Effect") not in ("Deny", "Allow"):
            raise ValueError(f"Invalid IAM statement at index {index}")
        if statement["Effect"] == "Deny":
            continue

        def report(rule, severity, message):
            findings.append({"type": rule, "severity": severity,
                             "resource": f"Statement[{index}]", "message": message})

        for field, rule, message in (
            ("Action", "wildcard_action", "Allow uses a wildcard action."),
            ("Resource", "wildcard_resource", "Allow applies to all resources."),
        ):
            values = statement.get(field, [])
            if isinstance(values, str):
                values = [values]
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError(f"Invalid {field} in Statement[{index}]")
            broad = any("*" in v or "?" in v for v in values) if field == "Action" else "*" in values
            if broad:
                report(rule, "HIGH" if field == "Action" else "MEDIUM", message)
        principal = statement.get("Principal", {})
        groups = principal.values() if isinstance(principal, dict) else [principal]
        if any(group == "*" or isinstance(group, list) and "*" in group for group in groups):
            report("wildcard_principal", "HIGH", "Allow names a wildcard principal.")
        for field, rule in (("NotAction", "allow_not_action"), ("NotResource", "allow_not_resource")):
            if field in statement:
                report(rule, "HIGH", f"Allow uses {field}; review the scope outside the exclusion.")
    return findings
