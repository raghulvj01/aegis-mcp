from __future__ import annotations

import json
import subprocess
from typing import Any


def k8s_security_audit(namespace: str = "") -> list[dict[str, Any]]:
    findings = []

    ns_args = ["-n", namespace] if namespace else ["-A"]

    def collect(resource: str, scope: list[str]) -> list[dict]:
        try:
            raw = subprocess.check_output(
                ["kubectl", "get", resource, *scope, "-o", "json"],
                stderr=subprocess.PIPE, text=True, timeout=30,
            )
            payload = json.loads(raw)
            items = payload.get("items") if isinstance(payload, dict) else None
            if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
                raise ValueError("expected a Kubernetes resource list")
            return items
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            findings.append({
                "type": "audit_incomplete", "severity": "WARNING", "resource": resource,
                "message": f"Unable to audit {resource}: {exc}",
            })
            return []

    # Parse pods
    for pod in collect("pods", ns_args):
        metadata = pod.get("metadata", {})
        pod_name = metadata.get("name", "unknown")
        pod_ns = metadata.get("namespace", "unknown")
        spec = pod.get("spec", {})

        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(flag) is True:
                findings.append({
                    "type": flag,
                    "severity": "HIGH",
                    "resource": f"Pod/{pod_ns}/{pod_name}",
                    "message": f"Pod shares a host namespace ({flag}).",
                })

        for group in ("containers", "initContainers", "ephemeralContainers"):
            for container in spec.get(group) or []:
                if (container.get("securityContext") or {}).get("privileged") is True:
                    findings.append({
                        "type": "privileged_container",
                        "severity": "CRITICAL",
                        "resource": f"Pod/{pod_ns}/{pod_name}",
                        "message": f"Container '{container.get('name')}' in {group} is privileged.",
                    })

    # Parse services
    for svc in collect("svc", ns_args):
        metadata = svc.get("metadata", {})
        svc_name = metadata.get("name", "unknown")
        svc_ns = metadata.get("namespace", "unknown")
        spec = svc.get("spec", {})

        if spec.get("type") == "NodePort":
            findings.append({
                "type": "exposed_nodeport",
                "severity": "MEDIUM",
                "resource": f"Service/{svc_ns}/{svc_name}",
                "message": "Service is exposed via NodePort."
            })

    # Parse cluster role bindings
    for crb in collect("clusterrolebindings", []):
        metadata = crb.get("metadata", {})
        crb_name = metadata.get("name", "unknown")
        role_ref = crb.get("roleRef", {})

        if role_ref.get("name") == "cluster-admin":
            for subj in crb.get("subjects", []):
                if subj.get("kind") == "ServiceAccount":
                    findings.append({
                        "type": "cluster_admin_sa",
                        "severity": "CRITICAL",
                        "resource": f"ClusterRoleBinding/{crb_name}",
                        "message": f"ServiceAccount '{subj.get('namespace')}/{subj.get('name')}' is bound to cluster-admin."
                    })

    return findings
