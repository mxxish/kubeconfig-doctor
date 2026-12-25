"""Policy rules engine for Kubernetes YAML, Dockerfiles, and GitHub Actions."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

import yaml

SEVERITY_PENALTY = {"critical": 22, "high": 12, "medium": 6, "low": 2}
_SECRET_NAME_RE = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)", re.IGNORECASE)
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # critical | high | medium | low
    target: str
    message: str
    remediation: str
    file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_score(findings: list[Finding]) -> int:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    return max(0, 100 - penalty)


def audit_k8s_yaml(raw_yaml: str, filename: str = "manifest.yaml") -> list[Finding]:
    findings: list[Finding] = []
    docs = [d for d in yaml.safe_load_all(raw_yaml) if isinstance(d, dict)]

    has_network_policy = any(d.get("kind") == "NetworkPolicy" for d in docs)
    has_workload = False

    for doc in docs:
        kind = str(doc.get("kind", "Unknown"))
        meta = doc.get("metadata") or {}
        name = str(meta.get("name", "unnamed"))
        target = f"{kind}/{name}"

        if kind in {"Role", "ClusterRole"}:
            for rule in doc.get("rules") or []:
                if "*" in (rule.get("verbs") or []) or "*" in (rule.get("resources") or []):
                    findings.append(
                        Finding(
                            "K8S-RBAC-001", "critical", target,
                            "Wildcard verb or resource granted in RBAC policy.",
                            "Restrict verbs and resources to least-privilege explicit lists.",
                            filename,
                        )
                    )

        if kind not in {"Deployment", "StatefulSet", "DaemonSet", "Pod", "Job"}:
            continue
        has_workload = True

        spec = doc.get("spec") or {}
        pod_spec = spec if kind == "Pod" else ((spec.get("template") or {}).get("spec") or {})

        if pod_spec.get("hostNetwork") is True:
            findings.append(Finding("K8S-SEC-001", "high", target, "Pod enables hostNetwork.", "Disable hostNetwork unless strictly required.", filename))
        if pod_spec.get("hostPID") is True:
            findings.append(Finding("K8S-SEC-002", "critical", target, "Pod enables hostPID.", "Remove hostPID to preserve process isolation.", filename))
        if pod_spec.get("automountServiceAccountToken") is not False:
            findings.append(Finding("K8S-SEC-003", "low", target, "ServiceAccount token auto-mounted by default.", "Set automountServiceAccountToken: false when API access is unneeded.", filename))

        for c in pod_spec.get("containers") or []:
            cname = str(c.get("name", "container"))
            ctarget = f"{target}:{cname}"
            image = str(c.get("image", ""))
            if not image or image.endswith(":latest") or (":" not in image and "@sha256:" not in image):
                findings.append(Finding("K8S-IMG-001", "medium", ctarget, f"Container image '{image}' is unpinned or uses :latest.", "Pin an explicit semver tag or SHA256 digest.", filename))

            sc = c.get("securityContext") or {}
            pod_sc = pod_spec.get("securityContext") or {}
            if sc.get("privileged") is True:
                findings.append(Finding("K8S-SEC-010", "critical", ctarget, "Container runs in privileged mode.", "Set securityContext.privileged: false.", filename))
            if sc.get("allowPrivilegeEscalation") is not False:
                findings.append(Finding("K8S-SEC-011", "high", ctarget, "allowPrivilegeEscalation is not explicitly false.", "Set securityContext.allowPrivilegeEscalation: false.", filename))
            if not (sc.get("runAsNonRoot") is True or pod_sc.get("runAsNonRoot") is True):
                findings.append(Finding("K8S-SEC-012", "high", ctarget, "Container does not enforce runAsNonRoot.", "Set runAsNonRoot: true in pod or container securityContext.", filename))
            if sc.get("readOnlyRootFilesystem") is not True:
                findings.append(Finding("K8S-SEC-013", "medium", ctarget, "Root filesystem is writable.", "Set readOnlyRootFilesystem: true and mount emptyDir for temp files.", filename))

            resources = c.get("resources") or {}
            if not (resources.get("limits") and resources.get("requests")):
                findings.append(Finding("K8S-REL-001", "medium", ctarget, "Missing CPU/memory requests or limits.", "Define both resources.requests and resources.limits.", filename))
            if not c.get("readinessProbe"):
                findings.append(Finding("K8S-REL-002", "medium", ctarget, "Missing readinessProbe.", "Add readinessProbe so traffic only routes to healthy pods.", filename))
            if not c.get("livenessProbe"):
                findings.append(Finding("K8S-REL-003", "low", ctarget, "Missing livenessProbe.", "Add livenessProbe to recover hung containers automatically.", filename))

            for env in c.get("env") or []:
                ename = str(env.get("name", ""))
                if _SECRET_NAME_RE.search(ename) and "value" in env and "valueFrom" not in env:
                    findings.append(Finding("K8S-SEC-020", "critical", ctarget, f"Secret-like env var '{ename}' uses literal value.", "Reference a Kubernetes Secret or external vault via valueFrom.", filename))

    if has_workload and not has_network_policy:
        findings.append(Finding("K8S-NET-001", "medium", "namespace", "Workload defined without a NetworkPolicy.", "Add a default-deny NetworkPolicy restricting ingress/egress.", filename))

    return findings


def audit_dockerfile(content: str, filename: str = "Dockerfile") -> list[Finding]:
    findings: list[Finding] = []
    lines = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    has_user = False
    has_healthcheck = False

    for ln in lines:
        upper = ln.upper()
        if upper.startswith("FROM "):
            img = ln.split()[1]
            if img.endswith(":latest") or (":" not in img and "@sha256:" not in img and img != "scratch"):
                findings.append(Finding("DF-001", "medium", img, f"Base image '{img}' is unpinned.", "Use an explicit version tag or digest.", filename))
        if upper.startswith("USER "):
            user_val = ln.split(None, 1)[1].strip()
            if user_val in {"root", "0"}:
                findings.append(Finding("DF-002", "high", user_val, "Dockerfile explicitly switches to root user.", "Switch to a non-root UID/user.", filename))
            else:
                has_user = True
        if upper.startswith("ADD ") and not ln.endswith(".tar.gz"):
            findings.append(Finding("DF-003", "low", "ADD", "Prefer COPY over ADD for local files.", "Replace ADD with COPY unless extracting archives.", filename))
        if upper.startswith("ENV ") and _SECRET_NAME_RE.search(ln):
            findings.append(Finding("DF-004", "critical", "ENV", "Possible secret embedded via ENV instruction.", "Pass secrets at runtime, never bake them into layers.", filename))
        if upper.startswith("HEALTHCHECK "):
            has_healthcheck = True

    if not has_user:
        findings.append(Finding("DF-005", "high", filename, "No non-root USER instruction found.", "Add USER appuser before CMD/ENTRYPOINT.", filename))
    if not has_healthcheck:
        findings.append(Finding("DF-006", "low", filename, "No HEALTHCHECK instruction defined.", "Add HEALTHCHECK for orchestrator/runtime health probes.", filename))
    return findings


def audit_github_workflow(raw_yaml: str, filename: str = "ci.yml") -> list[Finding]:
    findings: list[Finding] = []
    data = yaml.safe_load(raw_yaml)
    if not isinstance(data, dict):
        return findings

    if "permissions" not in data:
        findings.append(Finding("GHA-001", "medium", filename, "Missing top-level least-privilege permissions block.", "Declare `permissions: { contents: read }`.", filename))
    elif data.get("permissions") == "write-all":
        findings.append(Finding("GHA-002", "critical", filename, "Workflow uses write-all permissions.", "Grant only minimal scoped permissions.", filename))

    triggers = data.get("on") or data.get(True) or {}
    if isinstance(triggers, dict) and "pull_request_target" in triggers:
        findings.append(Finding("GHA-003", "high", filename, "Uses pull_request_target (script injection risk).", "Use pull_request or never checkout untrusted head code.", filename))

    for job_id, job in (data.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            uses = str(step.get("uses", ""))
            if uses and not uses.startswith("./") and not _SHA_PIN_RE.search(uses):
                findings.append(Finding("GHA-004", "medium", f"{job_id}:{uses}", f"Action '{uses}' is not pinned to a full commit SHA.", "Pin third-party actions to a 40-char commit SHA.", filename))
    return findings


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "kubeconfig-doctor", "version": "1.0.0", "rules": []}},
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity in {"critical", "high"} else "warning" if f.severity == "medium" else "note",
                        "message": {"text": f"[{f.target}] {f.message} Fix: {f.remediation}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file or "manifest"}}}],
                    }
                    for f in findings
                ],
            }
        ],
    }
