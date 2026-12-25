"""CLI for KubeConfig Doctor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .rules import Finding, audit_dockerfile, audit_github_workflow, audit_k8s_yaml, compute_score, to_sarif


def scan_path(target: Path) -> list[Finding]:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings: list[Finding] = []
    for f in files:
        name = f.name.lower()
        text = f.read_text(encoding="utf-8", errors="replace")
        if name == "dockerfile" or name.startswith("dockerfile."):
            all_findings.extend(audit_dockerfile(text, str(f)))
        elif name.endswith((".yml", ".yaml")):
            if ".github" in f.parts or "jobs:" in text and "steps:" in text:
                all_findings.extend(audit_github_workflow(text, str(f)))
            else:
                all_findings.extend(audit_k8s_yaml(text, str(f)))
    return all_findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="k8s-doctor", description="Audit K8s manifests, Dockerfiles, and GitHub Actions")
    parser.add_argument("path", type=Path, help="File or directory to scan")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--fail-on", choices=["none", "critical", "high", "medium"], default="high")
    args = parser.parse_args(argv)

    findings = scan_path(args.path)
    score = compute_score(findings)

    if args.format == "json":
        print(json.dumps({"score": score, "findings": [f.to_dict() for f in findings]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        print(f"KubeConfig Doctor Score: {score}/100 ({len(findings)} finding(s))")
        for f in findings:
            print(f"  [{f.severity.upper():<8}] {f.rule_id:<12} {f.target} — {f.message}")

    order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    if args.fail_on != "none":
        thresh = order[args.fail_on]
        if any(order.get(f.severity, 0) >= thresh for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
