from pathlib import Path

from k8s_doctor.rules import audit_dockerfile, audit_github_workflow, audit_k8s_yaml, compute_score, to_sarif


def test_insecure_vs_hardened_k8s_manifests():
    insecure = audit_k8s_yaml(Path("examples/insecure_deployment.yaml").read_text(encoding="utf-8"), "insecure.yaml")
    ids = {f.rule_id for f in insecure}
    assert "K8S-RBAC-001" in ids
    assert "K8S-SEC-010" in ids
    assert "K8S-SEC-020" in ids
    assert "K8S-IMG-001" in ids
    assert compute_score(insecure) < 30

    hardened = audit_k8s_yaml(Path("examples/hardened_deployment.yaml").read_text(encoding="utf-8"), "hardened.yaml")
    assert len(hardened) == 0
    assert compute_score(hardened) == 100


def test_dockerfile_and_sarif():
    hard_df = audit_dockerfile(Path("examples/Dockerfile.hardened").read_text(encoding="utf-8"))
    assert len(hard_df) == 0

    bad_df = audit_dockerfile("FROM ubuntu:latest\nENV API_KEY=12345\nUSER root\n")
    ids = {f.rule_id for f in bad_df}
    assert {"DF-001", "DF-002", "DF-004", "DF-005", "DF-006"}.issubset(ids)
    sarif = to_sarif(bad_df)
    assert sarif["version"] == "2.1.0"


def test_github_workflow_audit():
    bad_wf = """
name: Risky
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    findings = audit_github_workflow(bad_wf, "risky.yml")
    ids = {f.rule_id for f in findings}
    assert {"GHA-001", "GHA-003", "GHA-004"}.issubset(ids)
