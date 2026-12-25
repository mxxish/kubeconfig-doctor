# KubeConfig Doctor

CIS-inspired **Cloud & DevOps Security Auditor** scanning **Kubernetes manifests**, **Dockerfiles**, and **GitHub Actions workflows** with weighted 0–100 risk scoring and **SARIF 2.1.0** export for GitHub Code Scanning.

## Checks Covered

- **Kubernetes:** privileged containers, `hostNetwork`/`hostPID`, `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation`, `:latest`/unpinned images, missing resource requests/limits, missing readiness/liveness probes, literal secret env vars, wildcard RBAC, missing `NetworkPolicy`.
- **Dockerfiles:** unpinned base images, `root` USER, `ADD` vs `COPY`, secret `ENV` instructions, missing `HEALTHCHECK`.
- **GitHub Actions:** missing `permissions`, `write-all`, `pull_request_target` injection risk, unpinned third-party action tags.

## Usage

```bash
pip install -e ".[dev]"
k8s-doctor examples/insecure_deployment.yaml
k8s-doctor examples/ --format sarif --fail-on high
```

## Testing

```bash
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
