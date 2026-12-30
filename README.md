# DevSecOps pipeline with eleven security gates

GitHub Actions pipeline that checks the code, the image and the running application, and publishes a signed container image only when every check passes.

**Status:** all 11 jobs passed on `main` in December 2026. The image was published to GHCR, signed and verified.

![DevSecOps pipeline](docs/arquitetura.svg)

**[Implementation guide (PDF)](docs/implementation-guide.pdf):** concepts, the runtime view, every gate, every policy rule, supply chain decisions and what was tested.

## How a change flows

| Stage | What happens |
|---|---|
| Source gates (1 to 5) | secrets, static analysis, unit tests, policy and dependencies run in parallel |
| Build (6) | the image is built once and saved as a file |
| Image gates (7 to 9) | the same file is scanned, attacked while running and inventoried |
| Release (10 and 11) | `main` only: publish, sign the digest and verify the signature |

## Gates

| # | Gate | Tool | Blocks the pipeline when |
|---|---|---|---|
| 1 | Secrets | TruffleHog | a secret is found anywhere in the git history |
| 2 | SAST | Semgrep | an ERROR finding from OWASP Top 10, security-audit, Python or [local rules](configs/semgrep.yml) |
| 3 | Unit tests | pytest | a test fails, including input validation and security headers |
| 4 | Policy as code | Conftest (OPA) | the [Dockerfile](policies/dockerfile.rego) or a [manifest](policies/kubernetes.rego) breaks a rule |
| 5 | Dependencies and IaC | Trivy fs | a HIGH or CRITICAL vulnerability with a fix, a misconfiguration or a secret |
| 6 | Build | Docker | gates 1 to 5 did not pass |
| 7 | Image scan | Trivy image | a HIGH or CRITICAL vulnerability with a fix in the image |
| 8 | DAST | OWASP ZAP | a rule marked FAIL in [zap-baseline.conf](configs/zap-baseline.conf) |
| 9 | SBOM | Syft | never: it records the inventory |
| 10 | Publish and sign | GHCR and cosign | the push or the signature fails |
| 11 | Verify | cosign | the signature was not made by this workflow on `main` |

## Security defaults

- Actions pinned by commit SHA, tools and base image by exact version or digest.
- The image is built once: the bytes that were checked are the bytes that are published.
- The digest is signed without long-lived keys, and only this workflow on `main` is accepted.
- The workflow is read-only by default; only the publish job can write.
- The rules are tested too: `conftest verify` and `semgrep --test` fail the run when a rule stops working.
- The container runs as a non-root user, without pip or setuptools.

## Use it

```bash
git clone https://github.com/nicoleepaixao/cicd-devsecops-pipeline.git
cd cicd-devsecops-pipeline
```

Copy `.github/workflows/devsecops.yml`, `policies/`, `configs/` and `scripts/` to your project, then adjust the image name and how your application starts.

## Run it on your machine

Only Docker is needed. The script uses the same tool versions as the workflow.

```bash
./scripts/scan-local.sh --fast   # gates 1 to 5
./scripts/scan-local.sh          # gates 1 to 5, build, image scan and DAST
```

## Test

```bash
pip install -r app/requirements-dev.txt
python -m pytest -v app
```

Three problems were planted in a throwaway copy to confirm that the gates block (November 2026):

| Planted problem | Result |
|---|---|
| `USER root` at the end of the Dockerfile | blocked by Conftest and Semgrep |
| `flask==2.2.0` | blocked by Trivy (CVE-2023-30861) |
| `db_password = "..."` in the code | blocked by a local Semgrep rule |

## What testing found

- **Two rules never matched anything.** In Semgrep, `"...password..."` is not a substring match. Both local rules were rewritten and now have fixtures.
- **A green pipeline ages.** In December 2026 gate 7 blocked 14 high severity vulnerabilities in the base image that had passed in November. Updating the image digest fixed it.

## Cost

GitHub Actions minutes and GHCR storage. Check [GitHub billing](https://docs.github.com/billing) for what your account includes. No cloud resources are created.

## Limitations

- The pipeline does not deploy: the Kubernetes manifest is checked by policy, not applied to a cluster.
- The dynamic scan is a passive baseline, without authentication.
- Scanners only know published problems. A passing run does not prove the software is secure.
- The application is a small demonstration API.
