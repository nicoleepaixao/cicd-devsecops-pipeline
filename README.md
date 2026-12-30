<div align="center">

# DevSecOps Pipeline

**A security gate in front of every step of a container's life, from the code to the signed image.**

[![DevSecOps Pipeline](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg)](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml) ![License](https://img.shields.io/badge/license-MIT-green)

**[Implementation guide (PDF)](docs/implementation-guide.pdf)**

</div>

---

## Overview

A GitHub Actions pipeline that checks the code, its dependencies, the Dockerfile, the Kubernetes manifest, the built image, the running application and the published artifact. It runs against a small Python API in [`app/`](app/), so every gate is exercised for real.

---

## Architecture

![Architecture](docs/arquitetura.en.svg)

Gates 1 to 5 run in parallel. Pull requests run gates 1 to 9; only `main` publishes and verifies.

---

## Key Information

| # | Gate | Tool | Blocks the pipeline when |
|---|---|---|---|
| 1 | Secrets | TruffleHog | a verified or unverifiable secret is found anywhere in the git history |
| 2 | SAST | Semgrep | an ERROR finding from the OWASP Top 10, security-audit, Python or [local rules](configs/semgrep.yml) |
| 3 | Unit tests | pytest | a test fails, including input validation and security headers |
| 4 | Policy as code | Conftest (OPA) | the [Dockerfile](policies/dockerfile.rego) or a [manifest](policies/kubernetes.rego) breaks a rule |
| 5 | Dependencies and IaC | Trivy fs | a HIGH or CRITICAL vulnerability with a fix, a misconfiguration or a secret |
| 6 | Build | docker | runs only when gates 1 to 5 passed |
| 7 | Image scan | Trivy image | a HIGH or CRITICAL vulnerability with a fix in the image |
| 8 | DAST | OWASP ZAP | a rule marked FAIL in [zap-baseline.conf](configs/zap-baseline.conf) |
| 9 | SBOM | Syft | does not block: CycloneDX inventory of the image |
| 10 | Publish and sign | GHCR and cosign | `main` only: push, keyless signature of the digest and SBOM attestation |
| 11 | Verify | cosign | the signature was not made by this workflow on `main` |

---

## Tech Stack

| Tool | Use | Why |
|---|---|---|
| GitHub Actions | orchestration | next to the code, with OIDC identity for signing |
| TruffleHog | secrets | reads the whole history |
| Semgrep | static analysis | rules can be written and tested locally |
| Conftest | policy | the rules are code with their own tests |
| Trivy | dependencies, IaC and image | one tool for three checks |
| OWASP ZAP | dynamic scan | attacks the running container |
| Syft | SBOM | standard CycloneDX output |
| cosign | signature | no long-lived keys |

---

## Getting Started

Only Docker is needed. The script uses the same tools and versions as the workflow:

1. Clone the repository.
2. Run the fast gates: `./scripts/scan-local.sh --fast`
3. Run gates 1 to 5, build, image scan and DAST: `./scripts/scan-local.sh`

---

## Running Tests

```bash
pip install -r app/requirements-dev.txt
python -m pytest -v app
```

The policies have unit tests (`conftest verify`) and the local Semgrep rules have fixtures (`semgrep --test configs/`), both run by the pipeline.

Before publishing, three problems were planted in a throwaway copy to confirm that the gates block (November 2026):

| Planted problem | Caught by |
|---|---|
| `USER root` at the end of the Dockerfile | Conftest and Semgrep |
| `flask==2.2.0` | Trivy fs (CVE-2023-30861) |
| `db_password = "..."` in the code | local Semgrep rule `hardcoded-credentials` |

---

## Project Structure

```text
app/                 Python API (Flask and gunicorn) and its tests
Dockerfile           digest-pinned base, non-root user, healthcheck, no pip at runtime
k8s/deployment.yaml  hardened Deployment checked by the Kubernetes policy
policies/            OPA policies and their tests
configs/             Semgrep rules and fixtures, Trivy settings, ZAP rules
scripts/             the same gates on your machine
docs/                diagrams, PDF guide and study notes
```

---

## Features

- **Pinned everything:** actions by commit SHA, tools and base image by exact version or digest.
- **Scan what you ship:** built once, and the same bytes are scanned, attacked, inventoried and pushed.
- **Sign the digest, verify the identity:** only this workflow on `main` is accepted.
- **Least privilege:** read-only by default; only the publish job can write.
- **Study notes:** a module explains each stage, in [English](docs/apostila.en.pdf) and [Portuguese](docs/apostila.pdf).

---

## Connect

[![GitHub](https://img.shields.io/badge/GitHub-nicoleepaixao-181717?style=for-the-badge&logo=github)](https://github.com/nicoleepaixao)

---

## Disclaimer

A demonstration with a small application. The pipeline does not deploy to a cluster: the manifest is checked by policy, not applied. A passing pipeline does not prove the software has no vulnerabilities. [MIT License](LICENSE).

_Last updated: December 2026_
