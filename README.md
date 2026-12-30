<div align="center">

# DevSecOps Pipeline

**Eleven security gates between a commit and a signed container image.**

![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white) ![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white) ![Semgrep](https://img.shields.io/badge/Semgrep-4B11A8?style=for-the-badge&logo=semgrep&logoColor=white) ![Trivy](https://img.shields.io/badge/Trivy-1904DA?style=for-the-badge&logo=trivy&logoColor=white) ![Sigstore](https://img.shields.io/badge/Sigstore-2A1E71?style=for-the-badge&logo=sigstore&logoColor=white)

[![DevSecOps Pipeline](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg)](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml)

**[Read the implementation guide (PDF)](docs/implementation-guide.pdf)**

</div>

---

## Overview

Security checks usually happen late, when the software is already built. This pipeline puts one at every step: the code, its dependencies, the Dockerfile, the Kubernetes manifest, the image, the running application and the published artifact. It runs against a small Python API in [`app/`](app/), so every gate is exercised for real, and nothing is published unless all of them pass.

---

## Architecture

![Reference architecture](docs/arquitetura.svg)

What runs during the dynamic scan and the release:

![Runtime view](docs/runtime.svg)

- **Source gates (1 to 5):** run in parallel and read the repository.
- **Build (6):** one image, saved as a file and reused by every later job.
- **Image gates (7 to 9):** scan it, attack it while it runs, list what is inside.
- **Release (10 and 11):** `main` only. Publish, sign the digest and verify.

---

## Key Information

| # | Gate | Tool | Blocks the pipeline when |
|---|---|---|---|
| 1 | Secrets | TruffleHog | a secret is found anywhere in the git history |
| 2 | SAST | Semgrep | an ERROR finding from OWASP Top 10, security-audit, Python or [local rules](configs/semgrep.yml) |
| 3 | Unit tests | pytest | a test fails, including input validation and security headers |
| 4 | Policy as code | Conftest (OPA) | the [Dockerfile](policies/dockerfile.rego) or a [manifest](policies/kubernetes.rego) breaks a rule |
| 5 | Dependencies and IaC | Trivy fs | a HIGH or CRITICAL vulnerability with a fix, a misconfiguration or a secret |
| 6 | Build | docker | gates 1 to 5 did not pass |
| 7 | Image scan | Trivy image | a HIGH or CRITICAL vulnerability with a fix in the image |
| 8 | DAST | OWASP ZAP | a rule marked FAIL in [zap-baseline.conf](configs/zap-baseline.conf) |
| 9 | SBOM | Syft | does not block: it records the inventory |
| 10 | Publish and sign | GHCR and cosign | the push or the signature fails |
| 11 | Verify | cosign | the signature was not made by this workflow on `main` |

### Design choices

- **Pinned everything.** Actions by commit SHA, tools and base image by exact version or digest. A moved tag cannot change what runs.
- **Scan what you ship.** The image is built once and the same bytes are scanned, attacked, inventoried and pushed.
- **Sign the digest, verify the identity.** A tag can point to new bytes later; a digest cannot. Only this workflow on `main` is accepted.
- **Least privilege.** The workflow is read-only by default; only the publish job can write.
- **The rules are tested too.** `conftest verify` and `semgrep --test` fail the run when a rule stops working.

---

## Tech Stack

| Tool | Use | Why |
|---|---|---|
| GitHub Actions | orchestration | next to the code, with an identity for keyless signing |
| TruffleHog | secrets | reads the whole history, not only the last commit |
| Semgrep | static analysis | own rules can be written and tested |
| Conftest | policy | team rules as code, with unit tests |
| Trivy | dependencies, IaC and image | one tool for three checks |
| OWASP ZAP | dynamic scan | finds what only shows when the app runs |
| Syft | SBOM | answers "do we have that library?" |
| cosign | signature | no long-lived keys to protect |

---

## Getting Started

Only Docker is needed. The local script uses the same tools and versions as the workflow.

1. Clone: `git clone https://github.com/nicoleepaixao/cicd-devsecops-pipeline.git`
2. Run the fast gates: `./scripts/scan-local.sh --fast`
3. Run gates 1 to 5, build, image scan and DAST: `./scripts/scan-local.sh`
4. To reuse it, copy the workflow, `policies/`, `configs/` and the script, then adjust the image name and how your application starts.

---

## Running Tests

```bash
pip install -r app/requirements-dev.txt
python -m pytest -v app
```

Three problems were planted in a throwaway copy to confirm that the gates block (November 2026):

| Planted problem | Caught by |
|---|---|
| `USER root` at the end of the Dockerfile | Conftest and Semgrep |
| `flask==2.2.0` | Trivy fs (CVE-2023-30861) |
| `db_password = "..."` in the code | local Semgrep rule |

That exercise showed that the two first local Semgrep rules never matched anything: `"...password..."` is not a substring match in Semgrep. They were rewritten and now have fixtures.

It also works on real findings: on 30 December 2026 gate 7 blocked 14 high severity vulnerabilities in the base image, and the run passed after updating the image digest.

---

## Project Structure

```text
app/                 Python API (Flask and gunicorn) and its tests
Dockerfile           digest-pinned base, non-root user, healthcheck, no pip at runtime
k8s/deployment.yaml  hardened Deployment checked by the Kubernetes policy
policies/            OPA policies and their tests
configs/             Semgrep rules and fixtures, Trivy settings, ZAP rules
scripts/             the same gates on your machine
docs/                diagrams, implementation guide and study notes
```

---

## Features

- Five checks in parallel before anything is built.
- One image reused from the first scan to the registry.
- Keyless signature and signed SBOM, verified in the pipeline.
- Study notes in [English](docs/apostila.en.pdf) and [Portuguese](docs/apostila.pdf).

---

## Connect

[![GitHub](https://img.shields.io/badge/GitHub-nicoleepaixao-181717?style=for-the-badge&logo=github)](https://github.com/nicoleepaixao)

---

## Disclaimer

A demonstration with a small application. The pipeline does not deploy: the Kubernetes manifest is checked by policy, not applied to a cluster. A passing run does not prove the software has no vulnerabilities. Licensed under the [MIT License](LICENSE).

_Last updated: December 2026_
