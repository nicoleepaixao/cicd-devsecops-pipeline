# DevSecOps Pipeline

[![DevSecOps Pipeline](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg)](https://github.com/nicoleepaixao/cicd-devsecops-pipeline/actions/workflows/devsecops.yml)

A GitHub Actions pipeline that puts a security gate in front of every step of a container's life: the code, its dependencies, the Dockerfile, the Kubernetes manifest, the built image, the running application and the published artifact. It runs against a small Python API in [`app/`](app/), so every gate is exercised for real on every push.

![Architecture](docs/arquitetura.en.png)

## What runs, and what blocks

| # | Gate | Tool | Blocks the pipeline when |
|---|---|---|---|
| 1 | Secrets | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | A verified or unverifiable secret is found anywhere in the **git history** |
| 2 | SAST | [Semgrep](https://semgrep.dev/) | An ERROR finding from the OWASP Top 10, security-audit or Python rulesets, or the [local rules](configs/semgrep.yml) |
| 3 | Unit tests | pytest | A test fails, including input validation and security header tests |
| 4 | Policy as code | [Conftest](https://www.conftest.dev/) (OPA) | The [Dockerfile](policies/dockerfile.rego) runs as root, uses `latest` or has no healthcheck; a [Kubernetes manifest](policies/kubernetes.rego) has no limits, no probe, can escalate privileges or writes to its root filesystem |
| 5 | Dependencies and IaC | [Trivy](https://trivy.dev/) fs | A HIGH or CRITICAL vulnerability with a fix, a misconfiguration or a secret in the repository |
| 6 | Build | docker | Only runs when gates 1 to 5 passed. The image is saved as an artifact, not pushed |
| 7 | Image scan | Trivy image | A HIGH or CRITICAL vulnerability with a fix in the OS or library packages of the image |
| 8 | DAST | [OWASP ZAP](https://www.zaproxy.org/) baseline | A rule marked FAIL in [`zap-baseline.conf`](configs/zap-baseline.conf) (XSS, SQL injection, missing CSP or anti-clickjacking header…) |
| 9 | SBOM | [Syft](https://github.com/anchore/syft) | (inventory, does not block) CycloneDX list of everything inside the image |
| 10 | Publish and sign | GHCR + [cosign](https://docs.sigstore.dev/) | `main` only. Pushes the exact image that was scanned, signs its **digest** keyless with the workflow's OIDC identity and attaches the SBOM as a signed attestation |
| 11 | Verify | cosign | The signature or the attestation was not made by **this workflow on `main`** of this repository |

Gates 1 to 5 run in parallel. Pull requests run gates 1 to 9; only `main` publishes.

## Design choices

- **Pinned everything.** Each action is pinned by commit SHA, each tool runs from an image with an exact version, and the base image is pinned by digest. A moved tag cannot change what runs here.
- **Scan what you ship.** The image is built once, passed between jobs as an artifact, and the same bytes are scanned, attacked by ZAP, inventoried and finally pushed. Nothing is rebuilt after the checks.
- **Sign the digest, verify the identity.** A tag can point to new bytes later; a digest cannot. The verify step accepts only a certificate issued to `.github/workflows/devsecops.yml@refs/heads/main` of this repository, not any GitHub identity.
- **Least privilege.** The workflow has `contents: read` by default. Only the publish job gets `packages: write` and `id-token: write`.
- **No pip at runtime.** The image removes pip and setuptools after installing the app. Their vendored libraries were the only HIGH CVEs Trivy found in the image.
- **The rules are tested too.** `conftest verify` runs the policies' unit tests ([`*_test.rego`](policies/)) and `semgrep --test` runs the [rule fixtures](configs/semgrep.py), so a broken rule fails the pipeline instead of silently passing everything.

## Run it locally

Only Docker is needed. The script uses the same tools and versions as the workflow:

```bash
./scripts/scan-local.sh          # gates 1-5, then build, image scan and DAST
./scripts/scan-local.sh --fast   # gates 1-5 only
```

## Validation

Before this version was published, every gate was run locally with the script above and passed (November 2026). Then three problems were planted in a throwaway copy to confirm that the gates block:

| Planted problem | Caught by |
|---|---|
| `USER root` at the end of the Dockerfile | Conftest (`dockerfile.rego`) and Semgrep (`last-user-is-root`) |
| `flask==2.2.0` | Trivy fs (CVE-2023-30861) |
| `db_password = "..."` in the code | Semgrep local rule `hardcoded-credentials` |

That test found that the two original local Semgrep rules never matched anything (`"...password..."` is not a substring match in Semgrep). They were rewritten, and the fixture file now keeps them honest.

Gates 10 and 11 run only on `main`. On the first run (November 2026), all 11 jobs passed: the image was pushed to GHCR, signed, its SBOM attested, and both were verified against this workflow's identity.

## Repository layout

```
app/                    Python API (Flask + gunicorn) and its tests
Dockerfile              Digest-pinned base, non-root user, healthcheck, no pip at runtime
k8s/deployment.yaml     Hardened Deployment checked by the Kubernetes policy
policies/               OPA policies for Conftest and their unit tests
configs/                Semgrep rules and fixtures, Trivy settings, ZAP rules
scripts/scan-local.sh   The same gates on your machine
.github/workflows/      devsecops.yml
```

## Study notes

A study module explains each stage with the real configuration: shift-left, secrets in git history, SAST rules, SCA, policy as code, container hardening, DAST, SBOM, signing with Sigstore and pinning.

| Module | PDF |
|---|---|
| 1. A DevSecOps pipeline, gate by gate | [English](docs/apostila.en.pdf) · [Português](docs/apostila.pdf) |

## License

[MIT](LICENSE)
