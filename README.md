# 🛡️ DevSecOps Pipeline — Security at Every Stage

A reference implementation of a CI/CD pipeline with security scanning integrated at every stage. All tools are open source and production-ready.

## Pipeline Overview

```
  Code Push
     │
     ▼
┌─────────────────────────────────────────────────┐
│            PRE-BUILD (parallel)                  │
│  🔑 trufflehog    🔍 semgrep    📦 trivy fs     │
│  (secrets)        (SAST)        (dependencies)   │
└────────────────────┬────────────────────────────┘
                     │ all pass
                     ▼
              🏗️ Docker Build
                     │
                     ▼
┌─────────────────────────────────────────────────┐
│           POST-BUILD (parallel)                  │
│  🐳 trivy image   🌐 OWASP ZAP   📋 syft       │
│  (container CVEs)  (DAST)         (SBOM)         │
└────────────────────┬────────────────────────────┘
                     │ all pass
                     ▼
              ✍️ cosign (sign image)
                     │
                     ▼
              🚀 Deploy (verified)
```

## Tool Comparison

| Tool | Stage | What It Scans | Alternatives | License |
|------|-------|---------------|-------------|---------|
| **trufflehog** | Secret Scanning | Credentials, API keys, tokens in code & git history | GitLeaks, detect-secrets, GitHub Secret Scanning | AGPL-3.0 |
| **semgrep** | SAST | Code vulnerabilities, OWASP Top 10 patterns | SonarQube, CodeQL, Bandit | LGPL-2.1 |
| **trivy** | Dependency + Container | CVEs in OS packages, libraries, container images | Grype, Snyk, OWASP Dependency-Check, Clair | Apache-2.0 |
| **OWASP ZAP** | DAST | Runtime vulnerabilities (XSS, SQLi, CSRF, headers) | Nuclei, Nikto, Burp Suite | Apache-2.0 |
| **syft** | SBOM | Software inventory (packages, versions, licenses) | Trivy SBOM, CycloneDX tools, Microsoft SBOM Tool | Apache-2.0 |
| **cosign** | Image Signing | Supply chain integrity (cryptographic signatures) | Notary v2, GPG, AWS Signer | Apache-2.0 |

## Project Structure

```
.
├── .github/workflows/
│   ├── devsecops.yml        # Full pipeline (push to main)
│   └── pr-security.yml      # Lightweight PR checks
├── configs/
│   ├── semgrep.yml          # Semgrep rules configuration
│   ├── trivy.yaml           # Trivy scanner configuration
│   ├── zap-baseline.conf    # OWASP ZAP scan rules
│   └── .trivyignore         # Known false positives
├── policies/
│   ├── dockerfile.rego      # Dockerfile best practices (OPA)
│   └── kubernetes.rego      # K8s manifest policies (OPA)
├── scripts/
│   ├── scan-local.sh        # Run all scans locally
│   └── generate-report.sh   # Aggregate results into HTML report
├── docs/
│   ├── tools.md             # Tool descriptions and alternatives
│   └── pipeline-stages.md   # Detailed stage explanations
└── assets/screenshots/
```

## Quick Start

### Run security scans locally

```bash
# Make the script executable
chmod +x scripts/scan-local.sh

# Run all scans
./scripts/scan-local.sh
```

### Prerequisites for local scanning

```bash
# Install tools (macOS)
brew install semgrep trivy conftest
# trufflehog runs via Docker

# Install tools (Linux)
pip install semgrep
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh
# trufflehog runs via Docker
```

### Generate HTML report

```bash
# After downloading artifacts from CI or running local scans
chmod +x scripts/generate-report.sh
./scripts/generate-report.sh ./results/
```

### Use in your project

1. Copy `.github/workflows/` to your repository
2. Copy `configs/` for tool configurations
3. Adjust `configs/zap-baseline.conf` rules for your application
4. Set up a `production` environment in GitHub Settings → Environments
5. Push to `main` and watch the pipeline run

## How Each Stage Works

| Stage | Tool | Runs When | Fails If |
|-------|------|-----------|----------|
| Secret Scanning | trufflehog | Every push & PR | Verified secrets found |
| SAST | semgrep | Every push & PR | High/critical code issues |
| Dependency Scan | trivy fs | Every push & PR | High/critical CVEs in deps |
| Build | docker | Pre-build checks pass | Build error |
| Container Scan | trivy image | After build | High/critical CVEs in image |
| DAST | OWASP ZAP | After build | XSS, SQLi, command injection |
| SBOM | syft | After build | — (always generates) |
| Sign Image | cosign | All post-build pass | Signing failure |
| Deploy | kubectl/ecs/etc | Image signed | Signature verification fails |

## Policy Enforcement (OPA/Conftest)

Dockerfile and Kubernetes manifests are validated against OPA policies:

```bash
# Check Dockerfile
conftest test Dockerfile --policy policies/

# Check Kubernetes manifests
conftest test k8s/ --policy policies/
```

**Dockerfile policies:**
- No `latest` tag in FROM
- USER instruction required (no root)
- HEALTHCHECK required

**Kubernetes policies:**
- Resource limits (CPU + memory) required
- No privileged containers
- Readiness probe required

## Further Reading

- [Tool Details & Alternatives](docs/tools.md)
- [Pipeline Stage Deep Dive](docs/pipeline-stages.md)
- [OWASP DevSecOps Guideline](https://owasp.org/www-project-devsecops-guideline/)
- [Sigstore / cosign](https://docs.sigstore.dev/)
- [NIST SSDF](https://csrc.nist.gov/Projects/ssdf)

## References

- [Semgrep Documentation](https://semgrep.dev/docs/)
- [TruffleHog](https://github.com/trufflesecurity/trufflehog)
- [Trivy Scanner](https://aquasecurity.github.io/trivy/)
- [Checkov IaC Scanner](https://www.checkov.io/1.Welcome/Quick%20Start.html)
- [Cosign Signing](https://docs.sigstore.dev/cosign/signing/signing_with_containers/)
- [OWASP DevSecOps Guideline](https://owasp.org/www-project-devsecops-guideline/)
