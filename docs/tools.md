# Security Tools Reference

This document describes each tool in the DevSecOps pipeline, why it was chosen, and available alternatives.

---

## 🔑 trufflehog — Secret Scanning

**What it does:** Scans git history, files, and other sources for leaked credentials, API keys, tokens, and other secrets. Uses 700+ detectors with verification against live APIs.

**Why chosen:**
- Verifies secrets against live services (reduces false positives dramatically)
- Scans full git history, not just current state
- Supports pre-commit hooks for shift-left
- Active development by Truffle Security

**Alternatives:**
| Tool | Notes |
|------|-------|
| GitLeaks | Fast, regex-based, good for pre-commit hooks |
| detect-secrets (Yelp) | Lightweight, good baseline approach |
| GitHub Secret Scanning | Built-in for GitHub, but limited to known patterns |

---

## 🔍 semgrep — SAST (Static Application Security Testing)

**What it does:** Analyzes source code for security vulnerabilities, bugs, and anti-patterns using lightweight static analysis. Supports 30+ languages with a large community rule registry.

**Why chosen:**
- Fast — runs in seconds, not minutes
- Language-agnostic pattern matching (no compilation needed)
- Curated rule packs: `p/security-audit`, `p/owasp-top-ten`
- Easy to write custom rules in YAML
- Open source core with optional cloud platform

**Alternatives:**
| Tool | Notes |
|------|-------|
| SonarQube | Full platform, heavier setup, community edition is OSS |
| CodeQL | Powerful semantic analysis, GitHub-native, steeper learning curve |
| Bandit | Python-only SAST |
| ESLint security plugins | JavaScript/TypeScript only |

---

## 📦 trivy — Dependency & Container Scanning

**What it does:** Scans filesystems, container images, git repositories, and Kubernetes clusters for vulnerabilities, misconfigurations, and secrets. Covers OS packages and language-specific dependencies.

**Why chosen:**
- Single tool for both dependency scanning (`trivy fs`) and container scanning (`trivy image`)
- Comprehensive vulnerability database (NVD, GitHub Advisory, etc.)
- Fast — uses local DB cache
- Supports SBOM input/output
- Zero configuration needed for basic scans

**Alternatives:**
| Tool | Notes |
|------|-------|
| Grype (Anchore) | Fast vulnerability scanner, pairs well with syft |
| Snyk | Commercial with free tier, good developer experience |
| OWASP Dependency-Check | Java-focused, broad language support |
| Clair | Container-focused, used by Quay registry |

---

## 🌐 OWASP ZAP — DAST (Dynamic Application Security Testing)

**What it does:** Actively scans a running web application for vulnerabilities by sending crafted requests and analyzing responses. Detects XSS, SQL injection, CSRF, and other runtime vulnerabilities.

**Why chosen:**
- Industry standard for DAST, maintained by OWASP
- Baseline scan mode is fast and CI-friendly
- Extensive rule set covering OWASP Top 10
- Docker-based — no installation needed
- Free and open source

**Alternatives:**
| Tool | Notes |
|------|-------|
| Nuclei | Template-based scanner, very fast, good for known CVEs |
| Nikto | Classic web server scanner, less maintained |
| Burp Suite | Gold standard for manual testing, commercial |
| DAST in Snyk | Commercial, integrated with Snyk platform |

---

## 📋 syft — SBOM Generation

**What it does:** Generates a Software Bill of Materials (SBOM) listing every package, library, and dependency in a container image or filesystem. Outputs in standard formats (CycloneDX, SPDX).

**Why chosen:**
- Supports CycloneDX and SPDX formats (industry standards)
- Deep container image analysis (all layers)
- Pairs with Grype for vulnerability matching
- Part of the Anchore open source ecosystem
- Required for compliance (Executive Order 14028, EU CRA)

**Alternatives:**
| Tool | Notes |
|------|-------|
| Trivy SBOM | Trivy can also generate SBOMs |
| CycloneDX tools | Language-specific SBOM generators |
| Microsoft SBOM Tool | Cross-platform, supports SPDX |

---

## ✍️ cosign — Image Signing

**What it does:** Cryptographically signs container images to prove they were built by your pipeline and haven't been tampered with. Supports keyless signing via OIDC (Sigstore).

**Why chosen:**
- Keyless signing — no key management needed (uses GitHub OIDC)
- Part of the Sigstore project (Linux Foundation)
- Can attach SBOMs and attestations to images
- Verification at deploy time ensures supply chain integrity
- Becoming the industry standard for container signing

**Alternatives:**
| Tool | Notes |
|------|-------|
| Notary v2 | Docker Content Trust, more complex setup |
| GPG signing | Manual key management, not container-native |
| AWS Signer | AWS-specific, good for ECR workflows |
