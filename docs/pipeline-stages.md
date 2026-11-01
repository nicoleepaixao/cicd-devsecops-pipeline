# Pipeline Stages — Detailed Explanation

This document explains each stage of the DevSecOps pipeline, what it does, why it matters, and how it's configured.

---

## Pipeline Flow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        DevSecOps Pipeline                               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                  │
│  │  🔑 Secret   │  │  🔍 SAST     │  │  📦 Deps     │   ← Pre-Build   │
│  │  Scanning    │  │  (semgrep)   │  │  (trivy fs)  │     (parallel)   │
│  │  (trufflehog)│  │              │  │              │                  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘                  │
│         │                 │                 │                           │
│         └────────────┬────┴─────────────────┘                          │
│                      ▼                                                  │
│              ┌──────────────┐                                           │
│              │  🏗️ Build    │   ← Only if all pre-build checks pass    │
│              │  (docker)    │                                           │
│              └──────┬───────┘                                           │
│                     │                                                   │
│         ┌───────────┼───────────┐                                      │
│         ▼           ▼           ▼                                       │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐                               │
│  │ 🐳 Image │ │ 🌐 DAST  │ │ 📋 SBOM  │   ← Post-Build (parallel)    │
│  │ Scan     │ │ (ZAP)    │ │ (syft)   │                               │
│  │ (trivy)  │ │          │ │          │                               │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘                               │
│       │             │            │                                      │
│       └─────────┬───┴────────────┘                                     │
│                 ▼                                                        │
│         ┌──────────────┐                                                │
│         │  ✍️ Sign     │   ← Only if all post-build checks pass       │
│         │  (cosign)    │                                                │
│         └──────┬───────┘                                                │
│                ▼                                                        │
│         ┌──────────────┐                                                │
│         │  🚀 Deploy   │   ← Verifies signature before deploying      │
│         └──────────────┘                                                │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Stage Details

### 1. 🔑 Secret Scanning (trufflehog)

**When:** First stage, runs in parallel with SAST and dependency scan.

**What it checks:**
- Hardcoded API keys, tokens, passwords in source code
- Secrets in git history (not just current commit)
- Verified secrets (actually tested against live APIs)

**Failure criteria:** Pipeline fails if any **verified** secrets are found.

**Why it matters:** Leaked credentials are the #1 cause of breaches. Catching them before they reach a remote repository prevents exposure.

---

### 2. 🔍 SAST — Static Analysis (semgrep)

**When:** First stage, runs in parallel with secret scanning and dependency scan.

**What it checks:**
- SQL injection patterns
- Cross-site scripting (XSS) vectors
- Insecure deserialization
- Hardcoded credentials in code
- OWASP Top 10 vulnerability patterns

**Failure criteria:** Pipeline fails if any **ERROR** (high) severity findings exist.

**Why it matters:** Catches vulnerabilities in your own code before they're deployed. Much cheaper to fix at this stage than in production.

---

### 3. 📦 Dependency Scanning (trivy fs)

**When:** First stage, runs in parallel with secret and SAST scans.

**What it checks:**
- Known CVEs in direct and transitive dependencies
- Vulnerable OS packages
- Language-specific packages (npm, pip, go, maven, etc.)

**Failure criteria:** Pipeline fails if any **HIGH** or **CRITICAL** CVEs are found (ignoring unfixed).

**Why it matters:** 80%+ of application code comes from dependencies. A single vulnerable library can compromise the entire application.

---

### 4. 🏗️ Build (Docker)

**When:** After all three pre-build security checks pass.

**What it does:**
- Builds the container image with `--no-cache` (ensures fresh layers)
- Pushes to GitHub Container Registry (ghcr.io)
- Tags with both commit SHA and `latest`

**Why `--no-cache`:** Ensures every build pulls fresh base images and doesn't reuse potentially vulnerable cached layers.

---

### 5. 🐳 Container Scanning (trivy image)

**When:** After build, runs in parallel with DAST and SBOM generation.

**What it checks:**
- CVEs in the base image OS packages
- Vulnerabilities in application dependencies within the image
- Misconfigurations in the image

**Failure criteria:** Pipeline fails if any **HIGH** or **CRITICAL** CVEs are found.

**Why it matters:** The built image may contain vulnerabilities not present in the source code — from the base image, system packages, or build-time dependencies.

---

### 6. 🌐 DAST — Dynamic Analysis (OWASP ZAP)

**When:** After build, runs in parallel with container scan and SBOM.

**What it does:**
1. Starts the application container
2. Waits for health check to pass
3. Runs ZAP baseline scan against the running app
4. Tests for XSS, SQL injection, CSRF, header issues, etc.

**Failure criteria:** Pipeline fails based on rules in `configs/zap-baseline.conf` (XSS, SQLi, command injection = FAIL).

**Why it matters:** Some vulnerabilities only manifest at runtime. DAST finds issues that static analysis cannot — like misconfigured headers, authentication bypasses, and injection flaws.

---

### 7. 📋 SBOM Generation (syft)

**When:** After build, runs in parallel with container scan and DAST.

**What it does:**
- Analyzes all layers of the container image
- Generates a CycloneDX JSON SBOM
- Lists every package, library, and dependency with versions

**Why it matters:** SBOMs are increasingly required by regulation (US Executive Order 14028, EU Cyber Resilience Act). They enable downstream consumers to assess their exposure when new CVEs are disclosed.

---

### 8. ✍️ Image Signing (cosign)

**When:** After container scan, DAST, and SBOM all pass.

**What it does:**
- Signs the container image using keyless signing (GitHub OIDC → Sigstore)
- Attaches the SBOM to the signed image
- Creates a verifiable proof that this image was built by this pipeline

**Why it matters:** Without signing, anyone with registry access could push a malicious image. Signing ensures only images from your CI/CD pipeline are deployed.

---

### 9. 🚀 Deploy

**When:** After image signing succeeds. Requires `production` environment approval.

**What it does:**
1. Verifies the image signature using cosign
2. Deploys the verified image to the target environment

**Why signature verification at deploy:** Defense in depth. Even if the registry is compromised, unsigned or tampered images will be rejected.
