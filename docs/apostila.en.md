<!-- curso: Nicloud · Security in software delivery -->
# Module 1 – A DevSecOps pipeline, gate by gate

## Learning objectives

In this module, you will learn to:

- Explain what **shift-left** means and why a gate early in the pipeline costs less than an alert in production.
- Tell **SAST**, **SCA** and **DAST** apart, saying what each one sees and what it misses.
- Scan the Git history for secrets and explain why deleting the file does not fix a leak.
- Write and test your own Semgrep rules and OPA policies with Conftest.
- Harden a container image and a Kubernetes Deployment.
- Generate an **SBOM** and sign the image with cosign without storing any key.
- Pin actions and images so nobody can swap what runs in the pipeline.

## Architecture

The developer pushes or opens a pull request. Five gates run in parallel; only if all of them pass is the image built, tested and, on `main`, published and signed.

![](arquitetura.en.png)

## Shift-left and gates

<u>**Shift-left**</u> means moving security checks to the start of the cycle, where fixing is cheap. A password caught in the pull request costs one commit. The same password found after six months in production costs rotating the credential, investigating who used it and explaining it to the customer.

A <u>**gate**</u> is a step that **blocks** the pipeline when it finds a problem. A tool that only produces a report and never fails turns into noise: nobody reads it. That is why every step in this repository has a clear blocking rule, listed in the README table.

### Example: the order of the gates in this repo

File `.github/workflows/devsecops.yml`. The build only starts once the first five jobs have passed:

```yaml
build:
  name: "6 · Build"
  needs: [secrets, sast, tests, policy, sca]
```

Gates 1 to 5 run in parallel, so the pipeline takes as long as the slowest one, not the sum of all.

## Secrets in the Git history

Git keeps **every** version of every file. If someone committed a key and deleted it in the next commit, the key is still there, one `git log -p` away. That is why the scanner has to read the <u>**history**</u>, not only today's files.

### Example: TruffleHog in this repo

```yaml
- uses: actions/checkout@3d3c42e5... # v7.0.1
  with:
    fetch-depth: 0 # the whole history, not only the last commit
- run: |
    docker run --rm -v "$PWD:/repo" "$TRUFFLEHOG_IMAGE" \
      git file:///repo --results=verified,unknown --fail --no-update
```

TruffleHog tries to **verify** every credential it finds (with a read-only call to the provider's API). `verified` is a key that works; `unknown` is one it could not test. Both block. Found a real key? Deleting the commit is not enough: **revoke the key** first, because it has already been exposed.

## SAST with Semgrep

<u>**SAST**</u> (Static Application Security Testing) reads the code without running it and looks for dangerous patterns: SQL built by concatenation, `eval` on user input, credentials in code. It sees all the code, but not what only happens at runtime.

<u>**Semgrep**</u> rules are written in the shape of the code itself, which makes in-house rules easy to write.

### Example: the rule that never worked

The repository had its own credential rule from day one:

```yaml
- pattern: $VAR = "...password..."
```

In Semgrep, `"..."` matches **any** string, but `"...password..."` does **not** search for the word inside it. The rule caught nothing, and the pipeline stayed green. This only came out when a password was planted on purpose in a copy of the repository and nothing complained.

The fixed version, in `configs/semgrep.yml`, looks at the variable **name**:

```yaml
- id: hardcoded-credentials
  patterns:
    - pattern: $VAR = "$VALUE"
    - metavariable-regex:
        metavariable: $VAR
        regex: (?i).*(password|passwd|secret|api_?key|token|credential).*
    - metavariable-regex:
        metavariable: $VALUE
        regex: .{6,}
```

### Example: a test for the rule itself

So it cannot break silently again, `configs/semgrep.py` holds annotated cases that Semgrep checks with `semgrep --test configs/`:

```python
# ruleid: hardcoded-credentials
db_password = "SuperSecret123password"

# ok: hardcoded-credentials
password = os.environ["DB_PASSWORD"]
```

`ruleid` must be flagged; `ok` must not. If the rule changes and stops catching the password, the test fails and the pipeline stops.

## SCA and configuration with Trivy

<u>**SCA**</u> (Software Composition Analysis) looks at **dependencies**: does the library you installed have a known CVE? Most of an application's code today comes from third parties, so this is where most vulnerabilities show up.

<u>**Trivy**</u> does SCA and two more things in the same command: it looks for **misconfigurations** in Dockerfiles and Kubernetes manifests, and it looks for secrets.

### Example: block only what has a fix

File `configs/trivy.yaml`:

```yaml
severity: [HIGH, CRITICAL]
exit-code: 1
vulnerability:
  ignore-unfixed: true
```

`ignore-unfixed` avoids blocking on a CVE that has no fixed version yet: there would be nothing to upgrade to. It still shows up in the full report. During this repo's validation, swapping `flask==3.1.3` for `flask==2.2.0` made Trivy stop the pipeline with CVE-2023-30861.

## Policy as code with OPA

<u>**Policy as code**</u> means writing the company's rules ("containers do not run as root", "every Deployment has a memory limit") as versioned, tested code instead of a best-practices PDF. <u>**Conftest**</u> runs policies written in **Rego**, the Open Policy Agent (OPA) language, against configuration files.

### Example: separate namespaces

Both policy files used `package main`. Conftest merges everything in the same package, so the rule "the Dockerfile needs a USER" was also applied to the Kubernetes YAML. Now each file has its own package and the pipeline picks which one to use:

```bash
conftest test Dockerfile -p policies -n docker
conftest test k8s/      -p policies -n kubernetes
```

File `policies/kubernetes.rego` (excerpt):

```rego
deny contains msg if {
	container := input_containers[_]
	not container.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("Container '%s': set securityContext.allowPrivilegeEscalation: false", [container.name])
}
```

The policies have tests too (`policies/*_test.rego`), run with `conftest verify`. There are 8 cases, 4 per policy. For Kubernetes, for example, a good Deployment passes, while a privileged one, one without limits and one using `latest` fail.

## A hardened container

This repo's Dockerfile applies four rules:

| Rule | Line | Why |
|---|---|---|
| Base pinned by digest | `FROM python:3.13-slim@sha256:ae14…` | A tag can start pointing to another image. The digest is the content |
| Unprivileged user | `USER 10001` | If the app is compromised, the attacker is not root in the container |
| Healthcheck | `HEALTHCHECK … /health` | The orchestrator knows when to restart it |
| No pip at runtime | `pip uninstall -y pip setuptools wheel` | The container never installs anything, and the libraries bundled inside pip were the only HIGH CVEs in the image |

The last item came from Trivy itself: the first image had 5 HIGH findings, all in `urllib3` and `msgpack` **inside pip**, not in the app. Removing pip cleared the list.

### Example: the Deployment

File `k8s/deployment.yaml` (excerpt):

```yaml
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
volumeMounts:
  - name: tmp
    mountPath: /tmp # gunicorn needs a writable temp dir
```

With a **read-only** filesystem, an attacker cannot write a binary into the container. `/tmp` is the only exception, on an `emptyDir` volume.

## DAST with OWASP ZAP

<u>**DAST**</u> (Dynamic Application Security Testing) tests the application **while it runs**, from the outside, the way an attacker would. It does not see the code, but it sees what SAST cannot: HTTP headers, cookies, error messages, the server's real behavior.

The <u>**OWASP ZAP**</u> **baseline** crawls the app and runs passive checks, with no destructive attack. It fits in a pull request.

### Example: what blocks

File `configs/zap-baseline.conf`. Each line is an `id`, an action and a name, separated by tabs:

```
10021	FAIL	(X-Content-Type-Options Header Missing)
10038	FAIL	(Content Security Policy (CSP) Header Not Set)
40012	FAIL	(Cross Site Scripting (Reflected))
10049	INFO	(Non-Storable Content: the API sends Cache-Control: no-store on purpose)
```

The original file had only two columns, and ZAP refused to load it. It was one more step that had never run. On its first real run, ZAP pointed out that the CSP had no `form-action`. The app now sends `form-action 'none'; base-uri 'none'`, and the result is 67 passed checks and no warnings.

## SBOM and signing

An <u>**SBOM**</u> (Software Bill of Materials) lists everything inside the image: system packages, libraries, versions. When a new CVE comes out, you search the SBOMs instead of opening image after image. Syft generates the SBOM in CycloneDX format.

A <u>**signature**</u> proves the image came out of this pipeline and was not swapped on the way. **cosign** does this in <u>**keyless**</u> mode: instead of a private key stored in a secret, it uses the OIDC token GitHub gives the job. Sigstore issues a certificate valid for a few minutes for that identity and records the signature in a public log.

### Example: sign the digest, verify the identity

```bash
cosign sign --yes "ghcr.io/…@sha256:…"
cosign attest --yes --type cyclonedx --predicate sbom.cyclonedx.json "ghcr.io/…@sha256:…"
```

Verification does not accept just any GitHub identity. The old version used `--certificate-identity-regexp=".*"`, which would accept a signature from **any** workflow in **any** repository. The new one requires exactly this one:

```bash
ID="https://github.com/<owner>/<repo>/.github/workflows/devsecops.yml@refs/heads/main"
cosign verify --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE@sha256:…"
```

## Pinning versions

The security pipeline is also third-party code running with access to your repository. An action referenced as `@main` or `@v1` runs whatever the maintainer (or whoever takes over their account) publishes tomorrow. So:

- **Actions pinned by SHA**, with the version in a comment: `actions/checkout@3d3c42e5… # v7.0.1`.
- **Tools run from images with an exact version**: `aquasec/trivy:0.76.1`, not `latest`.
- **Least privilege**: the workflow starts with `contents: read`; only the publish job gets `packages: write` and `id-token: write`.

When Semgrep scanned the old workflow, it found a `curl … | sh` to install Trivy: downloading and running a script straight from the Internet, with no checks at all. The new workflow has none.

## Summary

A **DevSecOps** pipeline puts a **gate** in every phase: secrets in the Git **history**, **SAST** on the code, **SCA** on the dependencies, **policy as code** on the Dockerfile and Kubernetes, image scanning, **DAST** on the running app, and **SBOM** and **signing** at publish time. Each gate has a clear blocking rule, and the first five run in parallel before the build.

The main lesson of this repository: **a tool that never fails proves nothing**. Two Semgrep rules and the ZAP file had been broken from the start, and the pipeline looked secure. Only a negative test (planting problems in a copy and checking the pipeline stops) revealed it. That is why the rules and policies now have their own tests.

In the supply chain, the image is built once and the same bytes are tested and published. cosign signs the **digest** with no stored key, and verification accepts only this workflow's identity. Everything that runs in the pipeline has a pinned version.

## Quiz

A developer committed an AWS key, noticed, and deleted the file in the next commit. TruffleHog still flags it. Why, and what do you do first?

- The key is still in the Git history. First revoke the key in AWS, because it has already been exposed; then clean the history if needed.

Your team wants to know whether any library in the image has the vulnerability disclosed this morning, without scanning every image. What should already exist?

- One SBOM per image. You just search for the package and version in the SBOMs already generated.

SAST passed clean, but the app responds without the `X-Content-Type-Options` header. Which step should catch this?

- DAST. HTTP headers only exist when the app is running; SAST reads the code and does not see the response.

A custom Semgrep rule has not flagged anything in six months. Does that prove the code is clean?

- No. The rule may match nothing. Test the rule with `ruleid` and `ok` cases (`semgrep --test`) and run a negative test by planting the problem.

Why does the pipeline use `actions/checkout@3d3c42e5…` instead of `actions/checkout@v7`?

- A tag can be moved to another commit. A SHA is immutable, so nobody can swap the code that runs with access to the repository.

cosign verification used `--certificate-identity-regexp=".*"`. What is the risk?

- Any workflow in any GitHub repository could produce a valid signature. Verification must require this workflow's exact identity on `main`.

The image had 5 HIGH CVEs, all in libraries inside pip. What is the cleanest fix?

- Remove pip from the final image after installing the dependencies: the container does not need to install anything at runtime.

Conftest reported "No USER instruction found" while testing a Kubernetes Deployment. What is wrong?

- The Dockerfile and Kubernetes policies are in the same Rego package. Split them into packages (`docker`, `kubernetes`) and use `--namespace` for each file type.

## Additional resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Semgrep: testing rules](https://semgrep.dev/docs/writing-rules/testing-rules)
- [Open Policy Agent: policy testing](https://www.openpolicyagent.org/docs/policy-testing)
- [Trivy](https://trivy.dev/)
- [OWASP ZAP](https://www.zaproxy.org/)
- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [Sigstore](https://docs.sigstore.dev/)
- [SLSA: supply chain security levels](https://slsa.dev/)
- [GitHub Actions: security hardening guide](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
