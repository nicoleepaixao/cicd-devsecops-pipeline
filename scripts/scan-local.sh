#!/usr/bin/env bash
# Runs the same gates as .github/workflows/devsecops.yml on your machine,
# with the same tool versions. Only Docker is needed.
#
#   ./scripts/scan-local.sh          all gates, then build, image scan and DAST
#   ./scripts/scan-local.sh --fast   gates only (no image build)
set -uo pipefail
cd "$(dirname "$0")/.."

# Keep in sync with the env block of the workflow
TRIVY_IMAGE=aquasec/trivy:0.76.1
SEMGREP_IMAGE=semgrep/semgrep:1.183.0
TRUFFLEHOG_IMAGE=trufflesecurity/trufflehog:3.99.8
CONFTEST_IMAGE=openpolicyagent/conftest:v0.71.1
ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.0
LOCAL_IMAGE=devsecops-demo:local

failed=()
gate() {
  local name=$1; shift
  printf '%-34s' "$name"
  if out=$("$@" 2>&1); then
    echo "ok"
  else
    echo "FAIL"
    echo "$out" | tail -20 | sed 's/^/    /'
    failed+=("$name")
  fi
}

gate "1 secrets (trufflehog)" docker run --rm -v "$PWD:/repo" "$TRUFFLEHOG_IMAGE" \
  git file:///repo --results=verified,unknown --fail --no-update
gate "2 sast: rule tests" docker run --rm -v "$PWD:/src" -w /src "$SEMGREP_IMAGE" semgrep --test configs/
gate "2 sast (semgrep)" docker run --rm -v "$PWD:/src" -w /src "$SEMGREP_IMAGE" semgrep scan --metrics=off \
  --config p/security-audit --config p/owasp-top-ten --config p/python --config configs/semgrep.yml \
  --severity ERROR --error --quiet .
gate "3 unit tests (pytest)" docker run --rm -v "$PWD:/w" -w /w python:3.13-slim \
  sh -c "pip install -q -r app/requirements-dev.txt 2>/dev/null && python -m pytest -q app"
gate "4 policy: verify" docker run --rm -v "$PWD:/project" -w /project "$CONFTEST_IMAGE" verify -p policies
gate "4 policy: Dockerfile" docker run --rm -v "$PWD:/project" -w /project "$CONFTEST_IMAGE" test Dockerfile -p policies -n docker
gate "4 policy: k8s" docker run --rm -v "$PWD:/project" -w /project "$CONFTEST_IMAGE" test k8s/ -p policies -n kubernetes
gate "5 dependencies and IaC (trivy)" docker run --rm -v "$PWD:/w" -w /w "$TRIVY_IMAGE" fs --quiet \
  --config configs/trivy.yaml --scanners vuln,misconfig,secret .

if [ "${1:-}" != "--fast" ]; then
  gate "6 build" docker build -q -t "$LOCAL_IMAGE" .
  gate "7 image scan (trivy)" docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/w" -w /w \
    "$TRIVY_IMAGE" image --quiet --config configs/trivy.yaml "$LOCAL_IMAGE"

  dast() {
    local wrk; wrk=$(mktemp -d); cp configs/zap-baseline.conf "$wrk/"; chmod 777 "$wrk"
    docker network create dast-local >/dev/null
    docker run -d --rm --name dast-app --network dast-local "$LOCAL_IMAGE" >/dev/null
    sleep 4
    docker run --rm --network dast-local -v "$wrk:/zap/wrk" "$ZAP_IMAGE" \
      zap-baseline.py -t http://dast-app:8080 -c zap-baseline.conf -I
    local rc=$?
    docker rm -f dast-app >/dev/null; docker network rm dast-local >/dev/null; rm -rf "$wrk"
    return $rc
  }
  gate "8 dast (OWASP ZAP)" dast
fi

echo
if [ ${#failed[@]} -eq 0 ]; then
  echo "All gates passed."
else
  echo "Failed: ${failed[*]}"
  exit 1
fi
