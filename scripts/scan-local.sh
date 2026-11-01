#!/usr/bin/env bash
# =============================================================================
# Local Security Scanner — Run all scans before pushing
# =============================================================================
# Usage: ./scripts/scan-local.sh
# Prerequisites: docker, semgrep, trivy (install via brew/apt or use docker)
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'
FAIL=0

echo "============================================="
echo "  DevSecOps Local Security Scanner"
echo "============================================="
echo ""

# --- 1. Secret Scanning (trufflehog) ---
echo -e "${YELLOW}[1/4] 🔑 Secret Scanning (trufflehog)...${NC}"
if command -v docker &>/dev/null; then
  docker run --rm -v "$PWD:/repo" \
    trufflesecurity/trufflehog:latest \
    filesystem /repo \
    --results=verified,unknown \
    --json > /tmp/trufflehog-local.json 2>&1 || true

  VERIFIED=$(grep -c '"Verified":true' /tmp/trufflehog-local.json 2>/dev/null || echo "0")
  if [ "$VERIFIED" -gt 0 ]; then
    echo -e "${RED}  ❌ Found $VERIFIED verified secret(s)!${NC}"
    FAIL=1
  else
    echo -e "${GREEN}  ✅ No verified secrets found${NC}"
  fi
else
  echo -e "${YELLOW}  ⚠ Docker not found — skipping trufflehog${NC}"
fi

# --- 2. SAST (semgrep) ---
echo -e "${YELLOW}[2/4] 🔍 SAST (semgrep)...${NC}"
if command -v semgrep &>/dev/null; then
  semgrep scan \
    --config=p/security-audit \
    --config=p/owasp-top-ten \
    --json \
    --output=/tmp/semgrep-local.json \
    . 2>/dev/null || true

  ERRORS=$(jq '[.results[] | select(.extra.severity == "ERROR")] | length' /tmp/semgrep-local.json 2>/dev/null || echo "0")
  TOTAL=$(jq '.results | length' /tmp/semgrep-local.json 2>/dev/null || echo "0")
  if [ "$ERRORS" -gt 0 ]; then
    echo -e "${RED}  ❌ Found $ERRORS high severity issue(s) ($TOTAL total)${NC}"
    FAIL=1
  else
    echo -e "${GREEN}  ✅ No high severity issues ($TOTAL total findings)${NC}"
  fi
else
  echo -e "${YELLOW}  ⚠ semgrep not found — install: pip install semgrep${NC}"
fi

# --- 3. Dependency Scan (trivy) ---
echo -e "${YELLOW}[3/4] 📦 Dependency Scan (trivy)...${NC}"
if command -v trivy &>/dev/null; then
  trivy fs --config configs/trivy.yaml --format json --output /tmp/trivy-local.json . 2>/dev/null || true

  CRITICAL=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length' /tmp/trivy-local.json 2>/dev/null || echo "0")
  HIGH=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH")] | length' /tmp/trivy-local.json 2>/dev/null || echo "0")
  if [ "$CRITICAL" -gt 0 ] || [ "$HIGH" -gt 0 ]; then
    echo -e "${RED}  ❌ Found $CRITICAL critical, $HIGH high vulnerabilities${NC}"
    FAIL=1
  else
    echo -e "${GREEN}  ✅ No high/critical vulnerabilities${NC}"
  fi
else
  echo -e "${YELLOW}  ⚠ trivy not found — install: brew install trivy${NC}"
fi

# --- 4. Dockerfile Policy Check (conftest) ---
echo -e "${YELLOW}[4/4] 📝 Dockerfile Policy Check (conftest)...${NC}"
if command -v conftest &>/dev/null && [ -f Dockerfile ]; then
  conftest test Dockerfile --policy policies/ 2>/tmp/conftest-local.txt || true
  VIOLATIONS=$(grep -c "FAIL" /tmp/conftest-local.txt 2>/dev/null || echo "0")
  if [ "$VIOLATIONS" -gt 0 ]; then
    echo -e "${RED}  ❌ Found $VIOLATIONS Dockerfile policy violation(s)${NC}"
    cat /tmp/conftest-local.txt
    FAIL=1
  else
    echo -e "${GREEN}  ✅ Dockerfile passes all policies${NC}"
  fi
elif [ ! -f Dockerfile ]; then
  echo -e "${YELLOW}  ⚠ No Dockerfile found — skipping${NC}"
else
  echo -e "${YELLOW}  ⚠ conftest not found — install: brew install conftest${NC}"
fi

# --- Summary ---
echo ""
echo "============================================="
if [ "$FAIL" -gt 0 ]; then
  echo -e "${RED}  ❌ SECURITY ISSUES FOUND — fix before pushing${NC}"
  echo "============================================="
  exit 1
else
  echo -e "${GREEN}  ✅ ALL CHECKS PASSED — safe to push${NC}"
  echo "============================================="
  exit 0
fi
