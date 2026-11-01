#!/usr/bin/env bash
# =============================================================================
# Security Report Generator
# =============================================================================
# Aggregates all scan results into a single HTML report.
# Usage: ./scripts/generate-report.sh [results-dir]
# Default results-dir: ./results/
# =============================================================================

set -euo pipefail

RESULTS_DIR="${1:-./results}"
OUTPUT="$RESULTS_DIR/security-report.html"
TIMESTAMP=$(date -u +"%Y-%m-%d %H:%M:%S UTC")

mkdir -p "$RESULTS_DIR"

# Count findings from each scanner
count_json_findings() {
  local file="$1"
  local query="$2"
  if [ -f "$file" ]; then
    jq "$query" "$file" 2>/dev/null || echo "0"
  else
    echo "N/A"
  fi
}

TRUFFLEHOG_COUNT=$([ -f "$RESULTS_DIR/trufflehog-results.json" ] && grep -c '"SourceMetadata"' "$RESULTS_DIR/trufflehog-results.json" 2>/dev/null || echo "0")
SEMGREP_TOTAL=$(count_json_findings "$RESULTS_DIR/semgrep-results.json" '.results | length')
SEMGREP_HIGH=$(count_json_findings "$RESULTS_DIR/semgrep-results.json" '[.results[] | select(.extra.severity == "ERROR")] | length')
TRIVY_FS_CRITICAL=$(count_json_findings "$RESULTS_DIR/trivy-fs-results.json" '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length')
TRIVY_FS_HIGH=$(count_json_findings "$RESULTS_DIR/trivy-fs-results.json" '[.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH")] | length')
TRIVY_IMG_CRITICAL=$(count_json_findings "$RESULTS_DIR/trivy-image-results.json" '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length')
TRIVY_IMG_HIGH=$(count_json_findings "$RESULTS_DIR/trivy-image-results.json" '[.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH")] | length')

cat > "$OUTPUT" <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DevSecOps Security Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 900px; margin: 0 auto; padding: 2rem; background: #0d1117; color: #c9d1d9; }
    h1 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; }
    h2 { color: #79c0ff; margin-top: 2rem; }
    table { width: 100%; border-collapse: collapse; margin: 1rem 0; }
    th, td { padding: 0.75rem; text-align: left; border: 1px solid #30363d; }
    th { background: #161b22; color: #58a6ff; }
    .pass { color: #3fb950; } .fail { color: #f85149; } .warn { color: #d29922; }
    .badge { padding: 0.25rem 0.75rem; border-radius: 1rem; font-weight: bold; font-size: 0.85rem; }
    .badge-pass { background: #0d2818; color: #3fb950; border: 1px solid #238636; }
    .badge-fail { background: #2d1215; color: #f85149; border: 1px solid #da3633; }
    .timestamp { color: #8b949e; font-size: 0.9rem; }
    .summary { background: #161b22; padding: 1.5rem; border-radius: 0.5rem; border: 1px solid #30363d; }
  </style>
</head>
<body>
  <h1>🛡️ DevSecOps Security Report</h1>
  <p class="timestamp">Generated: ${TIMESTAMP}</p>

  <div class="summary">
    <h2>Summary</h2>
    <table>
      <tr>
        <th>Scanner</th><th>Tool</th><th>Findings</th><th>Status</th>
      </tr>
      <tr>
        <td>🔑 Secrets</td><td>trufflehog</td>
        <td>${TRUFFLEHOG_COUNT} finding(s)</td>
        <td>$([ "$TRUFFLEHOG_COUNT" = "0" ] && echo '<span class="badge badge-pass">PASS</span>' || echo '<span class="badge badge-fail">FAIL</span>')</td>
      </tr>
      <tr>
        <td>🔍 SAST</td><td>semgrep</td>
        <td>${SEMGREP_TOTAL} total (${SEMGREP_HIGH} high)</td>
        <td>$([ "$SEMGREP_HIGH" = "0" ] && echo '<span class="badge badge-pass">PASS</span>' || echo '<span class="badge badge-fail">FAIL</span>')</td>
      </tr>
      <tr>
        <td>📦 Dependencies</td><td>trivy fs</td>
        <td>${TRIVY_FS_CRITICAL} critical, ${TRIVY_FS_HIGH} high</td>
        <td>$([ "$TRIVY_FS_CRITICAL" = "0" ] && [ "$TRIVY_FS_HIGH" = "0" ] && echo '<span class="badge badge-pass">PASS</span>' || echo '<span class="badge badge-fail">FAIL</span>')</td>
      </tr>
      <tr>
        <td>🐳 Container</td><td>trivy image</td>
        <td>${TRIVY_IMG_CRITICAL} critical, ${TRIVY_IMG_HIGH} high</td>
        <td>$([ "$TRIVY_IMG_CRITICAL" = "0" ] && [ "$TRIVY_IMG_HIGH" = "0" ] && echo '<span class="badge badge-pass">PASS</span>' || echo '<span class="badge badge-fail">FAIL</span>')</td>
      </tr>
    </table>
  </div>

  <h2>🔑 Secret Scanning (trufflehog)</h2>
  <pre>$([ -f "$RESULTS_DIR/trufflehog-results.json" ] && head -100 "$RESULTS_DIR/trufflehog-results.json" || echo "No results file found")</pre>

  <h2>🔍 SAST (semgrep)</h2>
  <pre>$([ -f "$RESULTS_DIR/semgrep-results.json" ] && jq '.results[] | {rule: .check_id, file: .path, line: .start.line, severity: .extra.severity, message: .extra.message}' "$RESULTS_DIR/semgrep-results.json" 2>/dev/null | head -200 || echo "No results file found")</pre>

  <h2>📦 Dependency Scan (trivy fs)</h2>
  <pre>$([ -f "$RESULTS_DIR/trivy-fs-results.json" ] && jq '.Results[]?.Vulnerabilities[]? | {id: .VulnerabilityID, pkg: .PkgName, severity: .Severity, title: .Title}' "$RESULTS_DIR/trivy-fs-results.json" 2>/dev/null | head -200 || echo "No results file found")</pre>

  <h2>🐳 Container Scan (trivy image)</h2>
  <pre>$([ -f "$RESULTS_DIR/trivy-image-results.json" ] && jq '.Results[]?.Vulnerabilities[]? | {id: .VulnerabilityID, pkg: .PkgName, severity: .Severity, title: .Title}' "$RESULTS_DIR/trivy-image-results.json" 2>/dev/null | head -200 || echo "No results file found")</pre>

  <hr>
  <p class="timestamp">🤖 Generated by DevSecOps Pipeline — <a href="https://github.com" style="color:#58a6ff">View in GitHub Actions</a></p>
</body>
</html>
HTML

echo "Report generated: $OUTPUT"
