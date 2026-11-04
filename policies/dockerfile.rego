# =============================================================================
# OPA/Conftest Policy: Dockerfile Best Practices
# =============================================================================
# Enforces:
#   1. No "latest" tag in FROM instructions
#   2. No running as root (USER instruction required)
#   3. HEALTHCHECK instruction required
# Usage: conftest test Dockerfile --policy policies --namespace docker
# =============================================================================

package docker

import rego.v1

# Deny images using the "latest" tag — unpinned tags break reproducibility
deny contains msg if {
	input[i].Cmd == "from"
	val := input[i].Value[0]
	endswith(val, ":latest")
	msg := sprintf("Line %d: Avoid 'latest' tag in FROM — pin a specific version for reproducibility", [i])
}

# Deny images with no tag at all (implicitly latest)
deny contains msg if {
	input[i].Cmd == "from"
	val := input[i].Value[0]
	not contains(val, ":")
	not contains(val, "$") # Allow build args like FROM ${BASE_IMAGE}
	msg := sprintf("Line %d: FROM has no tag — pin a specific version (e.g., :3.12-slim)", [i])
}

# Require a non-root USER instruction
deny contains msg if {
	not has_user_instruction
	msg := "No USER instruction found — containers should not run as root"
}

has_user_instruction if {
	input[i].Cmd == "user"
}

# Require a HEALTHCHECK instruction
deny contains msg if {
	not has_healthcheck
	msg := "No HEALTHCHECK instruction found — add one for container orchestration"
}

has_healthcheck if {
	input[i].Cmd == "healthcheck"
}

# Base images should be pinned by digest: a tag can be moved to different bytes
warn contains msg if {
	input[i].Cmd == "from"
	val := input[i].Value[0]
	not contains(val, "@sha256:")
	not contains(val, "$")
	msg := sprintf("Line %d: pin the base image by digest (image:tag@sha256:...)", [i])
}

# USER root (or 0) as the last USER is the same as no USER at all
deny contains msg if {
	users := [u | input[i].Cmd == "user"; u := input[i].Value[0]]
	count(users) > 0
	users[count(users) - 1] in {"root", "0"}
	msg := "The last USER instruction is root — switch to an unprivileged user"
}
