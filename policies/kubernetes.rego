# =============================================================================
# OPA/Conftest Policy: Kubernetes Manifest Best Practices
# =============================================================================
# Enforces:
#   1. Resource limits (CPU and memory) are required
#   2. No privileged containers
#   3. Readiness probe is required
# Usage: conftest test k8s-manifests/ --policy policies/
# =============================================================================

package main

import rego.v1

# Deny containers without resource limits — prevents noisy neighbor issues
deny contains msg if {
	container := input_containers[_]
	not container.resources.limits
	msg := sprintf("Container '%s': resource limits (cpu, memory) are required", [container.name])
}

deny contains msg if {
	container := input_containers[_]
	container.resources.limits
	not container.resources.limits.memory
	msg := sprintf("Container '%s': memory limit is required", [container.name])
}

deny contains msg if {
	container := input_containers[_]
	container.resources.limits
	not container.resources.limits.cpu
	msg := sprintf("Container '%s': CPU limit is required", [container.name])
}

# Deny privileged containers — breaks container isolation
deny contains msg if {
	container := input_containers[_]
	container.securityContext.privileged == true
	msg := sprintf("Container '%s': privileged mode is not allowed", [container.name])
}

# Deny containers running as root
deny contains msg if {
	container := input_containers[_]
	container.securityContext.runAsUser == 0
	msg := sprintf("Container '%s': running as root (UID 0) is not allowed", [container.name])
}

# Require readiness probe — ensures traffic only goes to healthy pods
deny contains msg if {
	container := input_containers[_]
	not container.readinessProbe
	msg := sprintf("Container '%s': readinessProbe is required", [container.name])
}

# Helper: extract containers from Deployment, StatefulSet, DaemonSet, Pod
input_containers contains container if {
	container := input.spec.template.spec.containers[_]
}

input_containers contains container if {
	container := input.spec.containers[_]
}
