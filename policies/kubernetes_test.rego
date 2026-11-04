package kubernetes

import rego.v1

good_container := {
	"name": "app",
	"image": "ghcr.io/example/app:1.0.0",
	"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
	"readinessProbe": {"httpGet": {"path": "/health", "port": 8080}},
	"securityContext": {
		"runAsNonRoot": true,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
	},
}

test_good_deployment_allowed if {
	count(deny) == 0 with input as {"kind": "Deployment", "spec": {"template": {"spec": {"containers": [good_container]}}}}
}

test_privileged_denied if {
	bad := object.union(good_container, {"securityContext": {"privileged": true}})
	count(deny) > 0 with input as {"kind": "Pod", "spec": {"containers": [bad]}}
}

test_missing_limits_denied if {
	bad := object.remove(good_container, ["resources"])
	some msg in deny with input as {"kind": "Pod", "spec": {"containers": [bad]}}
	contains(msg, "resource limits")
}

test_latest_tag_denied if {
	bad := object.union(good_container, {"image": "nginx:latest"})
	some msg in deny with input as {"kind": "Pod", "spec": {"containers": [bad]}}
	contains(msg, "latest")
}
