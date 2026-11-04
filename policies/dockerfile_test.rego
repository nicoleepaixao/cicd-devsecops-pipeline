package docker

import rego.v1

test_root_image_denied if {
	count(deny) > 0 with input as [{"Cmd": "from", "Value": ["python:latest"]}]
}

test_good_dockerfile_allowed if {
	count(deny) == 0 with input as [
		{"Cmd": "from", "Value": ["python:3.13-slim@sha256:abc"]},
		{"Cmd": "user", "Value": ["10001"]},
		{"Cmd": "healthcheck", "Value": ["CMD", "true"]},
	]
}

test_last_user_root_denied if {
	some msg in deny with input as [
		{"Cmd": "from", "Value": ["python:3.13-slim@sha256:abc"]},
		{"Cmd": "user", "Value": ["10001"]},
		{"Cmd": "user", "Value": ["root"]},
		{"Cmd": "healthcheck", "Value": ["CMD", "true"]},
	]
	contains(msg, "last USER")
}

test_tag_without_digest_warns if {
	count(warn) == 1 with input as [{"Cmd": "from", "Value": ["python:3.13-slim"]}]
}
