"""Small HTTP API used as the target of the DevSecOps pipeline.

It is deliberately tiny: the point of this repository is the pipeline,
not the application. It still behaves like a real service: health check,
JSON responses, input validation and security headers.
"""

import os
import re

from flask import Flask, jsonify, request

app = Flask(__name__)

NAME_PATTERN = re.compile(r"^[A-Za-z0-9 _-]{1,40}$")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    return response


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/")
def index():
    return jsonify(service="devsecops-demo", version=os.environ.get("APP_VERSION", "dev"))


@app.get("/hello")
def hello():
    name = request.args.get("name", "world")
    if not NAME_PATTERN.match(name):
        return jsonify(error="name must be 1-40 letters, digits, spaces, _ or -"), 400
    return jsonify(message=f"hello, {name}")
