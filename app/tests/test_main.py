import pytest

from app.main import app


@pytest.fixture
def client():
    return app.test_client()


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_hello_valid_name(client):
    r = client.get("/hello?name=Nicloud")
    assert r.status_code == 200
    assert r.get_json() == {"message": "hello, Nicloud"}


@pytest.mark.parametrize("name", ["<script>alert(1)</script>", "a" * 41, "' OR 1=1 --"])
def test_hello_rejects_bad_input(client, name):
    r = client.get("/hello", query_string={"name": name})
    assert r.status_code == 400


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
