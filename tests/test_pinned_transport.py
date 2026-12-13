"""Exercise the real Requests transport using only a local test server."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from select import select
import socket
import ssl
from threading import Thread

import pytest
import requests

from auditor import ssrf_guard


LOOPBACK = "127.0.0.1"
HOSTNAME = "auditor.test"
FIXTURES = Path(__file__).with_name("fixtures")
# This certificate and its public test fixture key are only for loopback tests.
CERTIFICATE = FIXTURES / "localhost-cert.pem"
PRIVATE_KEY = FIXTURES / "localhost-key.pem"


@pytest.fixture
def local_server():
    requests_seen = []
    sni_seen = []
    server = None
    worker = None

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests_seen.append((self.connection.getsockname()[0], self.headers["Host"], self.path))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/followed")
            else:
                self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def start(use_tls):
        nonlocal server, worker
        server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(CERTIFICATE, PRIVATE_KEY)

            def record_sni(_socket, hostname, _context):
                sni_seen.append(hostname)

            context.set_servername_callback(record_sni)
            server.socket = context.wrap_socket(server.socket, server_side=True)

        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        return server.server_port, requests_seen, sni_seen

    yield start

    if worker is not None:
        server.shutdown()
        worker.join()
    if server is not None:
        server.server_close()


@pytest.fixture
def local_dns(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)

    def allow_test_server(hostname, proxy_port=None):
        lookups = []
        getaddrinfo = socket.getaddrinfo

        def resolve(host, port, *args, **kwargs):
            # Let a connection attempt to the test proxy reach its listener.
            if proxy_port is not None and (host, port) == (LOOPBACK, proxy_port):
                return getaddrinfo(host, port, *args, **kwargs)
            lookups.append((host, port))
            assert lookups == [(hostname, None)], "Unexpected second address lookup"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (LOOPBACK, 0))]

        # Allow the test listener through validation. All connections still use real sockets.
        restrict = ssrf_guard.is_restricted
        monkeypatch.setattr(ssrf_guard, "is_restricted", lambda ip: ip != LOOPBACK and restrict(ip))
        monkeypatch.setattr(ssrf_guard.socket, "getaddrinfo", resolve)
        return lookups

    return allow_test_server


def test_http_connects_to_pinned_ip_and_does_not_follow_redirect(local_server, local_dns):
    port, requests_seen, _ = local_server(use_tls=False)
    lookups = local_dns(HOSTNAME)

    response = ssrf_guard.safe_get(f"http://{HOSTNAME}:{port}/redirect")

    assert response.status_code == 302
    assert response.headers["Location"] == "/followed"
    assert requests_seen == [(LOOPBACK, f"{HOSTNAME}:{port}", "/redirect")]
    assert lookups == [(HOSTNAME, None)]


def test_https_connects_to_pinned_ip_with_original_host_and_sni(local_server, local_dns, monkeypatch):
    port, requests_seen, sni_seen = local_server(use_tls=True)
    lookups = local_dns(HOSTNAME)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(CERTIFICATE))

    response = ssrf_guard.safe_get(f"https://{HOSTNAME}:{port}/")

    assert response.status_code == 200
    assert requests_seen == [(LOOPBACK, f"{HOSTNAME}:{port}", "/")]
    assert sni_seen == [HOSTNAME]
    assert lookups == [(HOSTNAME, None)]


@pytest.mark.parametrize(
    ("hostname", "trust_certificate", "error"),
    [(HOSTNAME, False, "self-signed certificate"), ("mismatch.test", True, "hostname")],
)
def test_https_rejects_invalid_certificates(
    local_server, local_dns, monkeypatch, hostname, trust_certificate, error
):
    port, requests_seen, sni_seen = local_server(use_tls=True)
    lookups = local_dns(hostname)
    if trust_certificate:
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(CERTIFICATE))

    with pytest.raises(requests.RequestException, match="TLS/SSL error") as failure:
        ssrf_guard.safe_get(f"https://{hostname}:{port}/")

    assert isinstance(failure.value.__cause__, requests.exceptions.SSLError)
    assert error in str(failure.value.__cause__).lower()
    assert sni_seen == [hostname]
    assert requests_seen == []
    assert lookups == [(hostname, None)]


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize(
    "no_proxy", ["unrelated.test", HOSTNAME], ids=["proxy-selected", "proxy-bypassed"]
)
def test_proxy_environment_keeps_connection_pinned(
    local_server, local_dns, monkeypatch, scheme, no_proxy
):
    use_tls = scheme == "https"
    port, requests_seen, sni_seen = local_server(use_tls=use_tls)
    if use_tls:
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(CERTIFICATE))

    # Remove inherited values that could override the test's proxy settings.
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.delenv("REQUEST_METHOD", raising=False)

    path = "/proxy-check?source=local"
    url = f"{scheme}://{HOSTNAME}:{port}{path}"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy:
        proxy.bind((LOOPBACK, 0))
        proxy.listen()
        proxy_port = proxy.getsockname()[1]
        proxy_url = f"http://{LOOPBACK}:{proxy_port}"
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        monkeypatch.setenv("NO_PROXY", no_proxy)
        lookups = local_dns(HOSTNAME, proxy_port=proxy_port)

        response = ssrf_guard.safe_get(url)

        # A readable listening socket would have a pending connection.
        pending, _, _ = select([proxy], [], [], 0)
        assert not pending, "The request connected to the proxy listener"

    assert response.status_code == 200
    assert requests_seen == [(LOOPBACK, f"{HOSTNAME}:{port}", path)]
    assert lookups == [(HOSTNAME, None)]
    if use_tls:
        assert sni_seen == [HOSTNAME]
