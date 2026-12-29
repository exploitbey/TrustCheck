import socket
import ssl
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checkers import ssl_check


class _FakeSocket:
    def __init__(self):
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.closed = True
        return False


class _FakeTlsSocket(_FakeSocket):
    def __init__(self, cert):
        super().__init__()
        self._cert = cert

    def getpeercert(self):
        return self._cert


def _cert_expiring_in(days_from_now, issuer="DigiCert Inc"):
    expiry = (datetime.utcnow() + timedelta(days=days_from_now)).strftime("%b %d %H:%M:%S %Y GMT")
    return {
        "issuer": ((("organizationName", issuer),),),
        "notAfter": expiry,
    }


def _install_fake_tls(monkeypatch, cert=None, connect_error=None, wrap_error=None):
    raw_socket = _FakeSocket()

    def fake_create_connection(address, timeout=None):
        if connect_error is not None:
            raise connect_error
        return raw_socket

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            if wrap_error is not None:
                raise wrap_error
            return _FakeTlsSocket(cert)

    monkeypatch.setattr(ssl_check.socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(ssl_check.ssl, "create_default_context", lambda: FakeContext())
    return raw_socket


def test_valid_certificate_scores_zero(monkeypatch):
    cert = _cert_expiring_in(120, issuer="Let's Encrypt")
    _install_fake_tls(monkeypatch, cert=cert)

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    expected_expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%d")
    assert result["valid"] is True
    assert result["suspicious"] is False
    assert result["score"] == 0
    assert result["issuer"] == "Let's Encrypt"
    assert result["expiry_date"] == expected_expiry
    assert result["days_until_expiry"] > 14
    assert result["detail"] == "Geçerli SSL sertifikası (Let's Encrypt)"


def test_certificate_expiring_within_two_weeks(monkeypatch):
    _install_fake_tls(monkeypatch, cert=_cert_expiring_in(5))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is True
    assert result["suspicious"] is True
    assert result["score"] == 8
    assert 0 <= result["days_until_expiry"] < 14
    assert "gün içinde dolacak" in result["detail"]


def test_expired_certificate_scores_eighteen(monkeypatch):
    _install_fake_tls(monkeypatch, cert=_cert_expiring_in(-10))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 18
    assert result["days_until_expiry"] < 0
    assert "süresi doldu" in result["detail"]


def test_certificate_without_expiry_field(monkeypatch):
    cert = {"issuer": ((("organizationName", "Test CA"),),)}
    _install_fake_tls(monkeypatch, cert=cert)

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 10
    assert result["expiry_date"] is None
    assert result["days_until_expiry"] is None
    assert result["issuer"] == "Test CA"
    assert result["detail"] == "Sertifika son kullanma tarihi okunamadı"


def test_empty_certificate_scores_fifteen(monkeypatch):
    _install_fake_tls(monkeypatch, cert=None)

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 15
    assert result["issuer"] is None
    assert result["detail"] == "SSL sertifikası alınamadı"


def test_missing_issuer_organization_falls_back(monkeypatch):
    cert = _cert_expiring_in(90)
    cert["issuer"] = ((("commonName", "example.com"),),)
    _install_fake_tls(monkeypatch, cert=cert)

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["issuer"] == "Bilinmiyor"
    assert result["score"] == 0
    assert result["detail"] == "Geçerli SSL sertifikası (Bilinmiyor)"


def test_socket_is_closed_and_timeout_is_passed(monkeypatch):
    cert = _cert_expiring_in(60)
    raw_socket = _install_fake_tls(monkeypatch, cert=cert)
    calls = []

    def tracking_connect(address, timeout=None):
        calls.append((address, timeout))
        return raw_socket

    monkeypatch.setattr(ssl_check.socket, "create_connection", tracking_connect)

    ssl_check.ssl_sertifika_kontrol("example.com")

    assert calls == [(("example.com", 443), 5)]
    assert raw_socket.closed is True


def test_certificate_verification_error_scores_eighteen(monkeypatch):
    _install_fake_tls(monkeypatch, wrap_error=ssl.SSLCertVerificationError("certificate verify failed"))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 18
    assert "SSL sertifikası doğrulanamadı" in result["detail"]


def test_ssl_handshake_error_scores_fifteen(monkeypatch):
    _install_fake_tls(monkeypatch, wrap_error=ssl.SSLError("handshake failure"))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 15
    assert "SSL bağlantı hatası" in result["detail"]


def test_timeout_scores_ten(monkeypatch):
    _install_fake_tls(monkeypatch, connect_error=socket.timeout("timed out"))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["score"] == 10
    assert result["suspicious"] is True
    assert "zaman aşımına uğradı" in result["detail"]


def test_connection_refused_scores_fifteen(monkeypatch):
    _install_fake_tls(monkeypatch, connect_error=ConnectionRefusedError("refused"))

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["score"] == 15
    assert "443 portu kapalı" in result["detail"]


def test_dns_resolution_error_scores_twelve(monkeypatch):
    _install_fake_tls(monkeypatch, connect_error=socket.gaierror(-2, "Name or service not known"))

    result = ssl_check.ssl_sertifika_kontrol("olmayan-domain.example")

    assert result["valid"] is False
    assert result["score"] == 12
    assert result["suspicious"] is True
    assert "DNS hatası" in result["detail"]


@pytest.mark.parametrize(
    "error, score",
    [
        (RuntimeError("beklenmeyen"), 8),
        (OSError("ağ hatası"), 8),
    ],
)
def test_unexpected_error_scores_eight(monkeypatch, error, score):
    _install_fake_tls(monkeypatch, connect_error=error)

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == score
    assert result["detail"].startswith("SSL kontrolü sırasında hata:")


def test_error_while_reading_certificate_is_handled(monkeypatch):
    raw_socket = _FakeSocket()

    class BrokenTlsSocket(_FakeSocket):
        def getpeercert(self):
            raise ValueError("bozuk sertifika")

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            return BrokenTlsSocket()

    monkeypatch.setattr(ssl_check.socket, "create_connection", lambda address, timeout=None: raw_socket)
    monkeypatch.setattr(ssl_check.ssl, "create_default_context", lambda: FakeContext())

    result = ssl_check.ssl_sertifika_kontrol("example.com")

    assert result["valid"] is False
    assert result["suspicious"] is True
    assert result["score"] == 8
    assert "bozuk sertifika" in result["detail"]
