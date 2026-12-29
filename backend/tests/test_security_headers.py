import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checkers.security_headers import MAX_SKOR, guvenlik_basliklari_kontrol


def make_response(headers, status_code=200, url="https://example.com/"):
    response = MagicMock()
    response.headers = headers
    response.status_code = status_code
    response.url = url
    return response


def test_all_headers_present_scores_zero():
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }
    with patch("checkers.security_headers.requests.get", return_value=make_response(headers)):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert result["missing"] == []
    assert len(result["present"]) == 5


def test_missing_headers_are_listed_and_scored():
    headers = {"X-Content-Type-Options": "nosniff"}
    with patch("checkers.security_headers.requests.get", return_value=make_response(headers)):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["suspicious"] is True
    assert result["score"] == 4 + 3 + 2 + 1
    assert "HSTS eksik" in result["missing"]
    assert "CSP eksik" in result["missing"]
    assert result["present"] == ["x-content-type-options"]


def test_weak_hsts_and_csp_add_penalty():
    headers = {
        "Strict-Transport-Security": "max-age=0",
        "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "strict-origin",
    }
    with patch("checkers.security_headers.requests.get", return_value=make_response(headers)):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["score"] == 4
    assert any("max-age" in item for item in result["missing"])
    assert any("unsafe-inline" in item for item in result["missing"])


def test_weak_policy_headers_combined_score():
    basliklar = {
        "Strict-Transport-Security": "max-age=0",
        "Content-Security-Policy": "script-src 'unsafe-inline' 'unsafe-eval'",
    }
    with patch("checkers.security_headers.requests.get", return_value=make_response(basliklar)):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["score"] == 9
    assert result["score"] <= MAX_SKOR


def test_timeout_returns_graceful_result():
    with patch("checkers.security_headers.requests.get", side_effect=requests.Timeout()):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["score"] == 0
    assert result["status_code"] is None
    assert "zaman aşımı" in result["detail"]


def test_request_exception_returns_graceful_result():
    with patch(
        "checkers.security_headers.requests.get",
        side_effect=requests.ConnectionError("connection refused"),
    ):
        result = guvenlik_basliklari_kontrol("example.com")

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert "yapılamadı" in result["detail"]
