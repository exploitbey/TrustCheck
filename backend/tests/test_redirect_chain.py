import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checkers.redirect_chain import yonlendirme_zinciri_kontrol


def hop(url, status, location=None):
    response = MagicMock()
    response.url = url
    response.status_code = status
    response.headers = {"Location": location} if location else {}
    return response


def final(url, status=200):
    response = MagicMock()
    response.url = url
    response.status_code = status
    response.headers = {}
    return response


def test_http_to_https_single_redirect_is_clean():
    response = final("https://example.com/")
    response.history = [hop("http://example.com/", 301, "https://example.com/")]
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert result["https"] is True
    assert result["redirect_count"] == 1
    assert result["chain"][0]["status"] == 301


def test_direct_https_without_redirect():
    response = final("https://example.com/")
    response.history = []
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["score"] == 0
    assert result["redirect_count"] == 0
    assert result["detail"] == "Yönlendirme yok, doğrudan HTTPS yanıtı"


def test_http_final_url_is_penalized():
    response = final("http://example.com/")
    response.history = []
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["https"] is False
    assert result["score"] == 3
    assert "HTTPS değil" in result["detail"]


def test_long_redirect_chain_gets_penalty():
    response = final("https://example.com/son")
    response.history = [
        hop("http://example.com/a", 302, "https://example.com/b"),
        hop("https://example.com/b", 302, "https://www.example.com/c"),
        hop("https://www.example.com/c", 302, "https://example.com/d"),
        hop("https://example.com/d", 302, "https://example.com/son"),
    ]
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["redirect_count"] == 4
    assert result["cross_domain"] is False
    assert result["score"] == 2
    assert "uzun yönlendirme zinciri" in result["detail"]


def test_cross_domain_redirect_is_flagged():
    response = final("https://baska-site.com/landing")
    response.history = [
        hop("http://example.com/", 302, "https://baska-site.com/landing"),
    ]
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["cross_domain"] is True
    assert result["score"] == 2
    assert "baska-site.com" in result["detail"]


def test_www_prefix_is_not_treated_as_cross_domain():
    response = final("https://www.example.com/")
    response.history = [hop("http://example.com/", 301, "https://www.example.com/")]
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["cross_domain"] is False
    assert result["score"] == 0


def test_error_status_and_cross_domain_combine():
    response = final("http://baska.com/hata", status=404)
    response.history = [hop("http://example.com/", 302, "http://baska.com/hata")]
    with patch("checkers.redirect_chain.requests.get", return_value=response):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["score"] == 7
    assert result["final_status"] == 404
    assert "HTTP 404" in result["detail"]


def test_redirect_loop_is_reported():
    with patch(
        "checkers.redirect_chain.requests.get",
        side_effect=requests.TooManyRedirects("too many"),
    ):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["suspicious"] is True
    assert result["score"] == 6
    assert "döngüsü" in result["detail"]


def test_timeout_is_handled():
    with patch("checkers.redirect_chain.requests.get", side_effect=requests.Timeout()):
        result = yonlendirme_zinciri_kontrol("example.com")

    assert result["score"] == 0
    assert result["final_url"] is None
    assert "zaman aşımı" in result["detail"]
