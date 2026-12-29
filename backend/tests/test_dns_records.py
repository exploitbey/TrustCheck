import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checkers.dns_records import MAX_SKOR, dns_kayitlari_kontrol


def doh_response(records):
    response = MagicMock()
    response.status_code = 200
    response.json.return_value = {"Status": 0, "Answer": [{"data": value} for value in records]}
    return response


def build_side_effect(table):
    def fake_get(url, params=None, headers=None, timeout=None):
        key = (params["name"], params["type"])
        if key not in table:
            return doh_response([])
        value = table[key]
        if isinstance(value, Exception):
            raise value
        return value

    return fake_get


def test_valid_spf_and_dmarc_score_zero():
    table = {
        ("example.com", "A"): doh_response(["93.184.216.34"]),
        ("example.com", "MX"): doh_response(["10 mail.example.com."]),
        ("example.com", "TXT"): doh_response(["v=spf1 include:_spf.example.com -all"]),
        ("_dmarc.example.com", "TXT"): doh_response(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert result["has_spf"] is True
    assert result["has_dmarc"] is True
    assert result["has_mx"] is True
    assert result["a_records"] == ["93.184.216.34"]


def test_missing_spf_and_dmarc_are_penalized():
    table = {
        ("example.com", "MX"): doh_response(["10 mail.example.com."]),
        ("example.com", "TXT"): doh_response(["google-site-verification=abc"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["score"] == 5
    assert result["suspicious"] is True
    assert "SPF kaydı yok" in result["detail"]
    assert "DMARC kaydı yok" in result["detail"]


def test_spf_plus_all_is_flagged():
    table = {
        ("example.com", "MX"): doh_response(["10 mail.example.com."]),
        ("example.com", "TXT"): doh_response(["v=spf1 +all"]),
        ("_dmarc.example.com", "TXT"): doh_response(["v=DMARC1; p=quarantine"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["spf_allow_all"] is True
    assert result["score"] == 3
    assert "+all" in result["detail"]


def test_dmarc_p_none_counts_as_weak():
    table = {
        ("example.com", "TXT"): doh_response(["v=spf1 -all"]),
        ("_dmarc.example.com", "TXT"): doh_response(["v=DMARC1; p=none"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["has_dmarc"] is True
    assert result["score"] == 1
    assert "p=none" in result["detail"]


def test_no_mx_record_is_reported_without_penalty():
    table = {
        ("example.com", "A"): doh_response(["1.2.3.4"]),
        ("example.com", "TXT"): doh_response(["v=spf1 -all"]),
        ("_dmarc.example.com", "TXT"): doh_response(["v=DMARC1; p=reject"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["has_mx"] is False
    assert result["score"] == 0
    assert result["detail"] == "SPF ve DMARC kayıtları tanımlı, MX kaydı yok"


def test_permissive_spf_and_none_dmarc_add_up():
    table = {
        ("example.com", "TXT"): doh_response(["v=spf1 +all"]),
        ("_dmarc.example.com", "TXT"): doh_response(["v=DMARC1; p=none"]),
    }
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["score"] == 4
    assert result["score"] <= MAX_SKOR


def test_timeout_is_handled():
    table = {("example.com", "A"): requests.Timeout()}
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["score"] == 0
    assert "zaman aşımı" in result["detail"]


@pytest.mark.parametrize("status_code", [429, 500])
def test_non_200_doh_response_is_handled(status_code):
    response = MagicMock()
    response.status_code = status_code
    table = {("example.com", "A"): response}
    with patch("checkers.dns_records.requests.get", side_effect=build_side_effect(table)):
        result = dns_kayitlari_kontrol("example.com")

    assert result["score"] == 0
    assert f"DoH HTTP {status_code}" in result["detail"]
