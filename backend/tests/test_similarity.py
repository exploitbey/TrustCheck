import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checkers.similarity import (
    _domain_temizle,
    _leet_speak_duzelt,
    benzerlik_kontrol,
)


@pytest.mark.parametrize(
    "domain, brand",
    [
        ("trendyol.com", "trendyol"),
        ("garantibbva.com.tr", "garanti"),
        ("garanti.com", "garanti"),
        ("akbank.com", "akbank"),
        ("isbank.com.tr", "isbank"),
        ("turkiye.gov.tr", "edevlet"),
        ("x.com", "twitter"),
        ("n11.com", "n11"),
        ("sahibinden.com", "sahibinden"),
    ],
)
def test_official_brand_domain_is_not_flagged(domain, brand):
    result = benzerlik_kontrol(domain)

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert result["similar_to"] is None
    assert result["similarity_score"] == 0
    assert result["matches"] == []
    assert result["detail"] == f"Bilinen marka domaini ({brand})"


@pytest.mark.parametrize(
    "domain, brand, similarity",
    [
        ("garant1.com", "garanti", 100),
        ("g00gle.com", "google", 100),
        ("amaz0n.com", "amazon", 100),
        ("garantii.com", "garanti", 90),
        ("garatni.com", "garanti", 90),
        ("netflix-login.com", "netflix", 90),
        ("tr-goog1e.com", "google", 90),
    ],
)
def test_lookalike_domain_gets_max_score(domain, brand, similarity):
    result = benzerlik_kontrol(domain)

    assert result["score"] == 25
    assert result["suspicious"] is True
    assert result["similar_to"] == brand
    assert result["similarity_score"] == similarity
    assert result["matches"][0]["brand"] == brand
    assert result["matches"][0]["similarity"] == similarity
    assert result["detail"] == f"'{brand}' markasına çok benzer! Olası phishing."


def test_hyphenated_brand_domain_returns_at_most_three_matches():
    result = benzerlik_kontrol("garanti-bank.com")

    assert result["score"] == 25
    assert result["suspicious"] is True
    assert result["similar_to"] == "garanti"
    assert len(result["matches"]) == 3
    assert [m["brand"] for m in result["matches"]][0] == "garanti"
    assert all(m["similarity"] == 90 for m in result["matches"])


@pytest.mark.parametrize(
    "domain",
    [
        "secure-login.com",
        "magaza-hediye.com",
        "hesap-guncelle.com",
        "bedava-indirim.com",
        "sifre-reset.com",
    ],
)
def test_phishing_pattern_without_brand_match(domain):
    result = benzerlik_kontrol(domain)

    assert result["score"] == 18
    assert result["suspicious"] is True
    assert result["similar_to"] is None
    assert result["similarity_score"] == 0
    assert result["matches"] == []
    assert "Phishing kalıbına uygun" in result["detail"]


@pytest.mark.parametrize("domain", ["example.com", "okulnotlari.net", "sikayet.com"])
def test_unrelated_domain_is_clean(domain):
    result = benzerlik_kontrol(domain)

    assert result["score"] == 0
    assert result["suspicious"] is False
    assert result["similar_to"] is None
    assert result["similarity_score"] == 0
    assert result["matches"] == []
    assert result["detail"] == "Bilinen markalara benzerlik tespit edilmedi."


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("www.Trendyol.com.tr", "trendyol"),
        ("WWW.GOOGLE.COM", "google"),
        ("m.example.co.uk", "example.co.uk"),
        ("mobile.akbank.com", "akbank"),
        ("app.papara.com", "papara"),
        ("sub.example.xyz", "sub.example"),
    ],
)
def test_domain_temizle_strips_tld_and_common_subdomains(domain, expected):
    assert _domain_temizle(domain) == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("@pple", "apple"),
        ("1nstagram", "instagram"),
        ("g00gl3", "google"),
        ("$team", "steam"),
        ("b4nk", "bank"),
    ],
)
def test_leet_speak_normalization(text, expected):
    assert _leet_speak_duzelt(text) == expected


def test_repeated_calls_return_same_result():
    first = benzerlik_kontrol("garant1.com")
    second = benzerlik_kontrol("garant1.com")

    assert first == second
