"""
TrustCheck - Google Safe Browsing Kontrolü
Google Safe Browsing Lookup API v4 üzerinden
domain güvenlik kontrolü yapar.

Opsiyonel modül: API anahtarı yoksa atlanır.
"""

import requests
import logging

logger = logging.getLogger("trustcheck.safebrowsing")

API_TIMEOUT = 8


def safebrowsing_kontrol(domain: str, api_key: str) -> dict:
    """
    Google Safe Browsing API ile domain kontrolü yapar.
    
    Kontrol edilen tehdit türleri:
    - MALWARE
    - SOCIAL_ENGINEERING (phishing)
    - UNWANTED_SOFTWARE
    - POTENTIALLY_HARMFUL_APPLICATION
    
    Args:
        domain: Kontrol edilecek domain
        api_key: Google Safe Browsing API anahtarı
        
    Returns:
        dict: {
            "threats_found": list,   # Bulunan tehdit türleri
            "threat_count": int,     # Tehdit sayısı
            "suspicious": bool,
            "score": int,            # Risk puanı (0-5)
            "detail": str
        }
    """
    sonuc = {
        "threats_found": [],
        "threat_count": 0,
        "suspicious": False,
        "score": 0,
        "detail": ""
    }

    if not api_key:
        sonuc["detail"] = "Google Safe Browsing API anahtarı yok (atlandı)"
        logger.debug("Safe Browsing atlandı: API key yok")
        return sonuc

    try:
        url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

        # API isteği gövdesi
        istek_govdesi = {
            "client": {
                "clientId": "trustcheck",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": f"http://{domain}/"},
                    {"url": f"https://{domain}/"},
                ]
            }
        }

        yanit = requests.post(url, json=istek_govdesi, timeout=API_TIMEOUT)

        if yanit.status_code == 400:
            sonuc["detail"] = "Google Safe Browsing: Geçersiz istek"
            logger.warning("Safe Browsing 400 hatası")
            return sonuc

        if yanit.status_code == 403:
            sonuc["detail"] = "Google Safe Browsing: API anahtarı geçersiz veya kota aşıldı"
            logger.warning("Safe Browsing 403 hatası")
            return sonuc

        if yanit.status_code != 200:
            sonuc["detail"] = f"Google Safe Browsing API hatası (HTTP {yanit.status_code})"
            logger.error(f"Safe Browsing HTTP {yanit.status_code}")
            return sonuc

        veri = yanit.json()

        # matches alanı varsa tehdit bulunmuş demektir
        eslesmeler = veri.get("matches", [])

        if eslesmeler:
            tehdit_turleri = list(set(m.get("threatType", "") for m in eslesmeler))

            # Türkçe çeviri
            tur_cevirileri = {
                "MALWARE": "Zararlı yazılım",
                "SOCIAL_ENGINEERING": "Phishing/Sosyal mühendislik",
                "UNWANTED_SOFTWARE": "İstenmeyen yazılım",
                "POTENTIALLY_HARMFUL_APPLICATION": "Potansiyel zararlı uygulama",
            }

            turkce_turler = [tur_cevirileri.get(t, t) for t in tehdit_turleri]

            sonuc["threats_found"] = tehdit_turleri
            sonuc["threat_count"] = len(tehdit_turleri)
            sonuc["suspicious"] = True
            sonuc["score"] = 5
            sonuc["detail"] = f"Google Safe Browsing UYARI: {', '.join(turkce_turler)}"

            logger.warning(f"{domain} Google Safe Browsing'de TEHLİKELİ: {tehdit_turleri}")
        else:
            sonuc["detail"] = "Google Safe Browsing: Temiz"
            logger.info(f"{domain} Google Safe Browsing'de temiz")

    except requests.Timeout:
        sonuc["detail"] = "Google Safe Browsing zaman aşımına uğradı"
        logger.warning(f"Safe Browsing timeout: {domain}")

    except requests.ConnectionError:
        sonuc["detail"] = "Google Safe Browsing'e bağlanılamadı"
        logger.warning(f"Safe Browsing bağlantı hatası: {domain}")

    except Exception as e:
        sonuc["detail"] = f"Safe Browsing kontrolü sırasında hata: {str(e)[:80]}"
        logger.error(f"Safe Browsing genel hata ({domain}): {e}")

    return sonuc
