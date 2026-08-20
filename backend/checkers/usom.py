
import requests
import logging

logger = logging.getLogger("trustcheck.usom")


API_TIMEOUT = 8
USOM_API_URL = "https://siberguvenlik.gov.tr/api/address/index"
HEADERS = {
    "User-Agent": "TrustCheck-Security/1.1 (Turkish Web Security Tool)",
    "Accept": "application/json"
}


def usom_kontrol(domain: str) -> dict:
    """USOM canlı API'sini sorgular."""

    arama_url = f"https://www.usom.gov.tr/adres?q={domain}"

    sonuc = {
        "listed": False,
        "threat_count": 0,
        "threat_types": [],
        "search_url": arama_url,
        "suspicious": False,
        "score": 0,
        "detail": ""
    }

    try:
        params = {"q": domain}
        yanit = requests.get(USOM_API_URL, params=params, headers=HEADERS, timeout=API_TIMEOUT)

        if yanit.status_code == 200:
            try:
                veri = yanit.json()
                models = veri.get("models", [])
                total_count = veri.get("totalCount", len(models))

                if models and total_count > 0:
                    tehdit_turleri = list(set(
                        m.get("type", "Zararlı Bağlantı") for m in models if isinstance(m, dict)
                    ))

                    sonuc["listed"] = True
                    sonuc["threat_count"] = total_count
                    sonuc["threat_types"] = tehdit_turleri
                    sonuc["suspicious"] = True
                    sonuc["score"] = 30
                    
                    tur_str = ", ".join(tehdit_turleri) if tehdit_turleri else "Zararlı Bağlantı"
                    sonuc["detail"] = f"USOM UYARI: Siber Güvenlik Tehdit Listesinde Kayıtlı! ({tur_str})"
                    
                    logger.warning(f"{domain} USOM tehdit listesinde bulundu!")
                    return sonuc

                sonuc["detail"] = "USOM tehdit listesinde bulunmadı"
            except ValueError:
                sonuc["detail"] = "USOM API veri formatı değişti (JSON okunamadı)."
        else:
            sonuc["detail"] = f"USOM API yanıt vermedi (HTTP {yanit.status_code})"

    except requests.Timeout:
        sonuc["detail"] = "USOM API sorgusu zaman aşımına uğradı"
    except requests.ConnectionError:
        sonuc["detail"] = "USOM API'sine bağlanılamadı"
    except Exception as e:
        sonuc["detail"] = f"USOM kontrolü sırasında hata: {str(e)[:80]}"

    return sonuc

