import logging
from urllib.parse import urlparse

import requests

logger = logging.getLogger("trustcheck.redirect_chain")

ISTEK_TIMEOUT = 8
MAX_SKOR = 8
MAX_GUVENLI_ADIM = 3
USER_AGENT = "TrustCheck-Security/1.1 (Turkish Web Security Tool)"


def _host(url: str) -> str:
    if "://" not in url:
        url = "//" + url
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def yonlendirme_zinciri_kontrol(domain: str) -> dict:
    """HTTP'den başlayıp yönlendirme zincirini ve son adresi kontrol eder."""
    baslangic = f"http://{domain}"
    sonuc = {
        "start_url": baslangic,
        "final_url": None,
        "final_status": None,
        "chain": [],
        "redirect_count": 0,
        "https": False,
        "cross_domain": False,
        "max_score": MAX_SKOR,
        "suspicious": False,
        "score": 0,
        "detail": "",
    }

    try:
        yanit = requests.get(
            baslangic,
            timeout=ISTEK_TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.TooManyRedirects:
        sonuc["suspicious"] = True
        sonuc["score"] = 6
        sonuc["detail"] = "Yönlendirme döngüsü tespit edildi"
        logger.warning(f"{domain} yönlendirme döngüsü")
        return sonuc
    except requests.Timeout:
        sonuc["detail"] = "Yönlendirme kontrolü zaman aşımına uğradı"
        logger.warning(f"{domain} yönlendirme zaman aşımı")
        return sonuc
    except requests.RequestException as e:
        sonuc["detail"] = f"Yönlendirme kontrolü yapılamadı: {str(e)[:80]}"
        logger.warning(f"{domain} yönlendirme hatası: {e}")
        return sonuc

    for adim in yanit.history:
        sonuc["chain"].append({
            "url": adim.url,
            "status": adim.status_code,
            "location": adim.headers.get("Location"),
        })

    sonuc["redirect_count"] = len(sonuc["chain"])
    sonuc["final_url"] = yanit.url
    sonuc["final_status"] = yanit.status_code
    sonuc["https"] = (urlparse(yanit.url).scheme or "").lower() == "https"
    sonuc["cross_domain"] = _host(yanit.url) != _host(domain)

    sorunlar = []
    puan = 0

    if sonuc["redirect_count"] > MAX_GUVENLI_ADIM:
        sorunlar.append(f"{sonuc['redirect_count']} adımlı uzun yönlendirme zinciri")
        puan += 2

    if not sonuc["https"]:
        sorunlar.append("Son adres HTTPS değil")
        puan += 3

    if sonuc["cross_domain"]:
        sorunlar.append(f"Farklı alan adına yönlendiriyor: {_host(yanit.url)}")
        puan += 2

    if yanit.status_code >= 400:
        sorunlar.append(f"Son adres HTTP {yanit.status_code} döndürüyor")
        puan += 2

    sonuc["score"] = min(puan, MAX_SKOR)
    sonuc["suspicious"] = sonuc["score"] > 0

    if sorunlar:
        sonuc["detail"] = "; ".join(sorunlar)
    elif sonuc["redirect_count"] == 0:
        sonuc["detail"] = "Yönlendirme yok, doğrudan HTTPS yanıtı"
    else:
        sonuc["detail"] = f"{sonuc['redirect_count']} adımda HTTPS adresine yönleniyor"

    logger.info(f"{domain} - yönlendirme puanı: {sonuc['score']}")
    return sonuc
