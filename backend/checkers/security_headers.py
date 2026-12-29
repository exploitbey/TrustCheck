import logging
import requests

logger = logging.getLogger("trustcheck.security_headers")

ISTEK_TIMEOUT = 8
MAX_SKOR = 12
USER_AGENT = "TrustCheck-Security/1.1 (Turkish Web Security Tool)"

ZORUNLU_BASLIKLAR = {
    "strict-transport-security": ("HSTS eksik", 4),
    "content-security-policy": ("CSP eksik", 3),
    "x-content-type-options": ("X-Content-Type-Options eksik", 2),
    "x-frame-options": ("X-Frame-Options eksik", 2),
    "referrer-policy": ("Referrer-Policy eksik", 1),
}


def guvenlik_basliklari_kontrol(domain: str) -> dict:
    """HTTP güvenlik başlıklarını kontrol eder."""
    sonuc = {
        "url": f"https://{domain}",
        "final_url": None,
        "status_code": None,
        "present": [],
        "missing": [],
        "headers": {},
        "max_score": MAX_SKOR,
        "suspicious": False,
        "score": 0,
        "detail": "",
    }

    try:
        yanit = requests.get(
            sonuc["url"],
            timeout=ISTEK_TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.Timeout:
        sonuc["detail"] = "Güvenlik başlıkları kontrolü zaman aşımına uğradı"
        logger.warning(f"{domain} başlık kontrolü zaman aşımı")
        return sonuc
    except requests.RequestException as e:
        sonuc["detail"] = f"Güvenlik başlıkları kontrolü yapılamadı: {str(e)[:80]}"
        logger.warning(f"{domain} başlık kontrolü hatası: {e}")
        return sonuc

    sonuc["final_url"] = yanit.url
    sonuc["status_code"] = yanit.status_code
    basliklar = {k.lower(): str(v).strip() for k, v in yanit.headers.items()}

    puan = 0
    for baslik, (eksik_mesaj, agirlik) in ZORUNLU_BASLIKLAR.items():
        deger = basliklar.get(baslik, "")
        if deger:
            sonuc["present"].append(baslik)
            sonuc["headers"][baslik] = deger[:200]
        else:
            sonuc["missing"].append(eksik_mesaj)
            puan += agirlik

    hsts = basliklar.get("strict-transport-security", "")
    if hsts and "max-age=0" in hsts.replace(" ", ""):
        sonuc["missing"].append("HSTS max-age sıfır")
        puan += 2

    csp = basliklar.get("content-security-policy", "")
    if csp and "unsafe-inline" in csp and "unsafe-eval" in csp:
        sonuc["missing"].append("CSP unsafe-inline ve unsafe-eval içeriyor")
        puan += 2

    sonuc["score"] = min(puan, MAX_SKOR)
    sonuc["suspicious"] = sonuc["score"] > 0

    if sonuc["missing"]:
        sonuc["detail"] = "Eksik veya zayıf güvenlik başlıkları: " + ", ".join(sonuc["missing"])
    else:
        sonuc["detail"] = f"Temel güvenlik başlıkları mevcut ({len(sonuc['present'])} başlık)"

    logger.info(f"{domain} - güvenlik başlıkları puanı: {sonuc['score']}")
    return sonuc
