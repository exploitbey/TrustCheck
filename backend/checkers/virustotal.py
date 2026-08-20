"""
TrustCheck - VirusTotal API Kontrolü
VirusTotal v3 API üzerinden domain hakkında
güvenlik taraması yapar.
"""

import requests
import logging

logger = logging.getLogger("trustcheck.virustotal")

# API zaman aşımı (saniye)
API_TIMEOUT = 10


def virustotal_kontrol(domain: str, api_key: str) -> dict:
    """
    VirusTotal v3 API ile domain analizi yapar.
    
    Kontroller:
    - Malicious/Suspicious/Harmless tespit sayıları
    - Topluluk skoru
    - Kategorilendirme
    
    Args:
        domain: Kontrol edilecek domain
        api_key: VirusTotal API anahtarı
        
    Returns:
        dict: {
            "malicious": int,       # Zararlı tespit sayısı
            "suspicious_count": int, # Şüpheli tespit sayısı
            "harmless": int,        # Temiz tespit sayısı
            "undetected": int,      # Tespit edilemeyen
            "reputation": int,      # Topluluk skoru
            "categories": dict,     # Vendor kategorileri
            "suspicious": bool,
            "score": int,           # Risk puanı (0-15)
            "detail": str
        }
    """
    sonuc = {
        "malicious": 0,
        "suspicious_count": 0,
        "harmless": 0,
        "undetected": 0,
        "reputation": 0,
        "categories": {},
        "suspicious": False,
        "score": 0,
        "detail": "",
        "report_url": f"https://www.virustotal.com/gui/domain/{domain}",
        "flagged_by": []
    }

    if not api_key:
        sonuc["detail"] = "VirusTotal API anahtarı yapılandırılmamış (atlandı)"
        logger.info("VirusTotal atlandı: API key yok")
        return sonuc

    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {
            "x-apikey": api_key,
            "Accept": "application/json"
        }

        yanit = requests.get(url, headers=headers, timeout=API_TIMEOUT)

        if yanit.status_code == 404:
            sonuc["detail"] = "VirusTotal'da kayıt bulunamadı"
            logger.info(f"{domain} VirusTotal'da bulunamadı")
            return sonuc

        if yanit.status_code == 429:
            sonuc["detail"] = "VirusTotal API rate limit aşıldı"
            logger.warning("VirusTotal rate limit")
            return sonuc

        if yanit.status_code == 401:
            sonuc["detail"] = "VirusTotal API anahtarı geçersiz"
            logger.error("VirusTotal API key geçersiz")
            return sonuc

        if yanit.status_code != 200:
            sonuc["detail"] = f"VirusTotal API hatası (HTTP {yanit.status_code})"
            logger.error(f"VirusTotal HTTP {yanit.status_code}")
            return sonuc

        veri = yanit.json()
        ozellikler = veri.get("data", {}).get("attributes", {})

        # Son analiz istatistikleri
        son_analiz = ozellikler.get("last_analysis_stats", {})
        malicious = son_analiz.get("malicious", 0)
        suspicious_count = son_analiz.get("suspicious", 0)
        harmless = son_analiz.get("harmless", 0)
        undetected = son_analiz.get("undetected", 0)

        sonuc["malicious"] = malicious
        sonuc["suspicious_count"] = suspicious_count
        sonuc["harmless"] = harmless
        sonuc["undetected"] = undetected

        # Hangi motorlar yakaladı?
        flagged_by = []
        last_results = ozellikler.get("last_analysis_results", {})
        for engine, res in last_results.items():
            cat = res.get("category", "")
            if cat in ["malicious", "suspicious"]:
                flagged_by.append(res.get("engine_name", engine))
        
        sonuc["flagged_by"] = flagged_by

        # Topluluk skoru
        sonuc["reputation"] = ozellikler.get("reputation", 0)

        # Kategoriler
        categories = ozellikler.get("categories", {})
        sonuc["categories"] = dict(list(categories.items())[:5])  # İlk 5

        # Puanlama
        toplam_tespit = malicious + suspicious_count

        if toplam_tespit >= 5:
            sonuc["score"] = 15
            sonuc["suspicious"] = True
            sonuc["detail"] = (
                f"VirusTotal: {malicious} zararlı, {suspicious_count} şüpheli tespit! "
                f"({harmless} temiz)"
            )
        elif toplam_tespit >= 3:
            sonuc["score"] = 12
            sonuc["suspicious"] = True
            sonuc["detail"] = (
                f"VirusTotal: {toplam_tespit} güvenlik motoru şüpheli buldu "
                f"({harmless} temiz)"
            )
        elif toplam_tespit >= 1:
            sonuc["score"] = 7
            sonuc["suspicious"] = True
            sonuc["detail"] = (
                f"VirusTotal: {toplam_tespit} güvenlik motoru şüpheli buldu "
                f"({harmless} temiz)"
            )
        else:
            sonuc["score"] = 0
            sonuc["suspicious"] = False
            sonuc["detail"] = f"VirusTotal: Temiz ({harmless} motor tarafından güvenli bulundu)"

        # Topluluk skoru çok kötüyse ek puan
        if sonuc["reputation"] < -10:
            ek_puan = min(5, abs(sonuc["reputation"]) // 10)
            sonuc["score"] = min(15, sonuc["score"] + ek_puan)
            sonuc["detail"] += f" | Topluluk skoru: {sonuc['reputation']}"

        logger.info(
            f"{domain} - VirusTotal: {malicious} zararlı, {suspicious_count} şüpheli, "
            f"{harmless} temiz, Puan: {sonuc['score']}"
        )

    except requests.Timeout:
        sonuc["detail"] = "VirusTotal API zaman aşımına uğradı"
        logger.warning(f"VirusTotal timeout: {domain}")

    except requests.ConnectionError:
        sonuc["detail"] = "VirusTotal'a bağlanılamadı"
        logger.warning(f"VirusTotal bağlantı hatası: {domain}")

    except Exception as e:
        sonuc["detail"] = f"VirusTotal kontrolü sırasında hata: {str(e)[:80]}"
        logger.error(f"VirusTotal genel hata ({domain}): {e}")

    return sonuc
