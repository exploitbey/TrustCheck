"""
TrustCheck - Kara Liste Kontrolü
URLhaus, PhishTank ve OpenPhish gibi ücretsiz tehdit
veritabanlarından domainin kara listede olup olmadığını kontrol eder.
"""

import requests
import logging

logger = logging.getLogger("trustcheck.blacklist")

# API zaman aşımı (saniye)
API_TIMEOUT = 8


def _urlhaus_kontrol(domain: str) -> dict:
    """
    URLhaus (abuse.ch) üzerinden domain sorgular.
    Ücretsiz API, anahtar gerektirmez.
    """
    try:
        url = "https://urlhaus-api.abuse.ch/v1/host/"
        yanit = requests.post(url, data={"host": domain}, timeout=API_TIMEOUT)
        
        if yanit.status_code == 200:
            veri = yanit.json()
            
            if veri.get("query_status") == "no_results":
                return {"listed": False, "source": "URLhaus", "detail": "Temiz"}
            
            # Domain bulundu, zararlı URL sayısı
            url_sayisi = veri.get("urls_count", 0)
            if url_sayisi and int(url_sayisi) > 0:
                return {
                    "listed": True,
                    "source": "URLhaus",
                    "detail": f"URLhaus'ta {url_sayisi} zararlı URL kaydı var"
                }
            
            return {"listed": False, "source": "URLhaus", "detail": "Aktif tehdit yok"}
    except requests.Timeout:
        logger.warning("URLhaus API zaman aşımı")
    except Exception as e:
        logger.error(f"URLhaus hatası: {e}")
    
    return {"listed": False, "source": "URLhaus", "detail": "Sorgulanamadı", "error": True}


def _phishtank_kontrol(domain: str) -> dict:
    """
    PhishTank basit domain kontrolü.
    Not: PhishTank tam API erişimi için kayıt gerektirir,
    burada basit bir URL kontrolü yapıyoruz.
    """
    try:
        # PhishTank CheckURL API - ücretsiz, ama rate-limited
        url = "https://checkurl.phishtank.com/checkurl/"
        veri = {
            "url": f"http://{domain}",
            "format": "json"
        }
        headers = {"User-Agent": "TrustCheck/1.0"}
        
        yanit = requests.post(url, data=veri, headers=headers, timeout=API_TIMEOUT)
        
        if yanit.status_code == 200:
            sonuc = yanit.json()
            results = sonuc.get("results", {})
            phish_mi = results.get("in_database", False)
            
            if phish_mi:
                return {
                    "listed": True,
                    "source": "PhishTank",
                    "detail": "PhishTank veritabanında phishing sitesi olarak kayıtlı"
                }
            return {"listed": False, "source": "PhishTank", "detail": "Temiz"}
    except requests.Timeout:
        logger.warning("PhishTank API zaman aşımı")
    except Exception as e:
        logger.error(f"PhishTank hatası: {e}")
    
    return {"listed": False, "source": "PhishTank", "detail": "Sorgulanamadı", "error": True}



def kara_liste_kontrol(domain: str) -> dict:
    """
    Tüm kara liste kaynaklarını sorgular ve sonuçları birleştirir.
    
    Herhangi bir kaynakta bulunursa direkt TEHLİKELİ işareti alır.
    
    Returns:
        dict: {
            "listed": bool,
            "sources": list,        # Hangi kaynaklarda bulundu
            "details": list,        # Her kaynağın detayları  
            "suspicious": bool,
            "score": int,           # 0-30 arası
            "detail": str
        }
    """
    sonuc = {
        "listed": False,
        "sources": [],
        "details": [],
        "suspicious": False,
        "score": 0,
        "detail": ""
    }

    # Tüm kontrolleri çalıştır
    kontroller = [
        _urlhaus_kontrol(domain),
        _phishtank_kontrol(domain),
    ]

    bulunan_kaynaklar = []
    tum_detaylar = []

    for kontrol in kontroller:
        tum_detaylar.append(f"{kontrol['source']}: {kontrol['detail']}")
        
        if kontrol.get("listed"):
            bulunan_kaynaklar.append(kontrol["source"])

    sonuc["details"] = tum_detaylar

    if bulunan_kaynaklar:
        sonuc["listed"] = True
        sonuc["sources"] = bulunan_kaynaklar
        sonuc["suspicious"] = True
        # Kara listede olmak çok ağır bir işaret
        sonuc["score"] = 30
        sonuc["detail"] = f"KARA LİSTEDE! Kaynaklar: {', '.join(bulunan_kaynaklar)}"
        logger.warning(f"{domain} KARA LİSTEDE bulundu: {bulunan_kaynaklar}")
    else:
        sonuc["detail"] = "Kara listelerde bulunamadı"
        sonuc["score"] = 0
        logger.info(f"{domain} kara listelerde temiz")

    return sonuc
