"""
TrustCheck - Ekşi Sözlük Şikayet & Tartışma Kontrolü
Ekşi Sözlük üzerinden domain veya firma adı hakkında
açılmış başlıkları ve yorumları analiz eder.
"""

import requests
from bs4 import BeautifulSoup
import re
import logging
from urllib.parse import quote

logger = logging.getLogger("trustcheck.eksisozluk")

# İstek ayarları
TIMEOUT = 8
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9",
}

# Şüpheli / Olumsuz anahtar kelimeler
KRITIK_KELIMELER = [
    "dolandırıcı", "dolandırıcılık", "sahte", "sahtekar", "mağdur",
    "paramı vermedi", "ürün gelmedi", "sakın almayın", "phishing", "oltalama"
]


def _domain_to_firma(domain: str) -> str:
    """Domain adından olası firma/marka adını çıkarır."""
    parcalar = domain.lower().split(".")
    tld_list = ["com", "tr", "net", "org", "co", "io", "xyz", "online", "site", "gov"]
    alt_domain_list = ["www", "m", "mobile", "app", "web"]
    
    temiz = [p for p in parcalar if p not in tld_list and p not in alt_domain_list]
    if temiz:
        return temiz[0]
    return parcalar[0]


def eksisozluk_kontrol(domain: str) -> dict:
    """
    Ekşi Sözlük'te domain/firma araması yapar.
    
    Returns:
        dict: {
            "found": bool,            # Başlık/girdi bulundu mu
            "firma_adi": str,         # Aranan firma adı
            "baslik_sayisi": int,     # Bulunan başlık sayısı
            "ornek_basliklar": list,  # İlgili başlık örnekleri
            "search_url": str,        # Ekşi Sözlük arama bağlantısı
            "negative_found": bool,   # Dolandırıcılık/şikayet uyarısı var mı
            "suspicious": bool,
            "score": int,             # Risk puanı (0-8)
            "detail": str
        }
    """
    sonuc = {
        "found": False,
        "firma_adi": None,
        "baslik_sayisi": 0,
        "ornek_basliklar": [],
        "search_url": None,
        "negative_found": False,
        "suspicious": False,
        "score": 0,
        "detail": ""
    }

    firma_adi = _domain_to_firma(domain)
    sonuc["firma_adi"] = firma_adi
    arama_url = f"https://eksisozluk.com/basliklar/ara?SearchForm.Keywords={quote(firma_adi)}&SearchForm.Author=&SearchForm.When.From=&SearchForm.When.To=&SearchForm.SortOrder=Count"
    sonuc["search_url"] = arama_url

    try:
        yanit = requests.get(arama_url, headers=HEADERS, timeout=TIMEOUT)

        if yanit.status_code != 200:
            sonuc["detail"] = "Ekşi Sözlük sorgulanamadı"
            logger.info(f"Ekşi Sözlük HTTP {yanit.status_code}: {firma_adi}")
            return sonuc

        soup = BeautifulSoup(yanit.text, "lxml")

        # Başlık listesini al
        basliklar = []
        topic_elements = soup.select("#topic-list li a, .topic-list li a, #content-body ul.topic-list a")

        for el in topic_elements[:8]:
            metin = el.get_text(strip=True)
            href = el.get("href", "")
            if href and not href.startswith("http"):
                href = f"https://eksisozluk.com{href}"
            
            if metin and len(metin) > 3:
                basliklar.append({"baslik": metin, "url": href})

        if basliklar:
            sonuc["found"] = True
            sonuc["baslik_sayisi"] = len(basliklar)
            sonuc["ornek_basliklar"] = basliklar[:4]

            # Olumsuz / şüpheli içerik analizi
            olumsuz_metinler = []
            for b_obj in basliklar:
                b_kucuk = b_obj["baslik"].lower()
                for kelime in KRITIK_KELIMELER:
                    if kelime in b_kucuk:
                        olumsuz_metinler.append(b_obj["baslik"])
                        break

            if olumsuz_metinler:
                sonuc["negative_found"] = True
                sonuc["suspicious"] = True
                sonuc["score"] = 8
                sonuc["detail"] = f"Ekşi Sözlük'te olumsuz/şikayet başlıkları bulundu: '{olumsuz_metinler[0]}'"
                logger.warning(f"{domain} Ekşi Sözlük'te olumsuz içerik: {olumsuz_metinler[0]}")
            else:
                sonuc["score"] = 0
                sonuc["suspicious"] = False
                sonuc["detail"] = f"Ekşi Sözlük'te {len(basliklar)} ilgili başlık bulundu (olumsuz içerik yok)"
                logger.info(f"{domain} Ekşi Sözlük'te temiz: {len(basliklar)} başlık")

        else:
            sonuc["detail"] = f"Ekşi Sözlük'te '{firma_adi}' hakkında başlık bulunamadı"
            logger.info(f"{domain} Ekşi Sözlük'te kayıt yok")

    except requests.Timeout:
        sonuc["detail"] = "Ekşi Sözlük sorgusu zaman aşımına uğradı"
        logger.warning(f"Ekşi Sözlük timeout: {firma_adi}")

    except requests.ConnectionError:
        sonuc["detail"] = "Ekşi Sözlük'e bağlanılamadı"
        logger.warning(f"Ekşi Sözlük bağlantı hatası: {firma_adi}")

    except Exception as e:
        sonuc["detail"] = f"Ekşi Sözlük kontrolü sırasında hata: {str(e)[:80]}"
        logger.error(f"Ekşi Sözlük genel hata ({firma_adi}): {e}")

    return sonuc
