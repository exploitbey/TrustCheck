"""
TrustCheck - Şikayetvar Kontrolü
Şikayetvar.com üzerinden domain/firma hakkında
şikayet bilgilerini sorgular.
"""

import requests
from bs4 import BeautifulSoup
import re
import logging
from urllib.parse import quote

logger = logging.getLogger("trustcheck.sikayetvar")

# İstek ayarları
TIMEOUT = 10
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9,en;q=0.5",
}


def _domain_to_firma(domain: str) -> str:
    """
    Domain adından olası firma adını çıkarır.
    Örn: trendyol.com -> trendyol
    """
    parcalar = domain.lower().split(".")
    # TLD'leri ve alt domainleri çıkar
    tld_list = ["com", "tr", "net", "org", "co", "io", "xyz", "online", "site", "gov"]
    alt_domain_list = ["www", "m", "mobile", "app", "web"]
    
    temiz = [p for p in parcalar if p not in tld_list and p not in alt_domain_list]
    
    if temiz:
        return temiz[0]
    return parcalar[0]


def sikayetvar_kontrol(domain: str) -> dict:
    """
    Şikayetvar.com üzerinden domain/firma araması yapar.
    
    Arama stratejisi:
    1. Domain adından firma adını çıkar
    2. Şikayetvar arama sayfasını sorgula
    3. Eşleşen firma varsa şikayet sayısı ve örnek başlıkları al
    
    Returns:
        dict: {
            "found": bool,
            "firma_adi": str,
            "sikayet_sayisi": int,
            "ornek_sikayetler": list,
            "profile_url": str,
            "suspicious": bool,
            "score": int,
            "detail": str
        }
    """
    sonuc = {
        "found": False,
        "firma_adi": None,
        "sikayet_sayisi": 0,
        "ornek_sikayetler": [],
        "profile_url": None,
        "search_url": None,
        "suspicious": False,
        "score": 0,
        "detail": "",
        "kritik_sikayetler": []
    }

    firma_adi = _domain_to_firma(domain)
    
    try:
        # Şikayetvar arama sayfasını çek
        arama_url = f"https://www.sikayetvar.com/arama?query={quote(firma_adi)}"
        sonuc["search_url"] = arama_url
        
        yanit = requests.get(arama_url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
        
        if yanit.status_code != 200:
            sonuc["detail"] = "Şikayetvar sorgusu başarısız"
            logger.warning(f"Şikayetvar HTTP {yanit.status_code}: {firma_adi}")
            return sonuc

        soup = BeautifulSoup(yanit.text, "lxml")

        # Firma profili bağlantısını ara
        firma_linki = None
        firma_tam_adi = None
        sikayet_miktari = 0

        # Arama sonuçlarından firma kartlarını bul
        brand_cards = soup.select(".brand-card, .search-result-item, .brand-item, [class*='brand'], [class*='company']")
        
        if brand_cards:
            for card in brand_cards:
                link = card.find("a", href=True)
                if link:
                    href = link.get("href", "")
                    card_text = card.get_text(strip=True).lower()
                    
                    if firma_adi.lower() in card_text:
                        firma_linki = href if href.startswith("http") else f"https://www.sikayetvar.com{href}"
                        
                        # Firma adını al
                        baslik = card.find(["h2", "h3", "h4", "span", "strong"])
                        if baslik:
                            firma_tam_adi = baslik.get_text(strip=True)
                        
                        # Şikayet sayısını bulmaya çalış
                        sayi_metin = card.get_text()
                        sayi_eslesme = re.search(r'([\d.]+)\s*(?:şikayet|complaint|sikâyet)', sayi_metin, re.IGNORECASE)
                        if sayi_eslesme:
                            sayi_str = sayi_eslesme.group(1).replace(".", "")
                            sikayet_miktari = int(sayi_str)
                        
                        break

        # Firma profil sayfasına git ve detayları al
        if firma_linki:
            sonuc["found"] = True
            sonuc["firma_adi"] = firma_tam_adi or firma_adi
            sonuc["profile_url"] = firma_linki
            
            try:
                profil_yanit = requests.get(firma_linki, headers=HEADERS, timeout=TIMEOUT)
                
                if profil_yanit.status_code == 200:
                    profil_soup = BeautifulSoup(profil_yanit.text, "lxml")
                    
                    # Şikayet sayısını profil sayfasından al
                    if sikayet_miktari == 0:
                        sayi_element = profil_soup.select_one("[class*='complaint-count'], [class*='total'], .ga-v-complaint-count")
                        if sayi_element:
                            sayi_metin = sayi_element.get_text(strip=True)
                            sayi_eslesme = re.search(r'([\d.]+)', sayi_metin)
                            if sayi_eslesme:
                                sikayet_miktari = int(sayi_eslesme.group(1).replace(".", ""))
                    
                    # Son şikayet başlıklarını al
                    sikayet_basliklari = []
                    sikayet_kartlari = profil_soup.select(".complaint-card, .complaint-item, [class*='complaint'] h2, [class*='complaint'] h3, article h2, .ga-v-complaint")
                    
                    for kart in sikayet_kartlari[:5]:
                        baslik = kart.find(["h2", "h3", "a", "p"])
                        link_el = kart.find("a", href=True)
                        href = link_el.get("href", "") if link_el else ""
                        if href and not href.startswith("http"):
                            href = f"https://www.sikayetvar.com{href}"
                        
                        if baslik:
                            baslik_metin = baslik.get_text(strip=True)
                            if baslik_metin and len(baslik_metin) > 5:
                                sikayet_basliklari.append({
                                    "baslik": baslik_metin[:120],
                                    "url": href
                                })
                    
                    sonuc["ornek_sikayetler"] = sikayet_basliklari
                    
            except Exception as e:
                logger.warning(f"Şikayetvar profil sayfası hatası: {e}")
            
            sonuc["sikayet_sayisi"] = sikayet_miktari

            # Şikayet sayısına ve içeriğine göre puanlama
            olumsuz_metinler = []
            KRITIK_KELIMELER = [
                "dolandırıcı", "dolandırıcılık", "sahte", "sahtekar", "mağdur",
                "paramı vermedi", "ürün gelmedi", "sakın almayın", "phishing", "oltalama",
                "çalıntı", "kandırıldım", "kandırdı", "param gitti"
            ]
            
            for b_obj in sikayet_basliklari:
                b_kucuk = b_obj["baslik"].lower()
                for kelime in KRITIK_KELIMELER:
                    if kelime in b_kucuk:
                        olumsuz_metinler.append(b_obj)
                        break
            
            sonuc["kritik_sikayetler"] = olumsuz_metinler
            
            if olumsuz_metinler:
                sonuc["score"] = 15
                sonuc["suspicious"] = True
                sonuc["detail"] = f"{firma_tam_adi}: Ciddi şikayetler bulundu ('{olumsuz_metinler[0]['baslik'][:40]}...')"
            elif sikayet_miktari > 1000:
                sonuc["score"] = 8
                sonuc["suspicious"] = True
                sonuc["detail"] = f"{firma_tam_adi}: {sikayet_miktari}+ şikayet bulundu (yüksek)"
            elif sikayet_miktari > 100:
                sonuc["score"] = 5
                sonuc["suspicious"] = True
                sonuc["detail"] = f"{firma_tam_adi}: {sikayet_miktari} şikayet bulundu"
            elif sikayet_miktari > 0:
                sonuc["score"] = 2
                sonuc["suspicious"] = False
                sonuc["detail"] = f"{firma_tam_adi}: {sikayet_miktari} şikayet bulundu"
            else:
                sonuc["score"] = 0
                sonuc["detail"] = f"{firma_tam_adi} Şikayetvar'da kayıtlı"

            logger.info(f"{domain} -> Şikayetvar: {firma_tam_adi}, {sikayet_miktari} şikayet, Puan: {sonuc['score']}")

        else:
            # Doğrudan firma profil sayfasını dene
            dogrudan_url = f"https://www.sikayetvar.com/{quote(firma_adi)}"
            try:
                dogrudan_yanit = requests.get(dogrudan_url, headers=HEADERS, timeout=TIMEOUT)
                if dogrudan_yanit.status_code == 200 and "şikayet" in dogrudan_yanit.text.lower():
                    sonuc["found"] = True
                    sonuc["firma_adi"] = firma_adi
                    sonuc["profile_url"] = dogrudan_url
                    sonuc["detail"] = f"Şikayetvar'da '{firma_adi}' ile ilgili kayıt bulundu"
                    sonuc["score"] = 2
                    
                    # Şikayet sayısını bulmaya çalış
                    ds = BeautifulSoup(dogrudan_yanit.text, "lxml")
                    sayi_el = ds.select_one("[class*='complaint-count'], [class*='total']")
                    if sayi_el:
                        m = re.search(r'([\d.]+)', sayi_el.get_text())
                        if m:
                            sonuc["sikayet_sayisi"] = int(m.group(1).replace(".", ""))
                else:
                    sonuc["detail"] = f"Şikayetvar'da '{firma_adi}' ile ilgili kayıt bulunamadı"
            except Exception:
                sonuc["detail"] = f"Şikayetvar'da '{firma_adi}' ile ilgili kayıt bulunamadı"

            logger.info(f"{domain} -> Şikayetvar'da bulunamadı")

    except requests.Timeout:
        sonuc["detail"] = "Şikayetvar sorgusu zaman aşımına uğradı"
        logger.warning(f"Şikayetvar timeout: {firma_adi}")

    except requests.ConnectionError:
        sonuc["detail"] = "Şikayetvar'a bağlanılamadı"
        logger.warning(f"Şikayetvar bağlantı hatası: {firma_adi}")

    except Exception as e:
        sonuc["detail"] = f"Şikayetvar kontrolü sırasında hata: {str(e)[:80]}"
        logger.error(f"Şikayetvar genel hata ({firma_adi}): {e}")

    return sonuc
