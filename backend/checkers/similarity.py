"""
TrustCheck - Phishing Benzerlik Kontrolü
Kullanıcının girdiği domaini bilinen Türk ve global markalarla
karşılaştırarak typosquatting/phishing tespiti yapar.
"""

import Levenshtein
import re
import logging

logger = logging.getLogger("trustcheck.similarity")

# Bilinen markalar ve domainleri (Birden fazla resmi domain varyasyonu desteklenir)
BILINEN_MARKALAR = {
    # Türk bankaları
    "garanti": ["garantibbva.com.tr", "garanti.com.tr", "garanti.com"],
    "akbank": ["akbank.com", "akbank.com.tr"],
    "isbank": ["isbank.com.tr", "isbank.com"],
    "yapikredi": ["yapikredi.com.tr", "yapikredi.com"],
    "ziraat": ["ziraatbank.com.tr", "ziraat.com.tr"],
    "halkbank": ["halkbank.com.tr", "halkbank.com"],
    "vakifbank": ["vakifbank.com.tr", "vakifbank.com"],
    "denizbank": ["denizbank.com", "denizbank.com.tr"],
    "finansbank": ["qnbfinansbank.com", "finansbank.com"],
    "enpara": ["enpara.com"],
    "papara": ["papara.com"],
    "tosla": ["tosla.com"],
    "ininal": ["ininal.com"],
    
    # Türk telekom ve GSM
    "turkcell": ["turkcell.com.tr", "turkcell.com"],
    "vodafone": ["vodafone.com.tr", "vodafone.com"],
    "turktelekom": ["turktelekom.com.tr", "turktelekom.com"],
    "turktelecom": ["turktelekom.com.tr"],
    
    # Türk e-ticaret
    "trendyol": ["trendyol.com"],
    "hepsiburada": ["hepsiburada.com"],
    "n11": ["n11.com"],
    "gittigidiyor": ["gittigidiyor.com"],
    "ciceksepeti": ["ciceksepeti.com"],
    "sahibinden": ["sahibinden.com"],
    "letgo": ["letgo.com"],
    "dolap": ["dolap.com"],
    
    # Türk kamu/devlet
    "edevlet": ["turkiye.gov.tr", "e-devlet.gov.tr"],
    "ptt": ["ptt.gov.tr"],
    "sgk": ["sgk.gov.tr"],
    "gib": ["gib.gov.tr"],
    
    # Türk medya
    "hurriyet": ["hurriyet.com.tr"],
    "sabah": ["sabah.com.tr"],
    "milliyet": ["milliyet.com.tr"],
    "sozcu": ["sozcu.com.tr"],
    "ntv": ["ntv.com.tr"],
    
    # Küresel markalar
    "google": ["google.com", "google.com.tr"],
    "facebook": ["facebook.com", "facebook.com.tr"],
    "instagram": ["instagram.com"],
    "twitter": ["twitter.com", "x.com"],
    "whatsapp": ["whatsapp.com"],
    "youtube": ["youtube.com", "youtube.com.tr"],
    "netflix": ["netflix.com"],
    "spotify": ["spotify.com"],
    "amazon": ["amazon.com", "amazon.com.tr"],
    "apple": ["apple.com", "apple.com.tr"],
    "microsoft": ["microsoft.com", "microsoft.com.tr"],
    "paypal": ["paypal.com"],
    "linkedin": ["linkedin.com"],
    "telegram": ["telegram.org", "t.me"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "epic": ["epicgames.com"],
    "discord": ["discord.com", "discord.gg"],
}

# Yaygın typosquatting kalıpları
PHISHING_KALIPLARI = [
    r".*-?(giris|login|guvenlik|security|verify|dogrula|onayla).*",
    r".*-?(hediye|odeme|fatura|kampanya|cekilis|kazan).*",
    r".*-?(update|guncelle|sifre|password|reset).*",
    r".*-?(bonus|indirim|ucretsiz|free|promosyon).*",
]


def _domain_temizle(domain: str) -> str:
    """Alt domain ve TLD'yi çıkarıp sadece ana domaini döndürür."""
    # www ve yaygın alt domainleri kaldır
    parcalar = domain.lower().split(".")
    
    # TLD'leri kaldır
    tld_listesi = ["com", "tr", "net", "org", "info", "biz", "co", "io", "xyz", "online", "site", "app", "gov"]
    
    # Sondan TLD'leri çıkar
    while len(parcalar) > 1 and parcalar[-1] in tld_listesi:
        parcalar.pop()
    
    # Baştan www ve benzeri alt domainleri çıkar
    while len(parcalar) > 1 and parcalar[0] in ["www", "m", "mobile", "app", "web"]:
        parcalar.pop(0)
    
    return ".".join(parcalar)


def _leet_speak_duzelt(metin: str) -> str:
    """Yaygın leet speak ve karakter değişimlerini düzeltir."""
    degisimler = {
        "0": "o", "1": "i", "3": "e", "4": "a",
        "5": "s", "7": "t", "8": "b", "9": "g",
        "@": "a", "$": "s", "!": "i",
    }
    sonuc = metin
    for eski, yeni in degisimler.items():
        sonuc = sonuc.replace(eski, yeni)
    return sonuc


def benzerlik_kontrol(domain: str) -> dict:
    """
    Domaini bilinen markalarla karşılaştırır.
    
    Kontroller:
    1. Resmi domain listesi eşleşmesi
    2. Levenshtein mesafesi ile benzerlik
    3. Leet speak düzeltmesi sonrası eşleşme
    4. Phishing kalıbı tespiti
    5. Tire (-) ile ayrılmış marka adı tespiti
    
    Returns:
        dict: {
            "similar_to": str,       # En benzer marka
            "similarity_score": int, # Benzerlik yüzdesi (0-100)
            "suspicious": bool,
            "score": int,            # Risk puanı (0-25)
            "detail": str,
            "matches": list          # Tüm benzer eşleşmeler
        }
    """
    sonuc = {
        "similar_to": None,
        "similarity_score": 0,
        "suspicious": False,
        "score": 0,
        "detail": "",
        "matches": []
    }

    temiz_domain = _domain_temizle(domain)
    duzeltilmis = _leet_speak_duzelt(temiz_domain)
    
    en_yakin_marka = None
    en_yuksek_benzerlik = 0
    eslesme_listesi = []

    for marka_ad, marka_domainleri in BILINEN_MARKALAR.items():
        if isinstance(marka_domainleri, str):
            marka_domainleri = [marka_domainleri]

        # Tam eşleşme kontrolü (resmi marka domaini mi?)
        if any(domain.lower() == d.lower() for d in marka_domainleri):
            sonuc["detail"] = f"Bilinen marka domaini ({marka_ad})"
            sonuc["score"] = 0
            sonuc["suspicious"] = False
            logger.info(f"{domain} bilinen marka: {marka_ad}")
            return sonuc

        ana_marka_domain = marka_domainleri[0]

        # Levenshtein benzerliği
        mesafe = Levenshtein.distance(duzeltilmis, marka_ad)
        maks_uzunluk = max(len(duzeltilmis), len(marka_ad))
        
        if maks_uzunluk == 0:
            continue
            
        benzerlik = int((1 - mesafe / maks_uzunluk) * 100)

        # İçerme kontrolü (marka adı domain içinde geçiyor mu?)
        icerik_benzerligi = False
        if marka_ad in duzeltilmis or marka_ad in temiz_domain:
            icerik_benzerligi = True
            benzerlik = max(benzerlik, 85)

        # Tire ile ayrılmış marka tespiti (garanti-bank, turkcell-hediye)
        tire_parcalar = temiz_domain.replace("-", " ").split()
        for parca in tire_parcalar:
            parca_mesafe = Levenshtein.distance(parca, marka_ad)
            if parca_mesafe <= 2 and len(marka_ad) > 3:
                benzerlik = max(benzerlik, 90)
                icerik_benzerligi = True

        if benzerlik > 70:
            eslesme_listesi.append({
                "brand": marka_ad,
                "domain": ana_marka_domain,
                "similarity": benzerlik
            })

        if benzerlik > en_yuksek_benzerlik:
            en_yuksek_benzerlik = benzerlik
            en_yakin_marka = marka_ad

    sonuc["matches"] = sorted(eslesme_listesi, key=lambda x: x["similarity"], reverse=True)[:3]

    # Phishing kalıbı kontrolü
    phishing_kalip_bulundu = False
    for kalip in PHISHING_KALIPLARI:
        if re.match(kalip, temiz_domain):
            phishing_kalip_bulundu = True
            break

    # Sonuç hesapla
    if en_yuksek_benzerlik >= 90:
        sonuc["similar_to"] = en_yakin_marka
        sonuc["similarity_score"] = en_yuksek_benzerlik
        sonuc["suspicious"] = True
        sonuc["score"] = 25
        sonuc["detail"] = f"'{en_yakin_marka}' markasına çok benzer! Olası phishing."
    elif en_yuksek_benzerlik >= 75:
        sonuc["similar_to"] = en_yakin_marka
        sonuc["similarity_score"] = en_yuksek_benzerlik
        sonuc["suspicious"] = True
        sonuc["score"] = 15
        sonuc["detail"] = f"'{en_yakin_marka}' markasına benziyor. Dikkatli olun."
    elif phishing_kalip_bulundu:
        sonuc["suspicious"] = True
        sonuc["score"] = 10
        sonuc["detail"] = "Phishing kalıbına uygun domain yapısı tespit edildi."
    else:
        sonuc["detail"] = "Bilinen markalara benzerlik tespit edilmedi."
        sonuc["score"] = 0

    if phishing_kalip_bulundu and sonuc["score"] < 25:
        sonuc["score"] = min(sonuc["score"] + 8, 25)
        if sonuc["detail"]:
            sonuc["detail"] += " Ayrıca phishing kalıbı tespit edildi."

    logger.info(f"{domain} - Benzerlik: {en_yuksek_benzerlik}%, En yakın: {en_yakin_marka}, Puan: {sonuc['score']}")

    return sonuc
