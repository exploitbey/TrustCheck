"""
TrustCheck - Skorlama Motoru
Tüm kontrol sonuçlarını alır ve 0-100 arası
bir risk puanı hesaplayarak nihai kararı verir.
"""

import logging

logger = logging.getLogger("trustcheck.scorer")


# Puan aralıkları ve kararlar
KARAR_ESIKLERI = {
    "GUVENLI": (0, 30),     # 0-30: Güvenli
    "SUPHELI": (31, 60),    # 31-60: Şüpheli
    "TEHLIKELI": (61, 100), # 61-100: Tehlikeli
}

# Her kontrolün maksimum katkı puanı
# NOT: Bu değerler checker modüllerinin döndürebileceği
# gerçek maksimum skorlarla eşleşmelidir.
KONTROL_AGIRLIKLARI = {
    "domain_age": 20,     # Domain yaşı max 20 puan (checker: 0/5/10/12/20)
    "ssl": 18,            # SSL kontrolü max 18 puan (checker: 0/8/10/15/18)
    "blacklist": 30,      # Kara liste max 30 puan (checker: 0/30)
    "similarity": 25,     # Benzerlik max 25 puan (checker: 0/10/15/25)
    "btk": 10,            # BTK kontrolü max 10 puan (checker: 0/10)
    "sikayetvar": 15,     # Şikayetvar max 15 puan (checker: 0/2/5/8/15)
    "virustotal": 15,     # VirusTotal max 15 puan (checker: 0/7/12/15)
    "safebrowsing": 5,    # Google Safe Browsing max 5 puan (checker: 0/5)
    "eksisozluk": 8,      # Ekşi Sözlük max 8 puan (checker: 0/8)
    "usom": 30,           # USOM max 30 puan (checker: 0/30)
    "breach_intel": 15,   # Güvenlik Geçmişi max 15 puan (checker: 0/2/3/5/15)
}


def puan_hesapla(kontrol_sonuclari: dict) -> dict:
    """
    Tüm kontrol sonuçlarını değerlendirip nihai skoru hesaplar.
    
    Args:
        kontrol_sonuclari: Her kontrolün sonuç dictionary'si
        
    Returns:
        dict: {
            "score": int,           # 0-100 toplam puan
            "verdict": str,         # GUVENLI / SUPHELI / TEHLIKELI
            "verdict_text": str,    # Türkçe açıklama
            "risk_factors": list,   # Riskli bulunan kontroller
            "safe_factors": list,   # Güvenli bulunan kontroller
            "breakdown": dict       # Her kontrolün puan dağılımı
        }
    """
    toplam_puan = 0
    risk_faktorleri = []
    guvenli_faktorler = []
    puan_dagilimi = {}

    # Her kontrolün puanını topla
    for kontrol_adi, max_puan in KONTROL_AGIRLIKLARI.items():
        sonuc = kontrol_sonuclari.get(kontrol_adi)
        
        if sonuc is None:
            puan_dagilimi[kontrol_adi] = {"score": 0, "max": max_puan, "status": "atlandı"}
            continue

        # Her kontrol kendi score değerini döndürüyor
        kontrol_puani = sonuc.get("score", 0)
        
        # Maksimum puanı aşmasın
        kontrol_puani = min(kontrol_puani, max_puan)
        
        toplam_puan += kontrol_puani
        
        puan_dagilimi[kontrol_adi] = {
            "score": kontrol_puani,
            "max": max_puan,
            "detail": sonuc.get("detail", "")
        }

        # Risk ve güvenli faktörleri ayır
        if sonuc.get("suspicious", False):
            risk_faktorleri.append({
                "check": kontrol_adi,
                "score": kontrol_puani,
                "detail": sonuc.get("detail", "")
            })
        elif kontrol_puani == 0:
            guvenli_faktorler.append({
                "check": kontrol_adi,
                "detail": sonuc.get("detail", "")
            })

    # Birden fazla risk faktörü bir arada → sinerjik tehlike artışı
    # Örn: Hem yeni domain + hem SSL yok + hem marka benzerliği = çok tehlikeli
    suphe_sayisi = len(risk_faktorleri)
    if suphe_sayisi >= 3:
        bonus = int(toplam_puan * 0.3)  # %30 bonus
        toplam_puan += bonus
    elif suphe_sayisi >= 2:
        bonus = int(toplam_puan * 0.15)  # %15 bonus
        toplam_puan += bonus

    # Toplam puanı 0-100 aralığında tut
    toplam_puan = max(0, min(100, toplam_puan))

    # Kararı belirle
    if toplam_puan <= KARAR_ESIKLERI["GUVENLI"][1]:
        karar = "GUVENLI"
        karar_metin = "Bu site güvenli görünüyor."
    elif toplam_puan <= KARAR_ESIKLERI["SUPHELI"][1]:
        karar = "SUPHELI"
        karar_metin = "Bu site hakkında bazı şüpheli işaretler var. Dikkatli olun."
    else:
        karar = "TEHLIKELI"
        karar_metin = "Bu site tehlikeli olabilir! Kişisel bilgi paylaşmayın."

    # Kararı detaylandır
    if risk_faktorleri:
        en_buyuk_risk = max(risk_faktorleri, key=lambda x: x["score"])
        karar_metin += f" En büyük risk: {en_buyuk_risk['detail']}"

    sonuc = {
        "score": toplam_puan,
        "verdict": karar,
        "verdict_text": karar_metin,
        "risk_factors": risk_faktorleri,
        "safe_factors": guvenli_faktorler,
        "breakdown": puan_dagilimi,
    }

    logger.info(f"Skor hesaplandı: {toplam_puan}/100 -> {karar}")
    
    return sonuc

