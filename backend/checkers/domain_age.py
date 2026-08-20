"""
TrustCheck - Domain Yaşı Kontrolü
WHOIS sorgusu ile domainin kaydedilme tarihini öğrenir,
yaşına göre risk puanı hesaplar.
"""

import whois
from datetime import datetime, timezone
import logging

logger = logging.getLogger("trustcheck.domain_age")


def domain_yasi_kontrol(domain: str) -> dict:
    """
    Domainin WHOIS bilgisini çeker ve yaşını hesaplar.
    
    Kurallar:
    - 30 günden yeni: Yüksek risk (20 puan)
    - 30-180 gün: Orta risk (12 puan)
    - 180-365 gün: Düşük risk (5 puan)
    - 1 yıldan eski: Güvenli (0 puan)
    
    Returns:
        dict: {
            "days": int,          # Domain yaşı (gün)
            "creation_date": str, # Kayıt tarihi
            "suspicious": bool,   # Şüpheli mi
            "score": int,         # Risk puanı (0-20)
            "detail": str         # Açıklama
        }
    """
    sonuc = {
        "days": None,
        "creation_date": None,
        "suspicious": False,
        "score": 0,
        "detail": "",
        "registrar": None
    }

    try:
        w = whois.whois(domain)

        # Kayıt tarihi bazen liste veya string olarak dönebiliyor
        kayit_tarihi = w.creation_date
        if isinstance(kayit_tarihi, list) and kayit_tarihi:
            kayit_tarihi = kayit_tarihi[0]

        if isinstance(kayit_tarihi, str):
            try:
                from dateutil import parser
                kayit_tarihi = parser.parse(kayit_tarihi)
            except Exception:
                kayit_tarihi = None

        if kayit_tarihi is None or not isinstance(kayit_tarihi, datetime):
            sonuc["detail"] = "WHOIS kaydı bulunamadı veya tarih ayrıştırılamadı"
            sonuc["score"] = 10
            sonuc["suspicious"] = True
            logger.warning(f"{domain} için WHOIS kayıt tarihi bulunamadı")
            return sonuc

        # Yaş hesapla
        simdi = datetime.now(timezone.utc)
        # Kayıt tarihi timezone-unaware ise UTC kabul et
        if kayit_tarihi.tzinfo is None:
            kayit_tarihi = kayit_tarihi.replace(tzinfo=timezone.utc)
        fark = simdi - kayit_tarihi
        gun_sayisi = max(0, fark.days)

        sonuc["days"] = gun_sayisi
        sonuc["creation_date"] = kayit_tarihi.strftime("%Y-%m-%d")

        # Registrar bilgisi
        registrar = getattr(w, "registrar", "Bilinmiyor")
        if isinstance(registrar, list) and registrar:
            registrar = registrar[0]
        sonuc["registrar"] = str(registrar) if registrar else "Bilinmiyor"

        # Puanlama
        if gun_sayisi < 30:
            sonuc["score"] = 20
            sonuc["suspicious"] = True
            sonuc["detail"] = f"Çok yeni domain ({gun_sayisi} gün). Yüksek risk."
        elif gun_sayisi < 180:
            sonuc["score"] = 12
            sonuc["suspicious"] = True
            sonuc["detail"] = f"Nispeten yeni domain ({gun_sayisi} gün). Dikkatli olun."
        elif gun_sayisi < 365:
            sonuc["score"] = 5
            sonuc["suspicious"] = False
            sonuc["detail"] = f"Domain {gun_sayisi} gündür aktif."
        else:
            yil = gun_sayisi // 365
            sonuc["score"] = 0
            sonuc["suspicious"] = False
            sonuc["detail"] = f"Köklü domain ({yil} yıl+). Güvenli görünüyor."

        logger.info(f"{domain} - Yaş: {gun_sayisi} gün, Puan: {sonuc['score']}")

    except Exception as e:
        hata_mesaji = str(e).split('\n')[0][:80]  # İlk satır, max 80 karakter
        sonuc["detail"] = f"WHOIS sorgusu başarısız: {hata_mesaji}"
        sonuc["score"] = 8
        sonuc["suspicious"] = True
        logger.error(f"{domain} WHOIS hatası: {e}")

    return sonuc
