"""
TrustCheck - BTK Erişim Engeli Kontrolü
Türkiye'de BTK (Bilgi Teknolojileri ve İletişim Kurumu) tarafından
erişime engellenen siteleri kontrol eder.
Statik bir JSON dosyasından okunan listeye göre çalışır.
"""

import json
import os
import logging

logger = logging.getLogger("trustcheck.btk")

# BTK engelli site listesinin dosya yolu
VERI_DIZINI = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
BTK_DOSYA_YOLU = os.path.join(VERI_DIZINI, "btk_blocked.json")

# Bellek içi önbellek
_btk_listesi_cache = None


def _btk_listesini_yukle() -> list:
    """BTK engelli siteler listesini JSON dosyasından yükler."""
    global _btk_listesi_cache
    
    if _btk_listesi_cache is not None:
        return _btk_listesi_cache
    
    try:
        if os.path.exists(BTK_DOSYA_YOLU):
            with open(BTK_DOSYA_YOLU, "r", encoding="utf-8") as f:
                veri = json.load(f)
                _btk_listesi_cache = veri.get("blocked_domains", [])
                logger.info(f"BTK listesi yüklendi: {len(_btk_listesi_cache)} domain")
                return _btk_listesi_cache
        else:
            logger.warning(f"BTK liste dosyası bulunamadı: {BTK_DOSYA_YOLU}")
            _btk_listesi_cache = []
            return []
    except json.JSONDecodeError as e:
        logger.error(f"BTK JSON dosyası okunamadı: {e}")
        _btk_listesi_cache = []
        return []
    except Exception as e:
        logger.error(f"BTK listesi yükleme hatası: {e}")
        _btk_listesi_cache = []
        return []


def btk_engel_kontrol(domain: str) -> dict:
    """
    Domainin BTK tarafından Türkiye'de engellenip engellenmediğini kontrol eder.
    
    Not: BTK resmi bir API sunmadığından, bu kontrol topluluk tarafından
    derlenen bir listeye dayanır. Liste güncel olmayabilir.
    
    Returns:
        dict: {
            "blocked": bool,
            "reason": str,
            "search_url": str,       # BTK ile ilgili arama linki (her zaman döner)
            "suspicious": bool,
            "score": int,
            "detail": str
        }
    """
    from urllib.parse import quote
    
    # BTK resmi bir arama sayfası sunmuyor, Google ile BTK kararlarını aratıyoruz
    btk_arama = f"https://www.google.com/search?q=site:btk.gov.tr+{quote(domain)}"
    
    sonuc = {
        "blocked": False,
        "reason": None,
        "search_url": btk_arama,
        "suspicious": False,
        "score": 0,
        "detail": ""
    }

    btk_listesi = _btk_listesini_yukle()
    
    if not btk_listesi:
        sonuc["detail"] = "BTK listesi yüklenemedi veya boş"
        return sonuc

    domain_kucuk = domain.lower().strip()
    
    # Doğrudan eşleşme veya üst domain kontrolü
    for engelli in btk_listesi:
        engelli_domain = engelli if isinstance(engelli, str) else engelli.get("domain", "")
        engelli_domain = engelli_domain.lower().strip()
        
        if domain_kucuk == engelli_domain or domain_kucuk.endswith("." + engelli_domain):
            sebep = ""
            if isinstance(engelli, dict):
                sebep = engelli.get("reason", "Belirtilmemiş")
            
            sonuc["blocked"] = True
            sonuc["reason"] = sebep or "BTK kararı ile engellenmiş"
            sonuc["suspicious"] = True
            sonuc["score"] = 10
            sonuc["detail"] = f"BTK tarafından Türkiye'de erişime engellenmiş: {sonuc['reason']}"
            
            logger.info(f"{domain} BTK engelli listesinde bulundu")
            return sonuc

    sonuc["detail"] = "BTK engel listesinde bulunmadı"
    logger.debug(f"{domain} BTK listesinde yok")
    
    return sonuc


def btk_listesi_guncelle():
    """Önbelleği temizleyerek listenin yeniden yüklenmesini sağlar."""
    global _btk_listesi_cache
    _btk_listesi_cache = None
    logger.info("BTK listesi önbelleği temizlendi")
