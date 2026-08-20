"""
TrustCheck - Backend API
Kullanıcının ziyaret ettiği web sitelerini analiz eden
güvenlik değerlendirme servisi.

ThT Ar-Ge Departmanı
"""

import time
import re
import logging
import asyncio
from datetime import datetime
from typing import List

from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

import config
from cache import TTLCache

# Kontrol modülleri
from checkers.domain_age import domain_yasi_kontrol
from checkers.ssl_check import ssl_sertifika_kontrol
from checkers.blacklist import kara_liste_kontrol
from checkers.similarity import benzerlik_kontrol
from checkers.btk import btk_engel_kontrol
from checkers.sikayetvar import sikayetvar_kontrol
from checkers.virustotal import virustotal_kontrol
from checkers.safebrowsing import safebrowsing_kontrol
from checkers.eksisozluk import eksisozluk_kontrol
from checkers.usom import usom_kontrol
from checkers.breach_intel import guvenlik_gecmisi_kontrol
from scorer import puan_hesapla

# ── Loglama Yapılandırması ──────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("trustcheck.log", encoding="utf-8"),
    ]
)
logger = logging.getLogger("trustcheck.api")

# ── Rate Limiter & Cache ─────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)
cache_manager = TTLCache(ttl=config.CACHE_TTL, max_size=config.CACHE_MAX_SIZE)

# ── FastAPI Uygulama Tanımı ─────────────────────────────────
app = FastAPI(
    title="TrustCheck API",
    description="Web sitesi güvenilirlik analiz servisi - ThT Ar-Ge",
    version="1.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ── CORS Ayarları ────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ── Pydantic Modelleri ──────────────────────────────────────
class BatchCheckRequest(BaseModel):
    domains: List[str] = Field(..., min_length=1, max_length=10, description="Kontrol edilecek domain listesi (max 10)")


# ── Yardımcı Fonksiyonlar ───────────────────────────────────
def domain_temizle(domain: str) -> str:
    """
    Gelen domain metnini temizler:
    - Protokolü kaldırır (http://, https://)
    - www. önekini kaldırır
    - Sondaki slash'ı kaldırır
    - Path ve query parametrelerini kaldırır
    - Küçük harfe çevirir
    """
    temiz = domain.strip().lower()
    
    # Protokolü kaldır
    temiz = re.sub(r'^https?://', '', temiz)
    
    # www. kaldır
    if temiz.startswith("www."):
        temiz = temiz[4:]
    
    # Path ve query kaldır
    temiz = temiz.split("/")[0]
    temiz = temiz.split("?")[0]
    temiz = temiz.split("#")[0]
    
    # Port numarasını kaldır
    temiz = temiz.split(":")[0]
    
    return temiz


def domain_gecerli_mi(domain: str) -> bool:
    """Domainin temel geçerlilik kontrolünü yapar."""
    if not domain or len(domain) < 3:
        return False
    if "." not in domain:
        return False
    domain_regex = r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$'
    return bool(re.match(domain_regex, domain))


async def _run_checker_safe(func, *args):
    """Herhangi bir checker fonksiyonunu asyncio.to_thread içinde güvenli çalıştırır."""
    try:
        return await asyncio.to_thread(func, *args)
    except Exception as e:
        logger.error(f"Checker hatası ({func.__name__}): {e}")
        return {"score": 0, "suspicious": False, "detail": "Kontrol sırasında hata oluştu", "error": True}


async def domain_analiz_yap(temiz_domain: str) -> dict:
    """Domain analizi yapan core fonksiyon (paralel asenkron)."""
    baslangic = time.time()
    
    # ── Paralel kontroller ───────────────────────────────────
    (
        res_age,
        res_ssl,
        res_blacklist,
        res_similarity,
        res_btk,
        res_sikayetvar,
        res_vt,
        res_sb,
        res_eksisozluk,
        res_usom,
        res_breach_intel
    ) = await asyncio.gather(
        _run_checker_safe(domain_yasi_kontrol, temiz_domain),
        _run_checker_safe(ssl_sertifika_kontrol, temiz_domain),
        _run_checker_safe(kara_liste_kontrol, temiz_domain),
        _run_checker_safe(benzerlik_kontrol, temiz_domain),
        _run_checker_safe(btk_engel_kontrol, temiz_domain),
        _run_checker_safe(sikayetvar_kontrol, temiz_domain),
        _run_checker_safe(virustotal_kontrol, temiz_domain, config.VIRUSTOTAL_API_KEY),
        _run_checker_safe(safebrowsing_kontrol, temiz_domain, config.GOOGLE_SAFEBROWSING_API_KEY),
        _run_checker_safe(eksisozluk_kontrol, temiz_domain),
        _run_checker_safe(usom_kontrol, temiz_domain),
        _run_checker_safe(guvenlik_gecmisi_kontrol, temiz_domain),
    )

    kontrol_sonuclari = {
        "domain_age": res_age,
        "ssl": res_ssl,
        "blacklist": res_blacklist,
        "similarity": res_similarity,
        "btk": res_btk,
        "sikayetvar": res_sikayetvar,
        "virustotal": res_vt,
        "safebrowsing": res_sb,
        "eksisozluk": res_eksisozluk,
        "usom": res_usom,
        "breach_intel": res_breach_intel
    }

    hata_sayaci = sum(1 for v in kontrol_sonuclari.values() if v.get("error", False))

    # ── Skor hesapla ─────────────────────────────────────────
    skor_sonucu = puan_hesapla(kontrol_sonuclari)
    gecen_sure = round(time.time() - baslangic, 2)

    yanit = {
        "domain": temiz_domain,
        "score": skor_sonucu["score"],
        "verdict": skor_sonucu["verdict"],
        "verdict_text": skor_sonucu["verdict_text"],
        "checks": {
            "domain_age": {
                "days": res_age.get("days"),
                "creation_date": res_age.get("creation_date"),
                "registrar": res_age.get("registrar", "Bilinmiyor"),
                "suspicious": res_age.get("suspicious", False),
                "detail": res_age.get("detail", ""),
            },
            "ssl": {
                "valid": res_ssl.get("valid", False),
                "issuer": res_ssl.get("issuer"),
                "expiry_date": res_ssl.get("expiry_date"),
                "suspicious": res_ssl.get("suspicious", False),
                "detail": res_ssl.get("detail", ""),
            },
            "blacklist": {
                "listed": res_blacklist.get("listed", False),
                "sources": res_blacklist.get("sources", []),
                "suspicious": res_blacklist.get("suspicious", False),
                "detail": res_blacklist.get("detail", ""),
            },
            "similarity": {
                "similar_to": res_similarity.get("similar_to"),
                "similarity_score": res_similarity.get("similarity_score", 0),
                "suspicious": res_similarity.get("suspicious", False),
                "detail": res_similarity.get("detail", ""),
                "matches": res_similarity.get("matches", []),
            },
            "btk": {
                "blocked": res_btk.get("blocked", False),
                "reason": res_btk.get("reason"),
                "search_url": res_btk.get("search_url"),
                "suspicious": res_btk.get("suspicious", False),
                "detail": res_btk.get("detail", ""),
            },
            "sikayetvar": {
                "found": res_sikayetvar.get("found", False),
                "firma_adi": res_sikayetvar.get("firma_adi"),
                "sikayet_sayisi": res_sikayetvar.get("sikayet_sayisi", 0),
                "ornek_sikayetler": res_sikayetvar.get("ornek_sikayetler", []),
                "profile_url": res_sikayetvar.get("profile_url"),
                "search_url": res_sikayetvar.get("search_url"),
                "kritik_sikayetler": res_sikayetvar.get("kritik_sikayetler", []),
                "suspicious": res_sikayetvar.get("suspicious", False),
                "detail": res_sikayetvar.get("detail", ""),
            },
            "virustotal": {
                "malicious": res_vt.get("malicious", 0),
                "suspicious_count": res_vt.get("suspicious_count", 0),
                "harmless": res_vt.get("harmless", 0),
                "flagged_by": res_vt.get("flagged_by", []),
                "report_url": res_vt.get("report_url"),
                "suspicious": res_vt.get("suspicious", False),
                "detail": res_vt.get("detail", ""),
            },
            "safebrowsing": {
                "threat_count": res_sb.get("threat_count", 0),
                "threats_found": res_sb.get("threats_found", []),
                "suspicious": res_sb.get("suspicious", False),
                "detail": res_sb.get("detail", ""),
            },
            "eksisozluk": {
                "found": res_eksisozluk.get("found", False),
                "firma_adi": res_eksisozluk.get("firma_adi"),
                "baslik_sayisi": res_eksisozluk.get("baslik_sayisi", 0),
                "ornek_basliklar": res_eksisozluk.get("ornek_basliklar", []),
                "search_url": res_eksisozluk.get("search_url"),
                "negative_found": res_eksisozluk.get("negative_found", False),
                "suspicious": res_eksisozluk.get("suspicious", False),
                "detail": res_eksisozluk.get("detail", ""),
            },
            "usom": {
                "listed": res_usom.get("listed", False),
                "threat_count": res_usom.get("threat_count", 0),
                "threat_types": res_usom.get("threat_types", []),
                "search_url": res_usom.get("search_url"),
                "suspicious": res_usom.get("suspicious", False),
                "detail": res_usom.get("detail", ""),
            },
            "breach_intel": {
                "cve_found": res_breach_intel.get("cve_found", False),
                "cve_count": res_breach_intel.get("cve_count", 0),
                "cve_list": res_breach_intel.get("cve_list", []),
                "breach_found": res_breach_intel.get("breach_found", False),
                "breach_count": res_breach_intel.get("breach_count", 0),
                "breaches": res_breach_intel.get("breaches", []),
                "hackerone_found": res_breach_intel.get("hackerone_found", False),
                "hackerone_count": res_breach_intel.get("hackerone_count", 0),
                "hackerone_reports": res_breach_intel.get("hackerone_reports", []),
                "news_found": res_breach_intel.get("news_found", False),
                "news_count": res_breach_intel.get("news_count", 0),
                "news_items": res_breach_intel.get("news_items", []),
                "search_urls": res_breach_intel.get("search_urls", {}),
                "suspicious": res_breach_intel.get("suspicious", False),
                "detail": res_breach_intel.get("detail", ""),
            }
        },
        "scoring": {
            "breakdown": skor_sonucu["breakdown"],
            "risk_factors": skor_sonucu["risk_factors"],
            "safe_factors": skor_sonucu["safe_factors"],
        },
        "meta": {
            "analysis_time": f"{gecen_sure}s",
            "errors": hata_sayaci,
            "timestamp": datetime.now().isoformat(),
            "cached": False
        }
    }

    return yanit


# ── API Endpoint'leri ────────────────────────────────────────

@app.get("/")
async def ana_sayfa():
    """API durum kontrolü."""
    return {
        "service": "TrustCheck API",
        "version": "1.1.0",
        "status": "aktif",
        "timestamp": datetime.now().isoformat(),
        "api_keys": config.api_durumu(),
        "endpoints": {
            "check": "/check?domain=example.com",
            "batch": "/check/batch",
            "cache_stats": "/cache/stats",
            "docs": "/docs",
            "health": "/health"
        }
    }


@app.get("/health")
async def saglik_kontrolu():
    """Servis sağlık kontrolü."""
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


@app.get("/check")
@limiter.limit(f"{config.RATE_LIMIT}/minute")
async def domain_kontrol(
    request: Request,
    domain: str = Query(
        ...,
        description="Kontrol edilecek domain adresi",
        examples=["example.com"],
        min_length=3,
        max_length=253
    )
):
    """
    Ana güvenlik kontrol endpoint'i.
    Paralel kontroller ve TTL cache desteklidir.
    """
    temiz_domain = domain_temizle(domain)
    
    if not domain_gecerli_mi(temiz_domain):
        logger.warning(f"Geçersiz domain: {domain}")
        raise HTTPException(
            status_code=400,
            detail={
                "error": "Geçersiz domain formatı",
                "domain": domain,
                "hint": "Lütfen geçerli bir domain girin (örn: example.com)"
            }
        )

    # 1. Cache kontrolü
    cached_res = cache_manager.get(temiz_domain)
    if cached_res:
        cached_res["meta"]["cached"] = True
        logger.info(f"Cache'den döndürüldü: {temiz_domain}")
        return JSONResponse(content=cached_res)

    logger.info(f"═══ Kontrol başlatıldı (async): {temiz_domain} ═══")
    yanit_dict = await domain_analiz_yap(temiz_domain)

    # Cache'e kaydet
    cache_manager.set(temiz_domain, yanit_dict)

    logger.info(
        f"═══ Kontrol tamamlandı: {temiz_domain} | "
        f"Skor: {yanit_dict['score']}/100 | "
        f"Karar: {yanit_dict['verdict']} | "
        f"Süre: {yanit_dict['meta']['analysis_time']} ═══"
    )

    return JSONResponse(content=yanit_dict)


@app.post("/check/batch")
@limiter.limit(f"{max(5, config.RATE_LIMIT // 3)}/minute")
async def domain_batch_kontrol(request: Request, body: BatchCheckRequest):
    """
    Toplu domain kontrol endpoint'i.
    Birden fazla domain için paralel analiz yapar (max 10 domain).
    """
    domains = body.domains
    tasks = []

    for d in domains:
        td = domain_temizle(d)
        if domain_gecerli_mi(td):
            # Cache var mı?
            cached = cache_manager.get(td)
            if cached:
                cached["meta"]["cached"] = True
                async def _get_cached(val=cached):
                    return val
                tasks.append(_get_cached())
            else:
                tasks.append(domain_analiz_yap(td))
        else:
            async def _invalid_res(dom=d):
                return {
                    "domain": dom,
                    "error": True,
                    "detail": "Geçersiz domain formatı"
                }
            tasks.append(_invalid_res())

    results = await asyncio.gather(*tasks)

    # Sonuçları cache'le
    for res in results:
        if isinstance(res, dict) and "domain" in res and not res.get("error") and not res.get("meta", {}).get("cached"):
            cache_manager.set(res["domain"], res)

    return JSONResponse(content={"count": len(results), "results": results})


@app.get("/cache/stats")
async def cache_istatistikleri():
    """Cache istatistiklerini döndürür."""
    return cache_manager.stats()


@app.post("/cache/clear")
async def cache_temizle():
    """Cache'i temizler."""
    cleared = cache_manager.clear()
    return {"status": "ok", "cleared_count": cleared}


# ── Hata Yakalayıcıları ──────────────────────────────────────

@app.exception_handler(HTTPException)
async def http_hata_yakalayici(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": True,
            "detail": exc.detail,
            "timestamp": datetime.now().isoformat()
        }
    )


@app.exception_handler(Exception)
async def genel_hata_yakalayici(request, exc):
    logger.error(f"Beklenmeyen hata: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": True,
            "detail": "Sunucu tarafında beklenmeyen bir hata oluştu",
            "timestamp": datetime.now().isoformat()
        }
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=config.PORT,
        reload=True,
        log_level="info"
    )
