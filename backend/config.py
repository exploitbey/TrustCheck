"""
TrustCheck - Merkezi Konfigürasyon Modülü
Tüm yapılandırma değerlerini .env dosyasından yükler
ve tek bir noktadan yönetir.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# .env dosyasını yükle
BACKEND_DIR = Path(__file__).parent
load_dotenv(BACKEND_DIR / ".env")


# ── API Anahtarları ──────────────────────────────────────
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
GOOGLE_SAFEBROWSING_API_KEY = os.getenv("GOOGLE_SAFEBROWSING_API_KEY", "").strip()

# ── Sunucu Ayarları ──────────────────────────────────────
PORT = int(os.getenv("PORT", "8000"))

# CORS izinli originler
_cors_raw = os.getenv("CORS_ORIGINS", "*")
if _cors_raw.strip() == "*":
    CORS_ORIGINS = ["*"]
else:
    CORS_ORIGINS = [o.strip() for o in _cors_raw.split(",") if o.strip()]

# ── Cache Ayarları ───────────────────────────────────────
CACHE_TTL = int(os.getenv("CACHE_TTL", "3600"))          # saniye
CACHE_MAX_SIZE = int(os.getenv("CACHE_MAX_SIZE", "500"))  # maks domain

# ── Rate Limiting ────────────────────────────────────────
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "30"))  # istek/dakika

# ── Zaman Aşımları ───────────────────────────────────────
API_TIMEOUT = 8       # Harici API istekleri (saniye)
SSL_TIMEOUT = 5       # SSL bağlantı zaman aşımı
WHOIS_TIMEOUT = 10    # WHOIS sorgu zaman aşımı


def api_durumu():
    """API anahtarlarının durumunu döndürür."""
    return {
        "virustotal": bool(VIRUSTOTAL_API_KEY),
        "safebrowsing": bool(GOOGLE_SAFEBROWSING_API_KEY),
    }
