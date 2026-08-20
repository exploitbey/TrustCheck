"""
TrustCheck - In-Memory TTL Cache
Domain analiz sonuçlarını bellek içinde önbelleğe alır.
Aynı domain tekrar sorgulandığında anında yanıt verir.
"""

import time
import threading
import logging

logger = logging.getLogger("trustcheck.cache")


class TTLCache:
    """
    Thread-safe, TTL tabanlı in-memory cache.
    
    Kullanım:
        cache = TTLCache(ttl=3600, max_size=500)
        cache.set("google.com", sonuc_dict)
        veri = cache.get("google.com")  # None veya sonuç
    """

    def __init__(self, ttl: int = 3600, max_size: int = 500):
        self._store: dict[str, dict] = {}
        self._ttl = ttl
        self._max_size = max_size
        self._lock = threading.Lock()
        self._hit_count = 0
        self._miss_count = 0

    def get(self, key: str) -> dict | None:
        """Cache'den veri oku. Süresi dolmuşsa None döner."""
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._miss_count += 1
                return None

            if time.time() - entry["timestamp"] > self._ttl:
                # Süresi dolmuş, sil
                del self._store[key]
                self._miss_count += 1
                logger.debug(f"Cache süresi doldu: {key}")
                return None

            self._hit_count += 1
            logger.debug(f"Cache hit: {key}")
            return entry["data"]

    def set(self, key: str, data: dict) -> None:
        """Cache'e veri yaz."""
        with self._lock:
            # Maksimum boyuta ulaşıldıysa en eski girdileri sil
            if len(self._store) >= self._max_size and key not in self._store:
                self._temizle()

            self._store[key] = {
                "data": data,
                "timestamp": time.time(),
            }
            logger.debug(f"Cache set: {key}")

    def invalidate(self, key: str) -> bool:
        """Belirli bir cache girdisini sil."""
        with self._lock:
            if key in self._store:
                del self._store[key]
                return True
            return False

    def clear(self) -> int:
        """Tüm cache'i temizle. Silinen girdi sayısını döndürür."""
        with self._lock:
            count = len(self._store)
            self._store.clear()
            logger.info(f"Cache temizlendi: {count} girdi silindi")
            return count

    def stats(self) -> dict:
        """Cache istatistiklerini döndürür."""
        with self._lock:
            toplam = self._hit_count + self._miss_count
            oran = round(self._hit_count / toplam * 100, 1) if toplam > 0 else 0

            return {
                "size": len(self._store),
                "max_size": self._max_size,
                "ttl_seconds": self._ttl,
                "hits": self._hit_count,
                "misses": self._miss_count,
                "hit_rate": f"%{oran}",
            }

    def _temizle(self) -> None:
        """En eski girdileri silerek boyutu azalt."""
        if not self._store:
            return

        # Süresi dolmuş olanları temizle
        simdi = time.time()
        suresi_dolan = [
            k for k, v in self._store.items()
            if simdi - v["timestamp"] > self._ttl
        ]
        for k in suresi_dolan:
            del self._store[k]

        # Hâlâ doluysa en eski %20'yi sil
        if len(self._store) >= self._max_size:
            siralanan = sorted(self._store.items(), key=lambda x: x[1]["timestamp"])
            silinecek = max(1, len(siralanan) // 5)
            for k, _ in siralanan[:silinecek]:
                del self._store[k]
            logger.info(f"Cache bakımı: {silinecek} eski girdi silindi")
