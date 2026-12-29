import logging
import requests

logger = logging.getLogger("trustcheck.dns_records")

DOH_URL = "https://cloudflare-dns.com/dns-query"
ISTEK_TIMEOUT = 8
MAX_SKOR = 8
USER_AGENT = "TrustCheck-Security/1.1 (Turkish Web Security Tool)"
HEADERS = {"Accept": "application/dns-json", "User-Agent": USER_AGENT}


def _doh_sorgu(isim: str, kayit_turu: str) -> list:
    yanit = requests.get(
        DOH_URL,
        params={"name": isim, "type": kayit_turu},
        headers=HEADERS,
        timeout=ISTEK_TIMEOUT,
    )
    if yanit.status_code != 200:
        raise ValueError(f"DoH HTTP {yanit.status_code}")
    veri = yanit.json()
    return [c.get("data", "") for c in veri.get("Answer", []) if c.get("data")]


def dns_kayitlari_kontrol(domain: str) -> dict:
    """A, MX, TXT ve DMARC kayıtlarını DNS-over-HTTPS ile kontrol eder."""
    sonuc = {
        "domain": domain,
        "a_records": [],
        "mx_records": [],
        "txt_records": [],
        "dmarc_records": [],
        "has_mx": False,
        "has_spf": False,
        "has_dmarc": False,
        "spf_allow_all": False,
        "max_score": MAX_SKOR,
        "suspicious": False,
        "score": 0,
        "detail": "",
    }

    try:
        sonuc["a_records"] = _doh_sorgu(domain, "A")
        sonuc["mx_records"] = _doh_sorgu(domain, "MX")
        sonuc["txt_records"] = _doh_sorgu(domain, "TXT")
        sonuc["dmarc_records"] = _doh_sorgu(f"_dmarc.{domain}", "TXT")
    except requests.Timeout:
        sonuc["detail"] = "DNS sorgusu zaman aşımına uğradı"
        logger.warning(f"{domain} DNS sorgusu zaman aşımı")
        return sonuc
    except Exception as e:
        sonuc["detail"] = f"DNS kayıtları alınamadı: {str(e)[:80]}"
        logger.warning(f"{domain} DNS sorgusu hatası: {e}")
        return sonuc

    sonuc["has_mx"] = bool(sonuc["mx_records"])

    spf_kayitlari = [t for t in sonuc["txt_records"] if t.startswith("v=spf1")]
    sonuc["has_spf"] = bool(spf_kayitlari)
    for spf in spf_kayitlari:
        if "+all" in spf.split() or spf.split()[-1:] == ["all"]:
            sonuc["spf_allow_all"] = True

    dmarc_kayitlari = [d for d in sonuc["dmarc_records"] if d.startswith("v=DMARC1")]
    sonuc["has_dmarc"] = bool(dmarc_kayitlari)

    sorunlar = []
    puan = 0

    if not sonuc["has_spf"]:
        sorunlar.append("SPF kaydı yok")
        puan += 2
    elif sonuc["spf_allow_all"]:
        sorunlar.append("SPF +all içeriyor, tüm sunuculara gönderim izni var")
        puan += 3

    if not sonuc["has_dmarc"]:
        sorunlar.append("DMARC kaydı yok")
        puan += 3
    else:
        dmarc_metni = " ".join(dmarc_kayitlari).lower()
        if "p=none" in dmarc_metni:
            sorunlar.append("DMARC politikası p=none, sadece izleme modunda")
            puan += 1

    sonuc["score"] = min(puan, MAX_SKOR)
    sonuc["suspicious"] = sonuc["score"] > 0

    if sorunlar:
        sonuc["detail"] = "E-posta doğrulama sorunları: " + "; ".join(sorunlar)
    elif sonuc["has_mx"]:
        sonuc["detail"] = "SPF ve DMARC kayıtları tanımlı"
    else:
        sonuc["detail"] = "SPF ve DMARC kayıtları tanımlı, MX kaydı yok"

    logger.info(f"{domain} - DNS e-posta puanı: {sonuc['score']}")
    return sonuc
