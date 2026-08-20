

import requests
from bs4 import BeautifulSoup
import re
import logging
from urllib.parse import quote, quote_plus

logger = logging.getLogger("trustcheck.breach_intel")


TIMEOUT = 10
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9,en;q=0.8",
}

# Güvenlik olayı / skandal anahtar kelimeleri (Türkçe + İngilizce)
OLAY_KELIMELERI_TR = [
    "veri sızıntısı", "veri ihlali", "hacklendi", "hack saldırısı",
    "kullanıcı verileri", "siber saldırı", "güvenlik açığı",
    "kişisel veriler", "kvkk cezası", "dava", "mahkeme",
    "para cezası", "skandal", "mağdur", "dolandırıcılık",
    "sızdırıldı", "çalındı", "ele geçirildi",
]

OLAY_KELIMELERI_EN = [
    "data breach", "data leak", "hacked", "security vulnerability",
    "user data exposed", "cyber attack", "lawsuit", "fine",
    "penalty", "scandal", "compromised", "stolen data",
]


def _domain_to_vendor(domain: str) -> str:
    """Domain adından vendor/firma adını çıkarır."""
    parcalar = domain.lower().split(".")
    tld_list = [
        "com", "tr", "net", "org", "co", "io", "xyz",
        "online", "site", "gov", "edu", "info", "biz",
    ]
    alt_domain_list = ["www", "m", "mobile", "app", "web", "api"]

    temiz = [p for p in parcalar if p not in tld_list and p not in alt_domain_list]
    if temiz:
        return temiz[0]
    return parcalar[0]


# ── CVE Kontrolü (cve.circl.lu API) ──────────────────────
def _cve_kontrol(vendor: str) -> dict:
    """
    cve.circl.lu API üzerinden vendor bazlı CVE araması yapar.
    Ücretsiz, API key gerektirmez.
    """
    sonuc = {
        "found": False,
        "count": 0,
        "items": [],
        "search_url": f"https://cve.circl.lu/search/{quote(vendor)}",
    }

    try:
        api_url = f"https://cve.circl.lu/api/search/{quote(vendor)}"
        yanit = requests.get(api_url, headers=HEADERS, timeout=TIMEOUT)

        if yanit.status_code == 200:
            data = yanit.json()

            if isinstance(data, dict):
                results = data.get("results", data.get("data", []))
                if isinstance(results, list):
                    cve_list = results
                else:
                    cve_list = []
            elif isinstance(data, list):
                cve_list = data
            else:
                cve_list = []

            if cve_list:
                sonuc["found"] = True
                sonuc["count"] = len(cve_list)

                # En kritik CVE'leri al (en fazla 5)
                for cve in cve_list[:5]:
                    cve_id = ""
                    severity = "UNKNOWN"
                    description = ""
                    cvss_score = 0.0

                    if isinstance(cve, dict):
                        cve_id = cve.get("id", cve.get("cve", {}).get("id", ""))
                        description = cve.get("summary", cve.get("description", ""))

                        # CVSS skorunu bul
                        cvss = cve.get("cvss", cve.get("cvss-score", None))
                        if cvss is not None:
                            try:
                                cvss_score = float(cvss)
                            except (ValueError, TypeError):
                                cvss_score = 0.0

                        # Severity belirle
                        if cvss_score >= 9.0:
                            severity = "CRITICAL"
                        elif cvss_score >= 7.0:
                            severity = "HIGH"
                        elif cvss_score >= 4.0:
                            severity = "MEDIUM"
                        elif cvss_score > 0:
                            severity = "LOW"

                    if cve_id:
                        sonuc["items"].append({
                            "id": cve_id,
                            "severity": severity,
                            "cvss": cvss_score,
                            "description": (description[:120] + "...") if len(description) > 120 else description,
                        })

                logger.info(f"CVE araması: {vendor} → {sonuc['count']} sonuç")
            else:
                logger.info(f"CVE araması: {vendor} → sonuç yok")
        else:
            logger.info(f"CVE API HTTP {yanit.status_code}: {vendor}")

    except requests.Timeout:
        logger.warning(f"CVE API timeout: {vendor}")
    except requests.ConnectionError:
        logger.warning(f"CVE API bağlantı hatası: {vendor}")
    except Exception as e:
        logger.error(f"CVE kontrol hatası ({vendor}): {e}")

    return sonuc


# ── Have I Been Pwned (Veri Sızıntısı) ───────────────────
def _hibp_kontrol(domain: str) -> dict:
    """
    Have I Been Pwned API ile domain bazlı veri sızıntısı kontrolü.
    Ücretsiz domain arama endpointi.
    """
    sonuc = {
        "found": False,
        "count": 0,
        "items": [],
        "search_url": f"https://haveibeenpwned.com/DomainSearch/{quote(domain)}",
    }

    try:
        # HIBP v3 API — ücretsiz breach arama (domain bazlı değil, breach veritabanı)
        # Alternatif: breachdirectory API veya doğrudan HIBP breach listesinden scraping
        api_url = f"https://haveibeenpwned.com/api/v3/breaches"
        hibp_headers = {
            **HEADERS,
            "Accept": "application/json",
        }

        yanit = requests.get(api_url, headers=hibp_headers, timeout=TIMEOUT)

        if yanit.status_code == 200:
            breaches = yanit.json()
            domain_lower = domain.lower()
            vendor = _domain_to_vendor(domain)

            eslesen_breachler = []
            for breach in breaches:
                breach_domain = breach.get("Domain", "").lower()
                breach_name = breach.get("Name", "").lower()

                # Domain veya firma adı eşleşmesi
                if (domain_lower == breach_domain or
                    vendor in breach_domain or
                    vendor in breach_name or
                    breach_domain.endswith(f".{domain_lower}")):

                    eslesen_breachler.append({
                        "name": breach.get("Name", ""),
                        "title": breach.get("Title", breach.get("Name", "")),
                        "date": breach.get("BreachDate", ""),
                        "pwn_count": breach.get("PwnCount", 0),
                        "data_classes": breach.get("DataClasses", [])[:5],
                        "description": _html_temizle(breach.get("Description", ""))[:150],
                        "is_verified": breach.get("IsVerified", False),
                    })

            if eslesen_breachler:
                sonuc["found"] = True
                sonuc["count"] = len(eslesen_breachler)
                sonuc["items"] = eslesen_breachler[:3]  # En fazla 3 sızıntı göster
                logger.warning(f"HIBP: {domain} → {len(eslesen_breachler)} sızıntı bulundu!")
            else:
                logger.info(f"HIBP: {domain} → sızıntı yok")
        else:
            logger.info(f"HIBP API HTTP {yanit.status_code}")

    except requests.Timeout:
        logger.warning(f"HIBP API timeout: {domain}")
    except requests.ConnectionError:
        logger.warning(f"HIBP API bağlantı hatası: {domain}")
    except Exception as e:
        logger.error(f"HIBP kontrol hatası ({domain}): {e}")

    return sonuc


# ── HackerOne Hacktivity Kontrolü ────────────────────────
def _hackerone_kontrol(vendor: str) -> dict:
    """
    HackerOne Hacktivity üzerinden açıklanmış güvenlik raporlarını arar.
    Ücretsiz, API key gerektirmez.
    """
    sonuc = {
        "found": False,
        "count": 0,
        "items": [],
        "search_url": f"https://hackerone.com/{quote(vendor)}",
    }

    try:
        # HackerOne GraphQL hacktivity endpoint
        hacktivity_url = "https://hackerone.com/graphql"
        query = {
            "operationName": "HacktivityPageQuery",
            "variables": {
                "queryString": vendor,
                "size": 5,
                "from": 0,
                "sort": {"field": "popular", "direction": "DESC"},
            },
            "query": """query HacktivityPageQuery($queryString: String, $size: Int, $from: Int, $sort: SortInput) {
                hacktivity_items(query_string: $queryString, size: $size, from: $from, sort: $sort) {
                    total_count
                    nodes {
                        ... on HacktivityItemInterface {
                            id
                            reporter { username }
                            severity_rating
                            disclosed_at
                            report {
                                title
                                url
                                substate
                            }
                            team {
                                name
                                handle
                            }
                        }
                    }
                }
            }"""
        }

        h1_headers = {
            **HEADERS,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        yanit = requests.post(
            hacktivity_url,
            json=query,
            headers=h1_headers,
            timeout=TIMEOUT
        )

        if yanit.status_code == 200:
            data = yanit.json()
            hacktivity = data.get("data", {}).get("hacktivity_items", {})
            nodes = hacktivity.get("nodes", [])
            total = hacktivity.get("total_count", 0)

            if nodes:
                sonuc["found"] = True
                sonuc["count"] = total

                for node in nodes[:5]:
                    report = node.get("report", {}) or {}
                    team = node.get("team", {}) or {}

                    sonuc["items"].append({
                        "title": report.get("title", "Başlıksız Rapor"),
                        "severity": node.get("severity_rating", "unknown"),
                        "team": team.get("name", ""),
                        "url": report.get("url", f"https://hackerone.com/{team.get('handle', vendor)}"),
                        "date": node.get("disclosed_at", ""),
                    })

                logger.info(f"HackerOne: {vendor} → {total} rapor")
            else:
                logger.info(f"HackerOne: {vendor} → rapor yok")
        else:
            logger.info(f"HackerOne API HTTP {yanit.status_code}")

    except requests.Timeout:
        logger.warning(f"HackerOne timeout: {vendor}")
    except requests.ConnectionError:
        logger.warning(f"HackerOne bağlantı hatası: {vendor}")
    except Exception as e:
        logger.error(f"HackerOne kontrol hatası ({vendor}): {e}")

    return sonuc


# ── Güvenlik Haberleri / Dava Araması ────────────────────
def _guvenlik_haberleri_kontrol(domain: str, vendor: str) -> dict:
    """
    Google üzerinden güvenlik haberleri, davalar ve skandalları arar.
    Türkçe ve İngilizce anahtar kelimelerle arama yapar.
    """
    sonuc = {
        "found": False,
        "count": 0,
        "items": [],
        "search_url": "",
    }

    # Türkçe arama
    tr_arama = f"{vendor} veri sızıntısı OR hack OR dava OR güvenlik açığı OR siber saldırı"
    en_arama = f"{vendor} data breach OR hacked OR lawsuit OR vulnerability OR CVE"

    sonuc["search_url"] = f"https://www.google.com/search?q={quote_plus(tr_arama)}&tbm=nws"

    try:
        # Google arama sonuçlarını scrape et (Türkçe)
        arama_url = f"https://www.google.com/search?q={quote_plus(tr_arama)}&num=8"
        google_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "tr-TR,tr;q=0.9",
        }

        yanit = requests.get(arama_url, headers=google_headers, timeout=TIMEOUT)

        if yanit.status_code == 200:
            soup = BeautifulSoup(yanit.text, "lxml")

            # Google arama sonuç elementlerini bul
            arama_sonuclari = soup.select("div.g, div[data-sokoban-container]")

            bulunan_haberler = []
            for el in arama_sonuclari[:8]:
                baslik_el = el.select_one("h3")
                link_el = el.select_one("a[href]")
                snippet_el = el.select_one("div.VwiC3b, span.aCOpRe, div[data-sncf]")

                if baslik_el and link_el:
                    baslik = baslik_el.get_text(strip=True)
                    href = link_el.get("href", "")
                    snippet = snippet_el.get_text(strip=True) if snippet_el else ""

                    # İlgili mi kontrol et (güvenlik/dava/skandal kelimeleri)
                    birlesik_metin = (baslik + " " + snippet).lower()
                    ilgili = False

                    for kelime in OLAY_KELIMELERI_TR + OLAY_KELIMELERI_EN:
                        if kelime.lower() in birlesik_metin:
                            ilgili = True
                            break

                    if ilgili and href and not href.startswith("/search"):
                        # Google redirect URL'yi temizle
                        if href.startswith("/url?q="):
                            href = href.split("/url?q=")[1].split("&")[0]

                        bulunan_haberler.append({
                            "title": baslik[:100],
                            "url": href,
                            "snippet": snippet[:120] if snippet else "",
                        })

            if bulunan_haberler:
                sonuc["found"] = True
                sonuc["count"] = len(bulunan_haberler)
                sonuc["items"] = bulunan_haberler[:4]
                logger.info(f"Güvenlik haberleri: {vendor} → {len(bulunan_haberler)} haber")
            else:
                logger.info(f"Güvenlik haberleri: {vendor} → ilgili haber yok")
        else:
            logger.info(f"Google arama HTTP {yanit.status_code}")

    except requests.Timeout:
        logger.warning(f"Google arama timeout: {vendor}")
    except requests.ConnectionError:
        logger.warning(f"Google arama bağlantı hatası: {vendor}")
    except Exception as e:
        logger.error(f"Güvenlik haberleri kontrol hatası ({vendor}): {e}")

    return sonuc


# ── Yardımcı Fonksiyonlar ────────────────────────────────
def _html_temizle(html_metin: str) -> str:
    """Basit HTML tag'lerini temizler."""
    if not html_metin:
        return ""
    temiz = re.sub(r'<[^>]+>', '', html_metin)
    temiz = re.sub(r'\s+', ' ', temiz).strip()
    return temiz


# ── Ana Kontrol Fonksiyonu ───────────────────────────────
def guvenlik_gecmisi_kontrol(domain: str) -> dict:
    """
    Domain için kapsamlı güvenlik geçmişi analizi yapar.
    CVE, veri sızıntısı, HackerOne ve güvenlik haberlerini araştırır.
    """
    vendor = _domain_to_vendor(domain)

    sonuc = {
        "cve_found": False,
        "cve_count": 0,
        "cve_list": [],
        "breach_found": False,
        "breach_count": 0,
        "breaches": [],
        "hackerone_found": False,
        "hackerone_count": 0,
        "hackerone_reports": [],
        "news_found": False,
        "news_count": 0,
        "news_items": [],
        "search_urls": {},
        "suspicious": False,
        "score": 0,
        "detail": "",
    }

    logger.info(f"Checking security history for {domain} (vendor: {vendor})")

    # ── 1. CVE Kontrolü ──────────────────────────────────
    cve_res = _cve_kontrol(vendor)
    sonuc["cve_found"] = cve_res["found"]
    sonuc["cve_count"] = cve_res["count"]
    sonuc["cve_list"] = cve_res["items"]
    sonuc["search_urls"]["cve"] = cve_res["search_url"]

    # ── 2. Veri Sızıntısı Kontrolü ───────────────────────
    hibp_res = _hibp_kontrol(domain)
    sonuc["breach_found"] = hibp_res["found"]
    sonuc["breach_count"] = hibp_res["count"]
    sonuc["breaches"] = hibp_res["items"]
    sonuc["search_urls"]["hibp"] = hibp_res["search_url"]

    # ── 3. HackerOne Kontrolü ────────────────────────────
    h1_res = _hackerone_kontrol(vendor)
    sonuc["hackerone_found"] = h1_res["found"]
    sonuc["hackerone_count"] = h1_res["count"]
    sonuc["hackerone_reports"] = h1_res["items"]
    sonuc["search_urls"]["hackerone"] = h1_res["search_url"]

    # ── 4. Güvenlik Haberleri / Dava Kontrolü ────────────
    news_res = _guvenlik_haberleri_kontrol(domain, vendor)
    sonuc["news_found"] = news_res["found"]
    sonuc["news_count"] = news_res["count"]
    sonuc["news_items"] = news_res["items"]
    sonuc["search_urls"]["news"] = news_res["search_url"]

    # ── Skor Hesaplama ───────────────────────────────────
    toplam_skor = 0
    detay_parcalari = []

    # CVE skoru
    if sonuc["cve_found"]:
        kritik_var = any(
            c.get("severity") == "CRITICAL" for c in sonuc["cve_list"]
        )
        if kritik_var:
            toplam_skor += 5
            detay_parcalari.append(f"{sonuc['cve_count']} CVE kaydı (KRİTİK seviye mevcut)")
        else:
            toplam_skor += 3
            detay_parcalari.append(f"{sonuc['cve_count']} CVE kaydı bulundu")

    # Veri sızıntısı skoru
    if sonuc["breach_found"]:
        toplam_skor += 5
        toplam_etkilenen = sum(b.get("pwn_count", 0) for b in sonuc["breaches"])
        if toplam_etkilenen > 0:
            etkilenen_str = f"{toplam_etkilenen:,}".replace(",", ".")
            detay_parcalari.append(f"{sonuc['breach_count']} veri sızıntısı ({etkilenen_str} kullanıcı etkilendi)")
        else:
            detay_parcalari.append(f"{sonuc['breach_count']} veri sızıntısı tespit edildi")

    # HackerOne skoru
    if sonuc["hackerone_found"]:
        toplam_skor += 2
        detay_parcalari.append(f"HackerOne'da {sonuc['hackerone_count']} güvenlik raporu")

    # Haber/dava skoru
    if sonuc["news_found"]:
        toplam_skor += 3
        detay_parcalari.append(f"{sonuc['news_count']} güvenlik haberi/dava bulundu")

    # Toplam skor (max 15)
    sonuc["score"] = min(toplam_skor, 15)
    sonuc["suspicious"] = toplam_skor > 0

    # Detay metni oluştur
    if detay_parcalari:
        sonuc["detail"] = " | ".join(detay_parcalari)
    else:
        sonuc["detail"] = f"'{vendor}' için güvenlik geçmişi temiz görünüyor"

    logger.info(f"Security history check completed for {domain}. Score: {sonuc['score']}/15")

    return sonuc
