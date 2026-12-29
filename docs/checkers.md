# checker modülleri

`backend/checkers/` altındaki her modül tek bir kontrolü yapar ve şu sözlüğü döner:

```python
{"score": 0, "suspicious": False, "detail": "", ...}
```

`main.py` içindeki `domain_analiz_yap` bu modülleri `asyncio.gather` ile paralel çağırır, her birini `asyncio.to_thread` üzerinde `_run_checker_safe` ile sarar. Bir checker exception atarsa `{"score": 0, "suspicious": False, "error": True, "detail": "Kontrol sırasında hata oluştu"}` döner ve `meta.errors` sayacı bir artar. Modül kendi içinde hatayı yakalayıp `detail` yazdıysa `meta.errors` artmaz, sadece puan ve açıklama döner.

Aşağıdaki tablo `main.py` akışına bağlı 11 kontrolü gösterir. `checkers/` altında duran ama `domain_analiz_yap` içinde çağrılmayan modüller yanıta girmez.

| Kontrol | Fonksiyon | Dış kaynak | Maks puan |
| --- | --- | --- | --- |
| `domain_age` | `domain_yasi_kontrol` | WHOIS | 20 |
| `ssl` | `ssl_sertifika_kontrol` | domain:443 | 18 |
| `blacklist` | `kara_liste_kontrol` | URLhaus, PhishTank | 30 |
| `similarity` | `benzerlik_kontrol` | yerel marka listesi | 25 |
| `btk` | `btk_engel_kontrol` | `data/btk_blocked.json` | 10 |
| `sikayetvar` | `sikayetvar_kontrol` | sikayetvar.com | 15 |
| `virustotal` | `virustotal_kontrol` | VirusTotal v3 | 15 |
| `safebrowsing` | `safebrowsing_kontrol` | Safe Browsing v4 | 5 |
| `eksisozluk` | `eksisozluk_kontrol` | eksisozluk.com | 8 |
| `usom` | `usom_kontrol` | siberguvenlik.gov.tr | 30 |
| `breach_intel` | `guvenlik_gecmisi_kontrol` | CVE, HIBP, HackerOne, Google | 15 |

Maks puanlar `scorer.py` içindeki `KONTROL_AGIRLIKLARI` ile aynı. Toplam 100'de kırpılır.

## domain_age

`whois.whois(domain)` ile kayıt tarihini alır, tarih liste veya string gelirse ilkini/parse edilmiş halini kullanır. Yaş `datetime.now(timezone.utc)` üzerinden gün olarak hesaplanır.

- 30 günden yeni: 20 puan, şüpheli
- 30 - 179 gün: 12 puan, şüpheli
- 180 - 364 gün: 5 puan, şüpheli değil
- 365 gün ve üstü: 0 puan
- Kayıt tarihi yok veya ayrıştırılamadı: 10 puan, şüpheli
- WHOIS exception: 8 puan, şüpheli

Registrar bilgisi de sonuca eklenir, yoksa `Bilinmiyor` yazılır.

## ssl

`ssl.create_default_context()` ile 443 portuna 5 saniye timeout'lu bağlanır, sertifika yayıncısı ve bitiş tarihi okunur.

- Geçerli sertifika: 0 puan
- 14 günden az kaldı: 8 puan
- Süresi dolmuş: 18 puan
- Sertifika doğrulanamadı: 18 puan
- SSL bağlantı hatası veya 443 kapalı: 15 puan
- Sertifika alınamadı: 15 puan
- DNS hatası: 12 puan
- Zaman aşımı veya bitiş tarihi okunamadı: 10 puan
- Diğer hatalar: 8 puan

## blacklist

İki kaynağa bakar, herhangi birinde kayıt varsa 30 puan verir ve `sources` alanına kaynağı yazar.

- URLhaus: `https://urlhaus-api.abuse.ch/v1/host/` adresine `host` parametresiyle POST atar, `urls_count` sıfırdan büyükse listelidir.
- PhishTank: `https://checkurl.phishtank.com/checkurl/` adresine `url=http://<domain>` ve `format=json` gönderir, `results.in_database` true ise listelidir.

İki kaynak da temiz dönerse puan 0'dır. Kaynağa ulaşılamazsa `detail` "Sorgulanamadı" olur.

## similarity

`BILINEN_MARKALAR` sözlüğündeki Türk ve global markalarla karşılaştırır. Domain önce TLD ve `www`, `m`, `mobile`, `app`, `web` gibi alt alanlardan temizlenir, leet speak karakterleri (`0` -> `o`, `1` -> `i`, `@` -> `a` vb.) düzeltilir.

- Resmi marka domainiyle tam eşleşme: 0 puan, erken döner
- Levenshtein benzerliği yüzde 90 ve üstü: 25 puan
- Yüzde 75 ve üstü: 15 puan
- Sadece phishing kalıbı (`giris`, `login`, `hediye`, `kampanya`, `sifre`, `bonus` vb.): 10 puan
- Phishing kalıbı ayrıca varsa mevcut puana 8 eklenir, toplam 25'i geçmez

Marka adı domain içinde geçiyorsa benzerlik en az 85, tireyle ayrılmış parça markaya 2 harf mesafedeyse en az 90 kabul edilir. Yüzde 70 üzeri eşleşmeler `matches` listesinde döner.

## btk

`backend/data/btk_blocked.json` içindeki `blocked_domains` listesini ilk çağrıda yükler ve `_btk_listesi_cache` değişkeninde tutar. JSON'daki `domain` ve `reason` alanları kullanılır.

Domain listedeki kayıtla aynıysa ya da alt alanıysa (`sub.engelli.com` gibi) 10 puan ve `blocked: true` döner. `search_url` her zaman Google üzerinden `site:btk.gov.tr` aramasıdır. Listeyi diskten yeniden okumak için `btk_listesi_guncelle()` çağrılır. Dosya yoksa ya da boşsa kontrol 0 puanla geçer.

## sikayetvar

Domainden firma adını çıkarır (`trendyol.com` -> `trendyol`), `https://www.sikayetvar.com/arama?query=<firma>` sayfasını çeker, firma kartından profil linkini bulur ve profil sayfasından şikayet sayısı ile son başlıkları alır.

- Başlıklarda kritik kelime (`dolandırıcı`, `sahte`, `mağdur`, `phishing`, `oltalama` vb.): 15 puan
- 1000'den fazla şikayet: 8 puan
- 100'den fazla şikayet: 5 puan
- 1 ve üzeri şikayet: 2 puan, şüpheli değil
- Kayıtlı firma, şikayet yok: 0 puan

Arama sonucunda kart bulunamazsa `https://www.sikayetvar.com/<firma>` adresi doğrudan denenir, sayfa 200 döner ve içinde "şikayet" geçerse 2 puanla kayıt bulundu sayılır.

## virustotal

`VIRUSTOTAL_API_KEY` boşsa atlanır (0 puan, "API anahtarı yapılandırılmamış"). Anahtar varsa `https://www.virustotal.com/api/v3/domains/<domain>` adresine `x-apikey` başlığıyla GET atar.

`last_analysis_stats` içindeki `malicious + suspicious` toplamına göre:

- 5 ve üstü: 15 puan
- 3 veya 4: 12 puan
- 1 veya 2: 7 puan
- 0: 0 puan

Topluluk skoru `reputation` -10'un altındaysa `min(5, abs(reputation) // 10)` kadar ek puan eklenir, sonuç 15'i geçmez. 404, 429 ve 401 durumları puan eklemeden `detail` alanına yazılır. `flagged_by` listesi `last_analysis_results` içinde `malicious` veya `suspicious` kategorisindeki motorları içerir.

## safebrowsing

`GOOGLE_SAFEBROWSING_API_KEY` boşsa atlanır. `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=<anahtar>` adresine POST atar. Tehdit türleri `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`; platform `ANY_PLATFORM`; girişler `http://<domain>/` ve `https://<domain>/`.

`matches` boş değilse 5 puan verir, türleri `threats_found` alanına yazar. 400, 403 ve diğer HTTP hataları puan eklemeden `detail` döner.

## eksisozluk

`https://eksisozluk.com/basliklar/ara?...Keywords=<firma>` adresini çeker, ilk 8 başlık bağlantısını toplar. Başlıklardan biri kritik kelime içeriyorsa 8 puan ve `negative_found: true` döner. Başlık varsa ama olumsuz içerik yoksa puan 0'dır. Arama linki her zaman `search_url` alanında döner.

## usom

`https://siberguvenlik.gov.tr/api/address/index?q=<domain>` adresine GET atar. Yanıt JSON'unda `models` listesi doluysa ve `totalCount` sıfırdan büyükse 30 puan verir, `type` alanlarından tehdit türlerini çıkarır. JSON okunamazsa `detail` "USOM API veri formatı değişti" olur. `search_url` `https://www.usom.gov.tr/adres?q=<domain>` şeklindedir.

## breach_intel

Domainden çıkarılan firma adıyla dört ayrı kaynağa bakar ve puanları toplar, toplam 15'te kırpılır.

- CVE: `https://cve.circl.lu/api/search/<vendor>`, ilk 5 kayıtta `severity` `CRITICAL` varsa 5, yoksa 3 puan
- Veri sızıntısı: `https://haveibeenpwned.com/api/v3/breaches` listesinde domain, firma adı veya breach adı eşleşirse 5 puan
- HackerOne: `https://hackerone.com/graphql` üzerinden hacktivity araması, rapor varsa 2 puan
- Haber ve dava: Google aramasında Türkçe ve İngilizce olay kelimeleri geçen sonuç varsa 3 puan

Hiçbiri sonuç vermezse puan 0, `detail` "güvenlik geçmişi temiz görünüyor" olur.
