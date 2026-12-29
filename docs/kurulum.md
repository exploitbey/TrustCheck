# kurulum

TrustCheck iki parçadan oluşuyor: `backend/` altındaki FastAPI servisi ve `extension/` altındaki Chrome eklentisi. Eklenti tüm kontrolleri backend'e sorduğu için önce servisin ayakta olması gerekiyor.

## gerekenler

- Python 3.10 veya üstü (Dockerfile `python:3.11-slim` kullanıyor)
- Chrome ya da Chromium tabanlı bir tarayıcı
- Docker kullanacaksanız Docker ve Compose (opsiyonel)

## backend'i elle çalıştırma

```bash
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Linux veya macOS'ta sanal ortamı `source venv/bin/activate` ile açın.

Ardından `.env` dosyasını oluşturun:

```bash
copy .env.example .env
```

Linux veya macOS'ta `cp .env.example .env`. `config.py` bu dosyayı `backend/.env` yolundan okuyor. Tanımlı değişkenler:

| Değişken | Varsayılan | Ne işe yarar |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | boş | VirusTotal v3 domain sorgusu. Boşsa kontrol atlanır. |
| `GOOGLE_SAFEBROWSING_API_KEY` | boş | Safe Browsing `threatMatches:find` sorgusu. Boşsa atlanır. |
| `PORT` | `8000` | Uvicorn'un dinleyeceği port. |
| `CORS_ORIGINS` | `*` | Virgülle ayrılmış izinli origin listesi. |
| `CACHE_TTL` | `3600` | Cache kaydının ömrü, saniye. |
| `CACHE_MAX_SIZE` | `500` | Cache'te tutulacak maksimum domain sayısı. |
| `RATE_LIMIT` | `30` | IP başına dakikalık `/check` isteği. |

API anahtarları zorunlu değil. Anahtar yoksa ilgili kontrol 0 puan ve "atlandı" notuyla döner, diğer kontroller çalışmaya devam eder. Anahtarların yüklenip yüklenmediğini `GET /` yanıtındaki `api_keys` alanından görebilirsiniz.

Sunucuyu başlatmak için:

```bash
python main.py
```

`main.py` uygulamayı `0.0.0.0` adresinde, `PORT` değeriyle ve reload açık şekilde çalıştırır. Çalışma dizinine `trustcheck.log` dosyası yazılır. Adresler:

- API: `http://127.0.0.1:8000`
- Swagger: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

## çalışıyor mu diye bakmak

```bash
curl http://127.0.0.1:8000/health
curl "http://127.0.0.1:8000/check?domain=example.com"
```

PowerShell'de `curl` bir alias olduğu için `curl.exe` yazın ya da `Invoke-RestMethod` kullanın. `/health` `{"status":"ok",...}` döner. `/check` ilk istekte 11 checker'ı paralel çalıştırır, dış servislere göre birkaç saniye sürebilir. Aynı domainin ikinci isteği cache'ten gelir ve `meta.cached` `true` olur.

## docker ile çalıştırma

Compose dosyası `backend/.env` dosyasını `env_file` olarak bekliyor, önce onu oluşturun:

```bash
copy backend\.env.example backend\.env
docker compose up -d
```

Konteyner içinde de `python main.py` çalışır, `8000` portu host'a map edilir. Loglar için `docker compose logs -f backend`.

## eklentiyi yükleme

1. `chrome://extensions` adresini açın.
2. Sağ üstten Geliştirici modu'nu açın.
3. Paketlenmemiş öğe yükle'ye basıp projedeki `extension` klasörünü seçin.

Eklenti backend adresi olarak `http://localhost:8000` kullanıyor: `background.js` içinde `BACKEND_URL`, `popup.js` içinde `CONFIG.BACKEND_URL`. Sunucuyu başka bir portta açtıysanız bu iki değeri ve gerekirse `manifest.json` içindeki `host_permissions` satırını güncelleyin.
