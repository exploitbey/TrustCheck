# 🇹🇷 TrustCheck - Yerli & Bağımsız Siber Güvenlik Kalkanı

Her gün binlerce vatandaşımız sahte e-ticaret siteleri, kopyalanmış banka arayüzleri ve sosyal medyada dönen oltalama (phishing) tuzakları yüzünden mağdur ediliyor. Yabancı antivirüs yazılımları veya tarayıcı filtreleri ise Türkiye'ye özel açılan yerel dolandırıcılık domainlerini çoğu zaman günler sonra fark ediyor; iş işten geçmiş oluyor.

Biz de **TurkHackTeam** bünyesinde bu gidişata kayıtsız kalmamak adına kollarımızı sıvadık. Hem devletimizin resmi tehdit istihbaratını (USOM, BTK) hem de sahadan anlık kullanıcı geri bildirimlerini (Şikayetvar, Ekşi Sözlük) harmanlayan, milisaniyeler içinde karar veren bağımsız bir tarayıcı güvenlik kalkanı geliştirdik.

---

## 🔍 TrustCheck Arka Planda Neler Yapıyor?

Bir web sayfasına girdiğiniz an sistem tarayıcınızı yormadan ve gizliliğinizi ihlal etmeden eşzamanlı (paralel) olarak şu sorguları koşturur:

* **USOM & BTK Karaliste Taraması:** Alan adının Ulusal Siber Olaylara Müdahale Merkezi veya BTK tarafından engellenip engellenmediği kontrol edilir.
* **Marka Taklidi & Oltalama (Typosquatting):** Dolandırıcıların sıkça başvurduğu harf hileleri (`garantı-giris.com`, `trendyol-kampanya.net` vb.) Levenshtein algoritması ve bilinen marka veri tabanıyla anında yakalanır.
* **Şikayetvar & Ekşi Sözlük İstihbaratı:** Site henüz resmi listelere düşmemiş taze bir sahte platform olsa bile, mağdurların açtığı güncel şikayetler ve başlıklar taranarak risk faktörü çıkarılır.
* **Domain Yaşı & SSL Güvenliği:** Birkaç günlük yeni doğmuş domainler şüpheli kategorisine alınır; SSL sertifikasının geçerliliği ve yayıncısı teyit edilir.
* **Global Güvenlik Ağları (VirusTotal & Google Safe Browsing):** 70'in üzerinde global antivirüs motorunun verisiyle yerel analiz taçlandırılır.
* **Skorlama & İhbar Sistemi:** Toplanan tüm istihbarat puanlanarak kullanıcıya net bir risk skoru (Güvenli / Şüpheli / Tehlikeli) ve gerekçeleri sunulur.

---

## 🛠️ Kurulum ve Çalıştırma

TrustCheck iki parçadan oluşur: Arka plandaki istihbarat sunucusu (**Python / FastAPI**) ve tarayıcınıza takılan hafif arayüz (**Chrome Eklentisi**).

### 1. Yöntem: Standart Kurulum (Manuel)

#### A) Backend Sunucusunu Başlatma
Bilgisayarınızda Python 3.10 veya üzeri kurulu olduğundan emin olun.

```bash
# Proje dizinine ve ardından backend klasörüne geçelim
cd TrustCheck/backend

# Temiz bir çalışma ortamı için sanal ortam oluşturalım
python -m venv venv

# Sanal ortamı aktif edelim (Windows için):
venv\Scripts\activate
# (Linux veya macOS için: source venv/bin/activate)

# Gerekli bağımlılıkları kuralım:
pip install -r requirements.txt

# Ayar dosyasını hazırlayalım:
# .env.example dosyasının bir kopyasını .env adıyla oluşturun.
# (VirusTotal ve Google SafeBrowsing API anahtarlarınızı buraya ekleyebilirsiniz, anahtarınız yoksa da temel kontroller sorunsuz çalışır.)

# Sunucuyu başlatalım:
python main.py
```
Sunucu başladığında `http://127.0.0.1:8000` üzerinden dinlemeye başlayacaktır.

---

#### B) Chrome Eklentisini Tarayıcıya Tanıtma
1. Google Chrome veya Chromium tabanlı tarayıcınızda adres çubuğuna `chrome://extensions/` yazın ve Enter'a basın.
2. Sağ üstteki **Geliştirici modu (Developer mode)** anahtarını açık konuma getirin.
3. Sol üst köşede beliren **Paketlenmemiş öğe yükle (Load unpacked)** butonuna tıklayın.
4. Proje içindeki `extension` klasörünü seçin.
5. TrustCheck kalkan ikonu tarayıcınızın eklentiler çubuğuna yerleşecektir.

---

### 2. Yöntem: Docker ile Tek Komutla Çalıştırma

Eğer sisteminizde Docker kuruluysa sunucuyu tek hamlede kaldırabilirsiniz:

```bash
# Proje ana dizinindeyken:
docker compose up -d
```
Backend ayağa kalktıktan sonra yine yukarıdaki gibi eklentiyi tarayıcınıza tanıtmanız yeterlidir.

---

## 📁 Proje Dizin Yapısı

```text
TrustCheck/
├── backend/                # Python / FastAPI tabanlı analiz motoru
│   ├── checkers/           # USOM, BTK, Şikayetvar, Ekşi, SSL, Yaş sorgulayıcıları
│   ├── data/               # Yerel engelli domain listeleri ve marka verileri
│   ├── config.py           # Ortam ve servis ayarları
│   ├── main.py             # FastAPI giriş noktası ve API uçları
│   ├── scorer.py           # Risk puanlama algoritması
│   └── requirements.txt    # Python kütüphane gereksinimleri
├── extension/              # Chrome eklentisi (Manifest V3)
│   ├── icons/              # Durum ikonları (Güvenli/Şüpheli/Tehlikeli)
│   ├── popup.html / .js    # Kullanıcı arayüzü ve kart tasarımları
│   └── background.js       # Sayfa değişimlerini dinleyen servis işçisi
├── docker-compose.yml      # Konteyner dağıtım konfigürasyonu
└── README.md
```

---

## 🤝 Katkıda Bulunma & Geliştirme

Bu proje milli siber bilinci artırmak ve insanımızın dijital dünyada daha güvenli adımlar atmasını sağlamak amacıyla geliştirilmektedir. Yeni istihbarat modülleri eklemek, arayüzü geliştirmek veya tespit algoritmalarını güçlendirmek isteyen tüm yol arkadaşlarımızın katkılarına (Pull Request / Issue) açığız.

---

**TurkHackTeam Siber Savunma & Ar-Ge**  
*Vatan siber alanda da sahipsiz değildir.*
-ExploitBey