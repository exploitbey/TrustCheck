
import ssl
import socket
from datetime import datetime, timezone
import logging

logger = logging.getLogger("trustcheck.ssl_check")


BAGLANTI_TIMEOUT = 5


def ssl_sertifika_kontrol(domain: str) -> dict:
    """
    Domainin SSL sertifikasını kontrol eder.
    """
    sonuc = {
        "valid": False,
        "issuer": None,
        "expiry_date": None,
        "days_until_expiry": None,
        "suspicious": True,
        "score": 0,
        "detail": ""
    }

    try:
        # SSL bağlam oluştur
        baglam = ssl.create_default_context()
        
        with socket.create_connection((domain, 443), timeout=BAGLANTI_TIMEOUT) as soket:
            with baglam.wrap_socket(soket, server_hostname=domain) as ssl_soket:
                sertifika = ssl_soket.getpeercert()

                if not sertifika:
                    sonuc["detail"] = "SSL sertifikası alınamadı"
                    sonuc["score"] = 15
                    return sonuc

                # Sertifika veren kuruluş
                issuer_bilgi = dict(x[0] for x in sertifika.get("issuer", []))
                sonuc["issuer"] = issuer_bilgi.get("organizationName", "Bilinmiyor")

                # Sertifika son kullanma tarihi
                bitis_str = sertifika.get("notAfter", "")
                if bitis_str:
                    bitis_tarihi = datetime.strptime(bitis_str, "%b %d %H:%M:%S %Y %Z")
                    sonuc["expiry_date"] = bitis_tarihi.strftime("%Y-%m-%d")
                    
                    kalan_gun = (bitis_tarihi - datetime.utcnow()).days
                    sonuc["days_until_expiry"] = kalan_gun

                    if kalan_gun < 0:
                        # Süresi dolmuş
                        sonuc["detail"] = f"SSL sertifikası {abs(kalan_gun)} gün önce süresi doldu!"
                        sonuc["score"] = 18
                        sonuc["suspicious"] = True
                        sonuc["valid"] = False
                    elif kalan_gun < 14:
                        # Süresi dolmak üzere
                        sonuc["detail"] = f"SSL sertifikası {kalan_gun} gün içinde dolacak"
                        sonuc["score"] = 8
                        sonuc["suspicious"] = True
                        sonuc["valid"] = True
                    else:
                        sonuc["detail"] = f"Geçerli SSL sertifikası ({sonuc['issuer']})"
                        sonuc["score"] = 0
                        sonuc["suspicious"] = False
                        sonuc["valid"] = True
                else:
                    sonuc["detail"] = "Sertifika son kullanma tarihi okunamadı"
                    sonuc["score"] = 10
                    sonuc["suspicious"] = True

        logger.info(f"{domain} - SSL: {'Geçerli' if sonuc['valid'] else 'Geçersiz'}, Puan: {sonuc['score']}")

    except ssl.SSLCertVerificationError as e:
        sonuc["detail"] = f"SSL sertifikası doğrulanamadı: {str(e)[:100]}"
        sonuc["score"] = 18
        sonuc["suspicious"] = True
        logger.warning(f"{domain} SSL doğrulama hatası: {e}")

    except ssl.SSLError as e:
        sonuc["detail"] = f"SSL bağlantı hatası: {str(e)[:100]}"
        sonuc["score"] = 15
        sonuc["suspicious"] = True
        logger.warning(f"{domain} SSL hatası: {e}")

    except socket.timeout:
        sonuc["detail"] = "SSL bağlantısı zaman aşımına uğradı"
        sonuc["score"] = 10
        sonuc["suspicious"] = True
        logger.warning(f"{domain} SSL timeout")

    except ConnectionRefusedError:
        sonuc["detail"] = "HTTPS bağlantısı reddedildi (443 portu kapalı)"
        sonuc["score"] = 15
        sonuc["suspicious"] = True
        logger.warning(f"{domain} bağlantı reddedildi")

    except socket.gaierror:
        sonuc["detail"] = "Domain çözümlenemedi (DNS hatası)"
        sonuc["score"] = 12
        sonuc["suspicious"] = True
        logger.warning(f"{domain} DNS çözümlenemedi")

    except Exception as e:
        sonuc["detail"] = f"SSL kontrolü sırasında hata: {str(e)[:100]}"
        sonuc["score"] = 8
        sonuc["suspicious"] = True
        logger.error(f"{domain} SSL genel hata: {e}")

    return sonuc
