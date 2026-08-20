/**
 * TrustCheck - Chrome Eklentisi Popup Mantığı
 * Aktif sekmenin domainini alır, backend'e sorgular,
 * sonucu kullanıcıya gösterir. Geçmiş takibi ve sekme yönetimi.
 * 
 * ThT Ar-Ge
 */

// ── Yapılandırma ────────────────────────────────────────
const CONFIG = {
    BACKEND_URL: "http://localhost:8000",
    CHECK_ENDPOINT: "/check",
    TIMEOUT_MS: 30000,
};

// ── DOM Referansları ────────────────────────────────────
const DOM = {
    // Sekmeler
    tabAnalysis: document.getElementById("tab-analysis"),
    tabHistory: document.getElementById("tab-history"),
    analysisTabContent: document.getElementById("analysis-tab-content"),
    historyTabContent: document.getElementById("history-tab-content"),
    historyList: document.getElementById("history-list"),
    clearHistoryBtn: document.getElementById("clear-history-btn"),

    // Analiz elemanları
    loading: document.getElementById("loading"),
    loadingDomain: document.getElementById("loading-domain"),
    error: document.getElementById("error"),
    errorTitle: document.getElementById("error-title"),
    errorMessage: document.getElementById("error-message"),
    retryBtn: document.getElementById("retry-btn"),
    result: document.getElementById("result"),
    domainName: document.getElementById("domain-name"),
    verdictBadge: document.getElementById("verdict-badge"),
    verdictIcon: document.getElementById("verdict-icon"),
    verdictText: document.getElementById("verdict-text"),
    scoreValue: document.getElementById("score-value"),
    scoreFill: document.getElementById("score-fill"),
    verdictDescription: document.getElementById("verdict-description"),
    analysisTime: document.getElementById("analysis-time"),
    checkCountBadge: document.getElementById("check-count-badge"),
    detailBtn: document.getElementById("detail-btn"),
    detailPanel: document.getElementById("detail-panel"),
    detailContent: document.getElementById("detail-content"),
};

// ── Global Değişkenler ──────────────────────────────────
let mevcutDomain = null;

// ── URL'den Domain Çıkarma ──────────────────────────────
function domainCikar(url) {
    try {
        const urlObj = new URL(url);
        let hostname = urlObj.hostname;

        if (hostname.startsWith("www.")) {
            hostname = hostname.substring(4);
        }

        return hostname;
    } catch (e) {
        console.error("URL parse hatası:", e);
        return null;
    }
}

// ── Geçersiz URL Kontrolü ───────────────────────────────
function gecerliSayfaMi(url) {
    if (!url) return false;
    
    const gecersizProtocoller = [
        "chrome://",
        "chrome-extension://",
        "about:",
        "edge://",
        "brave://",
        "opera://",
        "vivaldi://",
        "moz-extension://",
        "file://",
    ];
    
    return !gecersizProtocoller.some(p => url.startsWith(p));
}

// ── Durumları Göster/Gizle ──────────────────────────────
function durumGoster(durum) {
    DOM.loading.style.display = durum === "loading" ? "flex" : "none";
    DOM.error.style.display = durum === "error" ? "flex" : "none";
    DOM.result.style.display = durum === "result" ? "block" : "none";
}

// ── Hata Göster ─────────────────────────────────────────
function hataGoster(baslik, mesaj) {
    DOM.errorTitle.textContent = baslik;
    DOM.errorMessage.textContent = mesaj;
    durumGoster("error");
}

// ── Backend'e İstek At ──────────────────────────────────
async function domainKontrolEt(domain) {
    const url = `${CONFIG.BACKEND_URL}${CONFIG.CHECK_ENDPOINT}?domain=${encodeURIComponent(domain)}`;
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), CONFIG.TIMEOUT_MS);

    try {
        const yanit = await fetch(url, {
            method: "GET",
            headers: { "Accept": "application/json" },
            signal: controller.signal,
        });

        clearTimeout(timeoutId);

        if (!yanit.ok) {
            const hataVeri = await yanit.json().catch(() => null);
            throw new Error(
                hataVeri?.detail?.error || 
                hataVeri?.detail || 
                `Sunucu hatası (${yanit.status})`
            );
        }

        return await yanit.json();

    } catch (hata) {
        clearTimeout(timeoutId);

        if (hata.name === "AbortError") {
            throw new Error("İstek zaman aşımına uğradı. Sunucu yanıt vermiyor.");
        }
        if (hata.message.includes("Failed to fetch") || hata.message.includes("NetworkError")) {
            throw new Error("Backend sunucusuna bağlanılamadı. Sunucunun http://localhost:8000 adresinde çalıştığından emin olun.");
        }
        throw hata;
    }
}

// ── Geçmişe Kaydet (Popup'tan) ─────────────────────────
function gecmiseKaydet(veri) {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["trustcheck_history"], (res) => {
            let history = res.trustcheck_history || [];
            // Aynı domaini kaldır (en üste almak için)
            history = history.filter(h => h.domain !== veri.domain);
            history.unshift({
                domain: veri.domain,
                score: veri.score,
                verdict: veri.verdict,
                timestamp: new Date().toISOString()
            });
            // Max 50 kayıt
            if (history.length > 50) history = history.slice(0, 50);
            chrome.storage.local.set({ trustcheck_history: history });
        });
    }
}

// ── Sonuçları Göster ────────────────────────────────────
function sonuclariGoster(veri) {
    DOM.domainName.textContent = veri.domain;

    const verdictSinif = {
        "GUVENLI": "guvenli",
        "SUPHELI": "supheli",
        "TEHLIKELI": "tehlikeli",
    };

    const verdictEmoji = {
        "GUVENLI": "✅",
        "SUPHELI": "⚠️",
        "TEHLIKELI": "🚫",
    };

    const verdictEtiket = {
        "GUVENLI": "GÜVENLİ",
        "SUPHELI": "ŞÜPHELİ",
        "TEHLIKELI": "TEHLİKELİ",
    };

    const sinif = verdictSinif[veri.verdict] || "supheli";
    
    DOM.verdictBadge.className = `verdict-badge fade-in fade-in-delay-1 ${sinif}`;
    DOM.verdictIcon.textContent = verdictEmoji[veri.verdict] || "❓";
    DOM.verdictText.textContent = verdictEtiket[veri.verdict] || veri.verdict;

    DOM.scoreValue.textContent = `${veri.score}/100`;
    DOM.scoreValue.style.color = `var(--${sinif === "guvenli" ? "green" : sinif === "supheli" ? "yellow" : "red"}-primary)`;
    
    setTimeout(() => {
        DOM.scoreFill.style.width = `${veri.score}%`;
        DOM.scoreFill.className = `score-fill ${sinif}`;
    }, 300);

    DOM.verdictDescription.textContent = veri.verdict_text;

    if (veri.meta && veri.meta.analysis_time) {
        const cachedText = veri.meta.cached ? " (Cache)" : "";
        DOM.analysisTime.textContent = `Analiz: ${veri.meta.analysis_time}${cachedText}`;
    }

    // Dinamik kontrol sayısı
    if (veri.checks) {
        const kontrolSayisi = Object.keys(veri.checks).length;
        const hataSayisi = veri.meta ? veri.meta.errors || 0 : 0;
        const basarili = kontrolSayisi - hataSayisi;
        DOM.checkCountBadge.textContent = `${basarili}/${kontrolSayisi} kontrol tamamlandı`;
    }

    detayKartlariniOlustur(veri.checks);
    durumGoster("result");

    // Geçmişe kaydet
    gecmiseKaydet(veri);
}

// ── Harici Link SVG İkonu ───────────────────────────────
const EXTERNAL_LINK_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>`;

// ── Detay Kartlarını Oluştur ────────────────────────────
function detayKartlariniOlustur(checks) {
    if (!checks) return;

    const kontroller = [
        { key: "domain_age", icon: "📅", name: "Domain Yaşı", veri: checks.domain_age },
        { key: "ssl", icon: "🔒", name: "SSL Sertifikası", veri: checks.ssl },
        { key: "blacklist", icon: "🚫", name: "Kara Liste", veri: checks.blacklist },
        { key: "virustotal", icon: "🦠", name: "VirusTotal", veri: checks.virustotal },
        { key: "safebrowsing", icon: "🛡️", name: "Safe Browsing", veri: checks.safebrowsing },
        { key: "similarity", icon: "🎭", name: "Marka Benzerliği", veri: checks.similarity },
        { key: "btk", icon: "🇹🇷", name: "BTK Engeli", veri: checks.btk },
        { key: "sikayetvar", icon: "📢", name: "Şikayetvar", veri: checks.sikayetvar },
        { key: "eksisozluk", icon: "📖", name: "Ekşi Sözlük", veri: checks.eksisozluk },
        { key: "usom", icon: "⚠️", name: "USOM / SGB Tehdit Listesi", veri: checks.usom },
        { key: "breach_intel", icon: "🔓", name: "Güvenlik Geçmişi & İhlaller", veri: checks.breach_intel },
    ];

    let html = "";

    kontroller.forEach((kontrol, index) => {
        const veri = kontrol.veri;
        if (!veri) return;

        const supheliMi = veri.suspicious;
        let durumSinif, durumMetin;
        let detayMetni = veri.detail || "";

        const isError = detayMetni.toLowerCase().includes("bağlanılamadı") || 
                        detayMetni.toLowerCase().includes("hata") || 
                        detayMetni.toLowerCase().includes("başarısız") || 
                        detayMetni.toLowerCase().includes("zaman aşımı");

        if (isError) {
            durumSinif = "warning";
            durumMetin = "HATA";
        } else if (kontrol.key === "blacklist" && veri.listed) {
            durumSinif = "danger";
            durumMetin = "LİSTEDE";
        } else if (kontrol.key === "btk" && veri.blocked) {
            durumSinif = "danger";
            durumMetin = "ENGELLİ";
        } else if (kontrol.key === "usom" && veri.listed) {
            durumSinif = "danger";
            durumMetin = "TEHDİT";
        } else if (supheliMi) {
            durumSinif = "warning";
            durumMetin = "DİKKAT";
        } else {
            durumSinif = "ok";
            durumMetin = "TEMİZ";
        }

        if (kontrol.key === "domain_age" && veri.days !== null && veri.days !== undefined) {
            const yil = Math.floor(veri.days / 365);
            const ay = Math.floor((veri.days % 365) / 30);
            if (yil > 0) {
                detayMetni += ` (${yil} yıl ${ay} ay)`;
            }
            if (veri.registrar && veri.registrar !== "Bilinmiyor") {
                detayMetni += ` | Kaydedici: ${veri.registrar}`;
            }
        }

        if (kontrol.key === "ssl" && veri.issuer) {
            if (!detayMetni.includes(veri.issuer)) {
                detayMetni += ` | Sağlayıcı: ${veri.issuer}`;
            }
        }

        if (kontrol.key === "similarity" && veri.similar_to) {
            detayMetni += ` (Benzerlik: %${veri.similarity_score})`;
        }

        // Ekstra içerik (linkler, şikayetler vb.)
        const ekstraIcerik = ekstraIcerikOlustur(kontrol.key, veri);

        html += `
            <div class="check-card fade-in fade-in-delay-${Math.min(index + 1, 6)}">
                <div class="check-header">
                    <div class="check-left">
                        <span class="check-icon">${kontrol.icon}</span>
                        <span class="check-name">${kontrol.name}</span>
                    </div>
                    <span class="check-status ${durumSinif}">
                        <span>${durumSinif === "ok" ? "●" : durumSinif === "warning" ? "▲" : "✕"}</span>
                        ${durumMetin}
                    </span>
                </div>
                <div class="check-detail">${detayMetni}</div>
                ${ekstraIcerik}
            </div>
        `;
    });

    DOM.detailContent.innerHTML = html;
}

// ── Birleşik Ekstra İçerik Oluşturucu ───────────────────
function ekstraIcerikOlustur(key, veri) {
    switch (key) {
        case "sikayetvar": return sikayetvarEkstrasi(veri);
        case "virustotal": return virustotalEkstrasi(veri);
        case "eksisozluk": return eksisozlukEkstrasi(veri);
        case "usom": return usomEkstrasi(veri);
        case "btk": return btkEkstrasi(veri);
        case "breach_intel": return breachIntelEkstrasi(veri);
        default: return "";
    }
}

// ── Şikayetvar Ekstra Kartı ─────────────────────────────
function sikayetvarEkstrasi(veri) {
    let html = "";
    
    if (veri.found && veri.sikayet_sayisi > 0) {
        html += `<div class="check-extra-info">
            📊 Toplam şikayet: <strong>${veri.sikayet_sayisi}</strong>
        </div>`;
    }

    if (veri.ornek_sikayetler && veri.ornek_sikayetler.length > 0) {
        html += `<div class="sikayetvar-complaints">`;
        veri.ornek_sikayetler.slice(0, 3).forEach(item => {
            const baslik = item.baslik || item;
            const url = item.url || "#";
            if (url !== "#") {
                html += `<a href="${url}" target="_blank" class="complaint-link-item">📝 ${baslik}</a>`;
            } else {
                html += `<div class="complaint-link-item">📝 ${baslik}</div>`;
            }
        });
        html += `</div>`;
    }

    if (veri.kritik_sikayetler && veri.kritik_sikayetler.length > 0) {
        html += `<div class="critical-complaints">`;
        html += `<strong class="critical-title">⚠️ Kritik Şikayetler:</strong>`;
        veri.kritik_sikayetler.forEach(item => {
            const baslik = item.baslik || item;
            const url = item.url || "#";
            if (url !== "#") {
                html += `<a href="${url}" target="_blank" class="critical-link">• ${baslik}</a>`;
            } else {
                html += `<div class="critical-link">• ${baslik}</div>`;
            }
        });
        html += `</div>`;
    }

    // Link butonları — profil ve/veya arama
    html += `<div class="ext-link-group">`;
    
    if (veri.profile_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.profile_url}" target="_blank" class="ext-link-btn ext-link-sikayetvar">
                📢 Şikayetvar Profili ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }
    
    if (veri.search_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.search_url}" target="_blank" class="ext-link-btn ext-link-sikayetvar-search">
                🔍 Şikayetvar'da Arat ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }
    
    html += `</div>`;
    return html;
}

// ── VirusTotal Ekstra Kartı ─────────────────────────────
function virustotalEkstrasi(veri) {
    if (!veri.report_url && (!veri.flagged_by || veri.flagged_by.length === 0)) return "";
    
    let html = "";

    if (veri.flagged_by && veri.flagged_by.length > 0) {
        html += `<div class="tag-container">`;
        veri.flagged_by.forEach(engine => {
            html += `<span class="tag tag-danger">${engine}</span>`;
        });
        html += `</div>`;
    }

    if (veri.report_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.report_url}" target="_blank" class="ext-link-btn ext-link-vt">
                🦠 VirusTotal Raporu ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }
    
    return html;
}

// ── Ekşi Sözlük Ekstra Kartı ───────────────────────────
function eksisozlukEkstrasi(veri) {
    let html = "";
    
    // Bulunan başlıkları listele (bulunmuşsa)
    if (veri.found && veri.ornek_basliklar && veri.ornek_basliklar.length > 0) {
        html += `<div class="eksisozluk-topics">`;
        veri.ornek_basliklar.forEach(item => {
            let titleUrl = item.url;
            const baslik = item.baslik || item;
            if (!titleUrl) {
                titleUrl = `https://eksisozluk.com/basliklar/ara?SearchForm.Keywords=${encodeURIComponent(baslik)}`;
            }
            html += `<a href="${titleUrl}" target="_blank" class="topic-item"># ${baslik}</a>`;
        });
        html += `</div>`;
    }

    // Arama linki — her zaman göster
    if (veri.search_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.search_url}" target="_blank" class="ext-link-btn ext-link-eksi">
                📖 Ekşi Sözlük'te Arat ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }

    return html;
}

// ── USOM Ekstra Kartı ───────────────────────────────────
function usomEkstrasi(veri) {
    let html = "";
    
    // Tehdit türlerini göster
    if (veri.threat_types && veri.threat_types.length > 0) {
        html += `<div class="tag-container">`;
        veri.threat_types.forEach(tip => {
            html += `<span class="tag tag-danger">${tip}</span>`;
        });
        html += `</div>`;
    }

    // Arama linki — her zaman göster
    if (veri.search_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.search_url}" target="_blank" class="ext-link-btn ext-link-usom">
                🔴 USOM'da Sorgula ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }

    return html;
}

// ── BTK Ekstra Kartı ────────────────────────────────────
function btkEkstrasi(veri) {
    let html = "";

    // Engel sebebini göster
    if (veri.blocked && veri.reason) {
        html += `<div class="check-extra-info">
            🚧 Engel sebebi: <strong>${veri.reason}</strong>
        </div>`;
    }

    // Arama linki — her zaman göster
    if (veri.search_url) {
        html += `
        <div class="ext-link-container">
            <a href="${veri.search_url}" target="_blank" class="ext-link-btn ext-link-btk">
                🇹🇷 BTK'da Arat ${EXTERNAL_LINK_SVG}
            </a>
        </div>`;
    }

    return html;
}

// ── Güvenlik Geçmişi & İhlal İstihbarat Ekstra Kartı ────
function breachIntelEkstrasi(veri) {
    let html = "";

    // ── CVE Listesi ─────────────────────────────────────
    if (veri.cve_found && veri.cve_list && veri.cve_list.length > 0) {
        html += `<div class="breach-section">`;
        html += `<div class="breach-section-title">🔴 CVE Açıkları (${veri.cve_count} kayıt)</div>`;
        html += `<div class="cve-list">`;
        veri.cve_list.forEach(cve => {
            const sevClass = cve.severity === "CRITICAL" ? "cve-critical" :
                             cve.severity === "HIGH" ? "cve-high" :
                             cve.severity === "MEDIUM" ? "cve-medium" : "cve-low";
            html += `
                <a href="https://cve.circl.lu/cve/${cve.id}" target="_blank" class="cve-item">
                    <div class="cve-item-header">
                        <span class="cve-id">${cve.id}</span>
                        <span class="cve-severity ${sevClass}">${cve.severity}${cve.cvss ? ` (${cve.cvss})` : ""}</span>
                    </div>
                    <div class="cve-desc">${cve.description || ""}</div>
                </a>`;
        });
        html += `</div></div>`;
    }

    // ── Veri Sızıntıları ─────────────────────────────────
    if (veri.breach_found && veri.breaches && veri.breaches.length > 0) {
        html += `<div class="breach-section">`;
        html += `<div class="breach-section-title">💧 Veri Sızıntıları (${veri.breach_count} olay)</div>`;
        html += `<div class="breach-timeline">`;
        veri.breaches.forEach(breach => {
            const pwnStr = breach.pwn_count ? `${Number(breach.pwn_count).toLocaleString("tr-TR")} kullanıcı` : "";
            const dataTypes = breach.data_classes ? breach.data_classes.join(", ") : "";
            html += `
                <div class="breach-timeline-item">
                    <div class="breach-timeline-dot"></div>
                    <div class="breach-timeline-content">
                        <div class="breach-name">${breach.title || breach.name}
                            ${breach.is_verified ? '<span class="breach-verified">✓ Doğrulanmış</span>' : ""}
                        </div>
                        <div class="breach-meta">
                            ${breach.date ? `📅 ${breach.date}` : ""}
                            ${pwnStr ? ` · 👥 ${pwnStr}` : ""}
                        </div>
                        ${dataTypes ? `<div class="breach-data-types">📦 ${dataTypes}</div>` : ""}
                        ${breach.description ? `<div class="breach-desc">${breach.description}</div>` : ""}
                    </div>
                </div>`;
        });
        html += `</div></div>`;
    }

    // ── HackerOne Raporları ──────────────────────────────
    if (veri.hackerone_found && veri.hackerone_reports && veri.hackerone_reports.length > 0) {
        html += `<div class="breach-section">`;
        html += `<div class="breach-section-title">🐛 HackerOne Raporları (${veri.hackerone_count} rapor)</div>`;
        html += `<div class="h1-reports">`;
        veri.hackerone_reports.forEach(report => {
            const sevClass = report.severity === "critical" ? "h1-critical" :
                             report.severity === "high" ? "h1-high" :
                             report.severity === "medium" ? "h1-medium" : "h1-low";
            html += `
                <a href="${report.url}" target="_blank" class="h1-report-item">
                    <span class="h1-report-title">${report.title}</span>
                    <span class="h1-severity ${sevClass}">${report.severity || "info"}</span>
                </a>`;
        });
        html += `</div></div>`;
    }

    // ── Güvenlik Haberleri / Davalar ─────────────────────
    if (veri.news_found && veri.news_items && veri.news_items.length > 0) {
        html += `<div class="breach-section">`;
        html += `<div class="breach-section-title">📰 Güvenlik Haberleri & Davalar</div>`;
        html += `<div class="news-list">`;
        veri.news_items.forEach(item => {
            html += `
                <a href="${item.url}" target="_blank" class="news-item">
                    <div class="news-title">${item.title}</div>
                    ${item.snippet ? `<div class="news-snippet">${item.snippet}</div>` : ""}
                </a>`;
        });
        html += `</div></div>`;
    }

    // ── Arama Linkleri ───────────────────────────────────
    if (veri.search_urls) {
        html += `<div class="ext-link-group">`;
        if (veri.search_urls.cve) {
            html += `
            <div class="ext-link-container">
                <a href="${veri.search_urls.cve}" target="_blank" class="ext-link-btn ext-link-breach-cve">
                    🔴 CVE Ara ${EXTERNAL_LINK_SVG}
                </a>
            </div>`;
        }
        if (veri.search_urls.hibp) {
            html += `
            <div class="ext-link-container">
                <a href="${veri.search_urls.hibp}" target="_blank" class="ext-link-btn ext-link-breach-hibp">
                    💧 HIBP Sorgula ${EXTERNAL_LINK_SVG}
                </a>
            </div>`;
        }
        if (veri.search_urls.hackerone) {
            html += `
            <div class="ext-link-container">
                <a href="${veri.search_urls.hackerone}" target="_blank" class="ext-link-btn ext-link-breach-h1">
                    🐛 HackerOne ${EXTERNAL_LINK_SVG}
                </a>
            </div>`;
        }
        if (veri.search_urls.news) {
            html += `
            <div class="ext-link-container">
                <a href="${veri.search_urls.news}" target="_blank" class="ext-link-btn ext-link-breach-news">
                    📰 Haberler ${EXTERNAL_LINK_SVG}
                </a>
            </div>`;
        }
        html += `</div>`;
    }

    return html;
}

// ── Sekme Geçiş Yöneticisi ──────────────────────────────
DOM.tabAnalysis.addEventListener("click", () => {
    DOM.tabAnalysis.classList.add("active");
    DOM.tabHistory.classList.remove("active");
    DOM.analysisTabContent.style.display = "block";
    DOM.historyTabContent.style.display = "none";
});

DOM.tabHistory.addEventListener("click", () => {
    DOM.tabHistory.classList.add("active");
    DOM.tabAnalysis.classList.remove("active");
    DOM.analysisTabContent.style.display = "none";
    DOM.historyTabContent.style.display = "block";
    gecmisiYukle();
});

// ── Geçmiş Yönetimi ─────────────────────────────────────
function gecmisiYukle() {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["trustcheck_history"], (res) => {
            const list = res.trustcheck_history || [];
            gecmisListesiCiz(list);
        });
    } else {
        // Test modunda örnek geçmiş
        gecmisListesiCiz([
            { domain: "trendyol.com", score: 0, verdict: "GUVENLI", timestamp: new Date().toISOString() },
            { domain: "faceb00k-login.com", score: 45, verdict: "SUPHELI", timestamp: new Date().toISOString() }
        ]);
    }
}

function gecmisListesiCiz(items) {
    if (!items || items.length === 0) {
        DOM.historyList.innerHTML = `<div class="empty-history">Geçmiş analiz kaydı bulunmuyor.</div>`;
        return;
    }

    let html = "";
    items.forEach(item => {
        const sinif = item.verdict === "GUVENLI" ? "guvenli" : item.verdict === "SUPHELI" ? "supheli" : "tehlikeli";
        const tarih = new Date(item.timestamp).toLocaleString("tr-TR", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

        html += `
            <div class="history-item" data-domain="${item.domain}">
                <div class="history-left">
                    <span class="history-domain">${item.domain}</span>
                    <span class="history-date">${tarih}</span>
                </div>
                <div class="history-right">
                    <span class="history-badge ${sinif}">${item.verdict} (${item.score})</span>
                </div>
            </div>
        `;
    });

    DOM.historyList.innerHTML = html;

    // Tıklayınca yeniden analiz et
    document.querySelectorAll(".history-item").forEach(el => {
        el.addEventListener("click", () => {
            const domain = el.getAttribute("data-domain");
            DOM.tabAnalysis.click();
            analiziBaslat(domain);
        });
    });
}

DOM.clearHistoryBtn.addEventListener("click", () => {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ trustcheck_history: [] }, () => {
            gecmisiYukle();
        });
    } else {
        gecmisListesiCiz([]);
    }
});

// ── Detay Paneli Toggle ─────────────────────────────────
DOM.detailBtn.addEventListener("click", () => {
    const panel = DOM.detailPanel;
    const btn = DOM.detailBtn;
    
    if (panel.classList.contains("open")) {
        panel.classList.remove("open");
        btn.classList.remove("expanded");
    } else {
        panel.classList.add("open");
        btn.classList.add("expanded");
    }
});

// ── Tekrar Dene Butonu ──────────────────────────────────
DOM.retryBtn.addEventListener("click", () => {
    if (mevcutDomain) {
        analiziBaslat(mevcutDomain);
    }
});

// ── Ana Analiz Fonksiyonu ───────────────────────────────
async function analiziBaslat(domain) {
    mevcutDomain = domain;
    
    DOM.loadingDomain.textContent = domain;
    durumGoster("loading");

    try {
        const sonuc = await domainKontrolEt(domain);
        sonuclariGoster(sonuc);
    } catch (hata) {
        console.error("Analiz hatası:", hata);
        hataGoster("Bağlantı Hatası", hata.message);
    }
}

// ── Başlangıç ───────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    if (typeof chrome !== "undefined" && chrome.tabs) {
        chrome.tabs.query({ active: true, currentWindow: true }, (sekmeler) => {
            if (sekmeler && sekmeler.length > 0) {
                const url = sekmeler[0].url;

                if (!gecerliSayfaMi(url)) {
                    hataGoster(
                        "Geçersiz Sayfa",
                        "Bu sayfa analiz edilemez. Lütfen bir web sitesi açın ve tekrar deneyin."
                    );
                    return;
                }

                const domain = domainCikar(url);
                
                if (!domain) {
                    hataGoster(
                        "Domain Alınamadı",
                        "Sayfa URL'sinden domain bilgisi çıkarılamadı."
                    );
                    return;
                }

                analiziBaslat(domain);
            } else {
                hataGoster(
                    "Sekme Bulunamadı",
                    "Aktif bir sekme bulunamadı. Lütfen bir web sitesi açın."
                );
            }
        });
    } else {
        console.log("Chrome API bulunamadı, test modu aktif");
        analiziBaslat("trendyol.com");
    }
});
