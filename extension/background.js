/**
 * TrustCheck - Chrome Extension Background Service Worker
 * Aktif sekmelerin URL'lerini dinler, backend'e sorgu gönderip
 * ikon badge rengini ve skorunu günceller.
 */

const BACKEND_URL = "http://localhost:8000/check";

function domainCikar(url) {
    try {
        const urlObj = new URL(url);
        let hostname = urlObj.hostname;
        if (hostname && hostname.startsWith("www.")) {
            hostname = hostname.substring(4);
        }
        return hostname;
    } catch (e) {
        return null;
    }
}

function gecerliSayfaMi(url) {
    if (!url) return false;
    const invalidProtocols = [
        "chrome://", "chrome-extension://", "about:",
        "edge://", "brave://", "opera://", "file://"
    ];
    return !invalidProtocols.some(p => url.startsWith(p));
}

// Badge güncelle
function updateBadge(tabId, verdict, score) {
    if (!tabId) return;

    let color = "#22c55e"; // GUVENLI - Yeşil
    let text = `${score}`;

    if (verdict === "SUPHELI") {
        color = "#eab308"; // ŞÜPHELİ - Sarı
    } else if (verdict === "TEHLIKELI") {
        color = "#ef4444"; // TEHLİKELİ - Kırmızı
    }

    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: color });
    chrome.action.setBadgeText({ tabId: tabId, text: text });
}

function clearBadge(tabId) {
    if (!tabId) return;
    chrome.action.setBadgeText({ tabId: tabId, text: "" });
}

// Domain Kontrolü
async function checkTabDomain(tabId, url) {
    if (!gecerliSayfaMi(url)) {
        clearBadge(tabId);
        return;
    }

    const domain = domainCikar(url);
    if (!domain) {
        clearBadge(tabId);
        return;
    }

    try {
        const response = await fetch(`${BACKEND_URL}?domain=${encodeURIComponent(domain)}`);
        if (response.ok) {
            const data = await response.json();
            updateBadge(tabId, data.verdict, data.score);
            
            // Sonucu storage'a kaydet (geçmiş)
            saveToHistory(data);
        } else {
            clearBadge(tabId);
        }
    } catch (err) {
        // Backend kapalıysa rozeti temizle
        clearBadge(tabId);
    }
}

// Geçmişe kaydetme fonksiyonu
function saveToHistory(item) {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["trustcheck_history"], (res) => {
            let history = res.trustcheck_history || [];
            // Var olan aynı domaini kaldır (en üste almak için)
            history = history.filter(h => h.domain !== item.domain);
            history.unshift({
                domain: item.domain,
                score: item.score,
                verdict: item.verdict,
                timestamp: new Date().toISOString()
            });
            // Max 50
            if (history.length > 50) history = history.slice(0, 50);
            chrome.storage.local.set({ trustcheck_history: history });
        });
    }
}

// Tab güncellendiğinde
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        checkTabDomain(tabId, tab.url);
    }
});

// Tab değiştiğinde (aktifleştirildiğinde)
chrome.tabs.onActivated.addListener((activeInfo) => {
    chrome.tabs.get(activeInfo.tabId, (tab) => {
        if (tab && tab.url) {
            checkTabDomain(tab.id, tab.url);
        }
    });
});
