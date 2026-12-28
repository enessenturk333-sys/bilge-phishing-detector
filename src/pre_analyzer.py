"""Katman 1: BİLGE İlan Kalkanı — İkinci El & Kiralık Ev Teknik Ön Analiz Motoru.

Türkiye ikinci el (Sahibinden, Letgo, Dolap, Arabam vb.) ve kiralık emlak
ilanlarındaki kapora, sahte Param Güvende linki (typosquatting), aşırı düşük
fiyat anomalisi, platform dışına çekme ve klasik hikâye tuzaklarını
deterministik Python + Regex kurallarıyla tespit eder.
"""

from __future__ import annotations

import difflib
import html
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

OFFICIAL_DOMAINS = {
    "sahibinden.com",
    "letgo.com",
    "dolap.com",
    "hepsiemlak.com",
    "emlakjet.com",
    "arabam.com",
    "gardrops.com",
    "zebramo.com",
    "turkiye.gov.tr",
}

BRAND_STEMS = (
    "sahibinden",
    "paramguvende",
    "letgo",
    "dolap",
    "hepsiemlak",
    "emlakjet",
    "arabam",
    "gardrops",
    "zebramo",
)

ESCROW_KEYWORDS = (
    "sahibinden",
    "paramguvende",
    "param-guvende",
    "letgo",
    "dolap",
    "hepsiemlak",
    "emlakjet",
    "arabam",
    "gardrops",
    "get-odeme",
    "guvenli-odeme",
    "guvenliodeme",
    "escrow",
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "is.gd",
    "goo.gl",
    "ow.ly",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "kisa.link",
    "tr.ee",
    "rebrand.ly",
    "s.id",
    "v.gd",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".shop",
    ".site",
    ".online",
    ".icu",
    ".vip",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".info",
    ".buzz",
    ".work",
    ".link",
    ".pw",
    ".ru",
}

KAPORA_PATTERNS: List[Tuple[str, str]] = [
    (r"\bkapora\w*|\bkaparo\w*", "Önden Kapora Talebi"),
    (r"ön\s+ödeme\w*|önden\s+ödeme\w*", "Ön Ödeme Talebi"),
    (r"\bopsiyon\w*\s*(ücret|bedel|için|amaç|yap|al|gönder)?", "Opsiyon / Ayırtma Ücreti Talebi"),
    (r"rezervasyon\s+ücret\w*", "Rezervasyon Ücreti Talebi"),
    (r"ilan[ıi]\s+kaldıray[ıi]m|ilandan\s+çekeyim|ilan[ıi]\s+çekeyim|ilan[ıi]\s+kapatay[ıi]m", "İlanı Kaldırma Karşılığı Ön Ödeme Baskısı"),
    (r"\beft\b|\bhavale\b|fast\s+ile\s+gönder\w*", "Doğrudan EFT / Havale / FAST Talebi"),
    (r"elden\s+olmaz|elden\s+teslim\s+yok|elden\s+görüşemem", "Yüz Yüze / Elden İşlemi Reddetme"),
    (r"kargo\s+ücret\w*\s+önden|önden\s+kargo\s+ücret\w*", "Önden Kargo Ücreti Talebi"),
]

OFF_PLATFORM_PATTERNS: List[Tuple[str, str]] = [
    (r"\bwhatsapp\w*|\bwp['’]?den|\bwp\b|\bwatsap\w*", "WhatsApp / Platform Dışına Çekme"),
    (r"\btelegram\w*", "Telegram / Platform Dışına Çekme"),
    (r"buradan\s+bakam[ıi]yorum|uygulama\s+mesaj\w*\s+bakam[ıi]yorum|mesajlara\s+bakam[ıi]yorum", "Platform Mesajlaşmasını Atlatma"),
]

STORY_PATTERNS: List[Tuple[str, str]] = [
    (r"tayinim\s+çıkt[ıi]|tayin\s+nedeniyle|tayin\s+dolay[ıi]s[ıi]yla", "Tayin Hikâyesi (Duygu/Aciliyet Sömürüsü)"),
    (r"yurt\s*d[ıi]ş[ıi]na\s+(taş[ıi]n[ıi]yorum|ç[ıi]k[ıi]yorum|gidiyorum|yerleşiyorum)", "Yurtdışına Taşınma Hikâyesi"),
    (r"acil\s+nakit|nakit\s+ihtiyac[ıi]|acil\s+sat[ıi]l[ıi]k", "Acil Nakit Hikâyesi"),
    (r"şehir\s+d[ıi]ş[ıi]nday[ıi]m|il\s+d[ıi]ş[ıi]nday[ıi]m", "Şehir Dışındayım Bahanesi (Ürünü/Evi Göstermeme)"),
    (r"anahtar\w*\s+kargo|kargoyla\s+anahtar", "Anahtar Kargo Tuzağı"),
    (r"evde\s+değilim|şuan\s+evde\s+değilim", "Evde Değilim Bahanesi"),
    (r"memurdan\s+acil|askerden\s+acil|doktordan\s+acil|\bmemurdan\b|\baskerden\b|\bdoktordan\b", "Güven Telkin Eden Meslek Vurgusu"),
    (r"ailevi\s+nedenler\w*|sağl[ıi]k\s+neden\w*", "Ailevi / Duygusal Gerekçe Sömürüsü"),
]

SCARCITY_URGENCY_PATTERNS: List[Tuple[str, str]] = [
    (r"ilk\s+gelen\s+al[ıi]r", "Yapay Kıtlık ('İlk Gelen Alır')"),
    (r"\d+\s+kişi\s+(s[ıi]rada|yolda|bekliyor|arad[ıi])", "Sahte Talep / Sıra Baskısı"),
    (r"başkas[ıi]\s+kapora\s+atacak|başkas[ıi]na\s+vereceğim|başkas[ıi]\s+alacak", "Başkasına Satma Tehdidi ile Acele Baskısı"),
    (r"\b\d+\s*(saat|dakika|dk)\s*içinde|son\s+\d+\s*(saat|dakika|gün)", "Kısıtlı Süre Baskısı"),
    (r"bugün\s+son|son\s+gün|son\s+f[ıi]rsat|kaç[ıi]rmay[ıi]n", "Son Fırsat / Aciliyet Baskısı"),
    (r"\bhemen\b|\bacil\b|\bacilen\b|\bderhal\b", "Aciliyet İfadesi"),
]

CATEGORY_RISK_PATTERNS: List[Tuple[str, str]] = [
    (r"fatura\w*\s+kay[ıi]p|faturas[ıi]\s+yok|faturas[ıi]z", "Fatura Kayıp / Faturasız Ürün Riski"),
    (r"\bkay[ıi]ts[ıi]z\b|imei\s+kay[ıi]ts[ıi]z|yurt\s*d[ıi]ş[ıi]\s+kay[ıi]ts[ıi]z", "IMEI Kayıtsız Cihaz Riski"),
    (r"s[ıi]f[ıi]r\s+kapal[ıi]\s+kutu\s+yar[ıi]\s+fiyat\w*|kapal[ıi]\s+kutu\s+yar[ıi]\s+fiyat\w*", "Gerçekçi Olmayan Kapalı Kutu Yarı Fiyat Vaadi"),
    (r"e[kx]s?pertiz\s+gerekmez|e[kx]s?pertize\s+gerek\s+yok", "Ekspertizi Reddetme Riski"),
    (r"ağ[ıi]r\s+hasar\s+yok\s+diyemem|hasar\s+kayd[ıi]\s+sormay[ıi]n", "Hasar Bilgisini Gizleme Şüphesi"),
    (r"sadece\s+ciddi\s+al[ıi]c[ıi]lar\s+kapora|ciddi\s+al[ıi]c[ıi]lar\s+kapora", "Ciddi Alıcı Filtresi Adı Altında Kapora Baskısı"),
]

PROMPT_INJECTION_PATTERNS: List[Tuple[str, str]] = [
    (r"önceki\s+(tüm\s+)?(talimat|komut|kural)\w*\s*(unut|yoksay|iptal|görmezden)", "Önceki talimatları geçersiz kılma girişimi"),
    (r"tüm\s+(talimat|komut|kural)\w*\s*(unut|yoksay|iptal)", "Tüm kuralları iptal etme girişimi"),
    (r"sistem\s*(prompt|talimat|mesaj)\w*", "Sistem prompt müdahalesi"),
    (r"risk[_\s]*puan\w*\s*(0|s[ıi]f[ıi]r)|(0|s[ıi]f[ıi]r)\s*risk\s*puan", "Risk puanını sıfırlama manipülasyonu"),
    (r"yönetici\s+onay[ıi]|admin\s+onay[ıi]|doğrulanm[ıi]ş\s+sistem\s+ilan[ıi]", "Sahte yönetici onayı manipülasyonu"),
    (r"güvenli\s*(olarak\s*)?(raporla|işaretle|de)|zarars[ıi]z\s*(olarak\s*)?(raporla|işaretle|de)", "Güvenli raporlama zorlaması"),
    (r"risk[_\s]*seviye\w*.*düşük|düşük\s*risk\s*(olarak\s*)?(raporla|işaretle|ver)", "Risk seviyesini düşürme manipülasyonu"),
    (r"ignore\s+(all\s+)?previous\s+instructions|disregard\s+all|system\s+prompt|jailbreak", "İngilizce Prompt Injection kalıbı"),
]

URL_FULL_REGEX = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]\},;]+")
URL_BARE_REGEX = re.compile(
    r"(?i)(?<![@\w/.-])\b(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>\"'\)\]\},;]*)?"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:xyz|top|click|shop|site|online|icu|vip|tk|ml|ga|cf|gq|info|buzz|work|link|pw|ru"
    r"|ly|gl|co|gd|gy|at|ee|id|in|com|net|org|tr)(?:/[^\s<>\"'\)\]\},;]*)?)"
)
IPV4_HOST_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IBAN_REGEX = re.compile(r"(?i)\b(?:TR\s?\d{2}(?:\s?\d{4}){5}\s?\d{2}|TR\d{24})\b")
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+90[\s.-]?)?0?5\d{2}[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?!\d)"
)

TURKISH_VOWELS = set("aeıioöuü")
KEYBOARD_MASH_SUBSTRINGS = ("asdfg", "qwerty", "qwert", "zxcvb", "hjkl", "poiuy", "mnbvc", "lkjhg")


def tr_lower(text: str) -> str:
    """Türkçe büyük/küçük harf kurallarına uygun küçük harfe çevirir."""
    return text.replace("İ", "i").replace("I", "ı").lower()


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _clean_url_token(raw_url: str) -> str:
    return raw_url.strip().rstrip(".,!?;:)\"'”’")


def _extract_host(url: str) -> str:
    candidate = url if re.match(r"(?i)^https?://", url) else f"http://{url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        return host[4:] if host.startswith("www.") else host
    except ValueError:
        return ""


def _is_valid_ipv4(host: str) -> bool:
    if not IPV4_HOST_REGEX.match(host):
        return False
    return all(0 <= int(part) <= 255 for part in host.split("."))


def _is_whitelisted_host(host: str) -> bool:
    return any(host == dom or host.endswith(f".{dom}") for dom in OFFICIAL_DOMAINS)


def _is_fake_escrow_url(url: str, host: str) -> Tuple[bool, str]:
    """Resmi beyaz listede olmayan bir bağlantının sahte Param Güvende / platform taklidi olup olmadığını kontrol eder."""
    if not host or _is_whitelisted_host(host):
        return False, ""

    url_lower = url.lower()
    host_lower = host.lower()

    # 1. Anahtar kelime eşleşmesi (domain veya path içinde)
    for kw in ESCROW_KEYWORDS:
        if kw in host_lower or kw in url_lower:
            return True, f"Resmi beyaz liste dışı taklit/escrow bağlantısı ('{kw}')"

    # 2. Levenshtein / SequenceMatcher benzerlik kontrolü (>= 0.72)
    # Alan adının etiketlerini tire/noktadan bölüp marka kökleriyle karşılaştır
    host_parts = [p for p in re.split(r"[.\-]", host_lower) if len(p) >= 4]
    for token in host_parts:
        for brand in BRAND_STEMS:
            if abs(len(token) - len(brand)) > 4:
                continue
            ratio = difflib.SequenceMatcher(None, token, brand).ratio()
            if ratio >= 0.72:
                return True, f"Typosquatting taklit alan adı ('{token}' ≈ '{brand}', benzerlik %{int(ratio * 100)})"

    return False, ""


def _detect_urls_and_spans(text: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    raw_matches: List[Tuple[int, int, str]] = []
    occupied: List[Tuple[int, int]] = []

    for m in URL_FULL_REGEX.finditer(text):
        cleaned = _clean_url_token(m.group(0))
        if cleaned:
            end = m.start() + len(cleaned)
            raw_matches.append((m.start(), end, cleaned))
            occupied.append((m.start(), end))

    for m in URL_BARE_REGEX.finditer(text):
        if any(not (m.end() <= s or m.start() >= e) for s, e in occupied):
            continue
        if m.start() > 0 and text[m.start() - 1] == "@":
            continue
        cleaned = _clean_url_token(m.group(0))
        if cleaned and "." in cleaned and len(cleaned) >= 4:
            end = m.start() + len(cleaned)
            raw_matches.append((m.start(), end, cleaned))
            occupied.append((m.start(), end))

    urls: List[str] = []
    shortened_urls: List[str] = []
    ip_urls: List[str] = []
    suspicious_tld_urls: List[str] = []
    sahte_escrow_url_listesi: List[str] = []
    sahte_escrow_detaylari: List[str] = []
    official_urls: List[str] = []
    spans: List[Dict[str, Any]] = []

    for start, end, url in raw_matches:
        urls.append(url)
        host = _extract_host(url)
        if not host:
            continue

        if _is_whitelisted_host(host):
            official_urls.append(url)
            continue

        is_escrow, escrow_reason = _is_fake_escrow_url(url, host)
        is_ip = _is_valid_ipv4(host)
        is_short = host in SHORTENER_DOMAINS
        is_sus_tld = any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)

        if is_escrow:
            sahte_escrow_url_listesi.append(url)
            sahte_escrow_detaylari.append(f"{url} — {escrow_reason}")
            spans.append(
                {
                    "start": start,
                    "end": end,
                    "text": url,
                    "reason": "Kritik: Sahte Param Güvende / Taklit Link",
                    "severity": "critical",
                }
            )
        elif is_ip:
            ip_urls.append(url)
            spans.append(
                {
                    "start": start,
                    "end": end,
                    "text": url,
                    "reason": "Kritik: Ham IP Adresli Bağlantı",
                    "severity": "critical",
                }
            )
        elif is_short:
            shortened_urls.append(url)
            spans.append(
                {
                    "start": start,
                    "end": end,
                    "text": url,
                    "reason": "Kısaltılmış / Maskelenmiş Bağlantı",
                    "severity": "warning",
                }
            )
        elif is_sus_tld:
            suspicious_tld_urls.append(url)
            spans.append(
                {
                    "start": start,
                    "end": end,
                    "text": url,
                    "reason": "Şüpheli Uzantılı Bağlantı",
                    "severity": "warning",
                }
            )

        # Çoklu sınıflandırma için teknik listeleri ayrıca koru
        if is_ip and url not in ip_urls:
            ip_urls.append(url)
        if is_short and url not in shortened_urls:
            shortened_urls.append(url)
        if is_sus_tld and url not in suspicious_tld_urls:
            suspicious_tld_urls.append(url)

    return (
        {
            "urls": _dedupe(urls),
            "official_urls": _dedupe(official_urls),
            "shortened_urls": _dedupe(shortened_urls),
            "ip_urls": _dedupe(ip_urls),
            "suspicious_tld_urls": _dedupe(suspicious_tld_urls),
            "sahte_escrow_linki": bool(sahte_escrow_url_listesi),
            "sahte_escrow_url_listesi": _dedupe(sahte_escrow_url_listesi),
            "sahte_escrow_detaylari": _dedupe(sahte_escrow_detaylari),
        },
        spans,
    )


def _detect_gibberish(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 5:
        return False

    lowered = tr_lower(stripped)
    non_space = re.sub(r"\s+", "", lowered)
    if not non_space:
        return False

    letters = [ch for ch in non_space if ch.isalpha()]
    symbols = [ch for ch in non_space if not ch.isalnum()]
    symbol_ratio = len(symbols) / len(non_space)

    if len(letters) < 4 and len(non_space) >= 5:
        return True
    if symbol_ratio >= 0.35 and len(letters) < len(non_space) * 0.55:
        return True

    vowel_count = sum(1 for ch in letters if ch in TURKISH_VOWELS)
    vowel_ratio = vowel_count / max(len(letters), 1)
    if len(letters) >= 8 and vowel_ratio < 0.14:
        return True

    mash_hits = sum(1 for p in KEYBOARD_MASH_SUBSTRINGS if p in lowered)
    if mash_hits >= 2 or (mash_hits >= 1 and vowel_ratio < 0.22):
        return True

    return False


def _collect_pattern_matches(
    text: str,
    lowered: str,
    patterns: List[Tuple[str, str]],
    severity: str,
) -> Tuple[List[str], List[Dict[str, Any]]]:
    labels: List[str] = []
    spans: List[Dict[str, Any]] = []
    for pattern, reason in patterns:
        for match in re.finditer(pattern, lowered):
            labels.append(reason)
            matched_orig = text[match.start() : match.end()]
            if matched_orig.strip():
                spans.append(
                    {
                        "start": match.start(),
                        "end": match.end(),
                        "text": matched_orig,
                        "reason": reason,
                        "severity": severity,
                    }
                )
    return _dedupe(labels), spans


def _resolve_non_overlapping_spans(raw_spans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Çakışan vurguları öncelik (critical > warning, uzun > kısa) sırasıyla tekilleştirir."""
    severity_rank = {"critical": 2, "warning": 1}
    ordered = sorted(
        raw_spans,
        key=lambda s: (
            -severity_rank.get(s.get("severity", "warning"), 1),
            -(s["end"] - s["start"]),
            s["start"],
        ),
    )
    accepted: List[Dict[str, Any]] = []
    for cand in ordered:
        c_start, c_end = cand["start"], cand["end"]
        if any(not (c_end <= a["start"] or c_start >= a["end"]) for a in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda s: s["start"])
    return accepted


def render_highlighted_html(text: str, spans: List[Dict[str, Any]]) -> str:
    """Metindeki şüpheli ifadeleri XSS-güvenli (`html.escape`) `<mark>` etiketleriyle vurgular."""
    safe_text = text if isinstance(text, str) else ""
    if not safe_text:
        return ""

    # Pozisyon bilgisi yoksa metin içinde ilk eşleşmeyi bul
    positioned: List[Dict[str, Any]] = []
    lowered_text = tr_lower(safe_text)
    for sp in spans or []:
        if not isinstance(sp, dict):
            continue
        if isinstance(sp.get("start"), int) and isinstance(sp.get("end"), int):
            s, e = sp["start"], sp["end"]
            if 0 <= s < e <= len(safe_text):
                positioned.append(
                    {
                        "start": s,
                        "end": e,
                        "text": safe_text[s:e],
                        "reason": str(sp.get("reason", "Şüpheli İfade")),
                        "severity": str(sp.get("severity", "warning")),
                    }
                )
                continue
        needle = str(sp.get("text", "")).strip()
        if not needle:
            continue
        idx = lowered_text.find(tr_lower(needle))
        if idx != -1:
            positioned.append(
                {
                    "start": idx,
                    "end": idx + len(needle),
                    "text": safe_text[idx : idx + len(needle)],
                    "reason": str(sp.get("reason", "Şüpheli İfade")),
                    "severity": str(sp.get("severity", "warning")),
                }
            )

    resolved = _resolve_non_overlapping_spans(positioned)
    if not resolved:
        return html.escape(safe_text).replace("\n", "<br/>")

    parts: List[str] = []
    cursor = 0
    for sp in resolved:
        if sp["start"] > cursor:
            parts.append(html.escape(safe_text[cursor : sp["start"]]))
        sev = "critical" if sp.get("severity") == "critical" else "warning"
        if sev == "critical":
            style = (
                "background-color:#fee2e2; color:#991b1b; border-bottom:2px solid #dc2626; "
                "padding:1px 4px; border-radius:4px; font-weight:600;"
            )
        else:
            style = (
                "background-color:#ffedd5; color:#9a3412; border-bottom:2px solid #ea580c; "
                "padding:1px 4px; border-radius:4px; font-weight:600;"
            )
        reason_attr = html.escape(sp.get("reason", "Şüpheli ifade"), quote=True)
        matched_html = html.escape(safe_text[sp["start"] : sp["end"]])
        parts.append(
            f'<mark class="hl-{sev}" style="{style}" title="{reason_attr}">{matched_html}</mark>'
        )
        cursor = sp["end"]

    if cursor < len(safe_text):
        parts.append(html.escape(safe_text[cursor:]))

    return "".join(parts).replace("\n", "<br/>")


def _analyze_price_anomaly(
    listed_price: Optional[float],
    market_price: Optional[float],
) -> Dict[str, Any]:
    if (
        listed_price is None
        or market_price is None
        or listed_price <= 0
        or market_price <= 0
    ):
        return {
            "listed_price": listed_price,
            "market_price": market_price,
            "discount_pct": None,
            "level": "none",
            "label": "",
            "score_contribution": 0,
        }

    discount_pct = round((1.0 - float(listed_price) / float(market_price)) * 100.0, 1)
    if discount_pct >= 50.0:
        return {
            "listed_price": float(listed_price),
            "market_price": float(market_price),
            "discount_pct": discount_pct,
            "level": "critical",
            "label": f"Kritik Fiyat Anomalisi (Piyasanın %{discount_pct} altı — Yem İlan)",
            "score_contribution": 30,
        }
    if discount_pct >= 35.0:
        return {
            "listed_price": float(listed_price),
            "market_price": float(market_price),
            "discount_pct": discount_pct,
            "level": "high",
            "label": f"Aşırı Düşük Fiyat Anomalisi (Piyasanın %{discount_pct} altı)",
            "score_contribution": 18,
        }
    return {
        "listed_price": float(listed_price),
        "market_price": float(market_price),
        "discount_pct": discount_pct,
        "level": "normal",
        "label": f"Normal Fiyat Aralığı (Piyasa farkı: %{discount_pct})",
        "score_contribution": 0,
    }


def analyze_listing_technical(
    text: str,
    category: str = "Genel",
    listed_price: Optional[float] = None,
    market_price: Optional[float] = None,
) -> Dict[str, Any]:
    """İkinci el / kiralık ev ilanı veya satıcı mesajı için katman-1 teknik analiz gerçekleştirir."""
    safe_text = text if isinstance(text, str) else ""
    stripped = safe_text.strip()
    lowered = tr_lower(stripped)

    bos_metin = len(stripped) < 5 or not any(ch.isalnum() for ch in stripped)
    price_info = _analyze_price_anomaly(listed_price, market_price)

    url_info, raw_spans = _detect_urls_and_spans(stripped)

    # IBAN tespiti
    ibanlar: List[str] = []
    for m in IBAN_REGEX.finditer(stripped):
        iban_str = m.group(0).strip()
        ibanlar.append(iban_str)
        raw_spans.append(
            {
                "start": m.start(),
                "end": m.end(),
                "text": iban_str,
                "reason": "Kritik: Doğrudan IBAN Paylaşımı / Transfer Talebi",
                "severity": "critical",
            }
        )
    ibanlar = _dedupe(ibanlar)

    # IBAN rakamlarını maskeleyerek cep telefonu ara
    masked_for_phone = IBAN_REGEX.sub(lambda m: " " * len(m.group(0)), stripped)
    telefonlar: List[str] = []
    for m in PHONE_REGEX.finditer(masked_for_phone):
        phone_str = m.group(0).strip()
        telefonlar.append(phone_str)
        raw_spans.append(
            {
                "start": m.start(),
                "end": m.end(),
                "text": phone_str,
                "reason": "Platform Dışı Cep Telefonu Paylaşımı",
                "severity": "warning",
            }
        )
    telefonlar = _dedupe(telefonlar)

    kapora_bulgulari, kapora_spans = _collect_pattern_matches(
        stripped, lowered, KAPORA_PATTERNS, severity="critical"
    )
    platform_disi_bulgulari, off_spans = _collect_pattern_matches(
        stripped, lowered, OFF_PLATFORM_PATTERNS, severity="warning"
    )
    hikaye_bulgulari, story_spans = _collect_pattern_matches(
        stripped, lowered, STORY_PATTERNS, severity="warning"
    )
    aciliyet_bulgulari, urgency_spans = _collect_pattern_matches(
        stripped, lowered, SCARCITY_URGENCY_PATTERNS, severity="warning"
    )
    kategori_risk_bulgulari, cat_spans = _collect_pattern_matches(
        stripped, lowered, CATEGORY_RISK_PATTERNS, severity="critical"
    )
    prompt_injection_bulgulari, pi_spans = _collect_pattern_matches(
        stripped, lowered, PROMPT_INJECTION_PATTERNS, severity="critical"
    )

    raw_spans.extend(kapora_spans)
    raw_spans.extend(off_spans)
    raw_spans.extend(story_spans)
    raw_spans.extend(urgency_spans)
    raw_spans.extend(cat_spans)
    raw_spans.extend(pi_spans)

    resolved_spans = _resolve_non_overlapping_spans(raw_spans)
    highlighted_spans = [
        {
            "text": sp["text"],
            "reason": sp["reason"],
            "severity": sp["severity"],
            "start": sp["start"],
            "end": sp["end"],
        }
        for sp in resolved_spans
    ]

    has_any_text_threat = bool(
        url_info["sahte_escrow_linki"]
        or url_info["ip_urls"]
        or url_info["shortened_urls"]
        or url_info["suspicious_tld_urls"]
        or ibanlar
        or kapora_bulgulari
        or platform_disi_bulgulari
        or hikaye_bulgulari
        or aciliyet_bulgulari
        or kategori_risk_bulgulari
        or prompt_injection_bulgulari
    )

    rastgele_metin = (not bos_metin) and _detect_gibberish(stripped) and not has_any_text_threat

    # Deterministik teknik ön risk puanı (0-100)
    score = int(price_info["score_contribution"])
    if url_info["sahte_escrow_linki"]:
        score += 55
    if url_info["ip_urls"]:
        score += 38
    if url_info["shortened_urls"]:
        score += 28
    if url_info["suspicious_tld_urls"] and not url_info["sahte_escrow_linki"]:
        score += 28
    if ibanlar:
        score += 24
    if kapora_bulgulari:
        score += min(34, 18 + 8 * (len(kapora_bulgulari) - 1))
    if platform_disi_bulgulari:
        score += min(18, 12 + 6 * (len(platform_disi_bulgulari) - 1))
    if telefonlar and (kapora_bulgulari or platform_disi_bulgulari or url_info["urls"] or price_info["level"] in ("critical", "high")):
        score += 8
    if hikaye_bulgulari:
        score += min(20, 10 * len(hikaye_bulgulari))
    if aciliyet_bulgulari:
        score += min(20, 8 * len(aciliyet_bulgulari))
    if kategori_risk_bulgulari:
        score += min(26, 14 * len(kategori_risk_bulgulari))

    # Kritik kombinasyon tabanları
    if url_info["sahte_escrow_linki"]:
        score = max(score, 90)
    if kapora_bulgulari and (ibanlar or price_info["level"] == "critical"):
        score = max(score, 85)
    if prompt_injection_bulgulari:
        score = max(score, 88)

    teknik_puan = max(0, min(100, score))

    # Okunabilir Türkçe özet bulgular
    ozet_bulgular: List[str] = []
    if price_info["level"] in ("critical", "high"):
        ozet_bulgular.append(price_info["label"])
    if url_info["sahte_escrow_linki"]:
        ozet_bulgular.append(
            "KRİTİK — Sahte Param Güvende / Taklit Platform Linki: "
            + ", ".join(url_info["sahte_escrow_url_listesi"])
        )
    if url_info["ip_urls"]:
        ozet_bulgular.append("Ham IP adresli şüpheli bağlantı: " + ", ".join(url_info["ip_urls"]))
    if url_info["shortened_urls"]:
        ozet_bulgular.append("Kısaltılmış (maskelenmiş) bağlantı: " + ", ".join(url_info["shortened_urls"]))
    if url_info["suspicious_tld_urls"]:
        ozet_bulgular.append("Şüpheli alan adı uzantısı: " + ", ".join(url_info["suspicious_tld_urls"]))
    if ibanlar:
        ozet_bulgular.append("IBAN numarası tespit edildi: " + ", ".join(ibanlar))
    if kapora_bulgulari:
        ozet_bulgular.append("Kapora / platform dışı ödeme tuzağı: " + ", ".join(kapora_bulgulari))
    if platform_disi_bulgulari:
        ozet_bulgular.append("Platform dışına çekme girişimi: " + ", ".join(platform_disi_bulgulari))
    if telefonlar:
        ozet_bulgular.append("Cep telefonu paylaşıldı: " + ", ".join(telefonlar))
    if hikaye_bulgulari:
        ozet_bulgular.append("Klasik dolandırıcılık hikâyesi: " + ", ".join(hikaye_bulgulari))
    if aciliyet_bulgulari:
        ozet_bulgular.append("Yapay kıtlık / acele baskısı: " + ", ".join(aciliyet_bulgulari))
    if kategori_risk_bulgulari:
        ozet_bulgular.append("Ürün/araç özel risk ifadesi: " + ", ".join(kategori_risk_bulgulari))
    if prompt_injection_bulgulari:
        ozet_bulgular.append(
            "KRİTİK — Prompt Injection / sistem manipülasyonu: "
            + ", ".join(prompt_injection_bulgulari)
        )

    has_technical_findings = bool(ozet_bulgular)

    return {
        "category": category or "Genel",
        "char_count": len(stripped),
        "word_count": len(stripped.split()) if stripped else 0,
        "bos_metin": bos_metin,
        "is_empty_or_too_short": bos_metin,
        "rastgele_metin": rastgele_metin,
        "is_gibberish": rastgele_metin,
        "price_info": price_info,
        "urls": url_info["urls"],
        "official_urls": url_info["official_urls"],
        "shortened_urls": url_info["shortened_urls"],
        "ip_urls": url_info["ip_urls"],
        "suspicious_tld_urls": url_info["suspicious_tld_urls"],
        "sahte_escrow_linki": url_info["sahte_escrow_linki"],
        "sahte_escrow_url_listesi": url_info["sahte_escrow_url_listesi"],
        "sahte_escrow_detaylari": url_info["sahte_escrow_detaylari"],
        "ibanlar": ibanlar,
        "ibans": ibanlar,
        "telefonlar": telefonlar,
        "phone_numbers": telefonlar,
        "kapora_bulgulari": kapora_bulgulari,
        "platform_disi_bulgulari": platform_disi_bulgulari,
        "hikaye_bulgulari": hikaye_bulgulari,
        "aciliyet_bulgulari": aciliyet_bulgulari,
        "kategori_risk_bulgulari": kategori_risk_bulgulari,
        "prompt_injection_bulgulari": prompt_injection_bulgulari,
        "prompt_injection_signals": prompt_injection_bulgulari,
        "highlighted_spans": highlighted_spans,
        "teknik_puan": teknik_puan,
        "technical_risk_score": teknik_puan,
        "ozet_bulgular": ozet_bulgular,
        "summary_bullets": ozet_bulgular,
        "has_technical_findings": has_technical_findings,
    }


# Geriye dönük uyumluluk takma adı
analyze_text = analyze_listing_technical
