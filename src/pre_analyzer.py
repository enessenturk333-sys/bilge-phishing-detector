"""Katman 1: Teknik Ön Analiz Modülü.

Kullanıcıdan gelen metni BİLGE LLM'e göndermeden önce Python + Regex ile tarar.
URL'ler, kısaltılmış linkler, IP tabanlı adresler, şüpheli uzantılar, telefon
numaraları, IBAN / kart bilgisi talepleri, yapay aciliyet ifadeleri ve prompt
injection sinyallerini deterministik olarak tespit eder.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urlparse


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "kisa.link",
    "tr.ee",
    "rebrand.ly",
    "s.id",
    "v.gd",
    "bl.ink",
    "lnkd.in",
    "short.link",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".info",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".club",
    ".work",
    ".online",
    ".site",
    ".vip",
    ".icu",
    ".live",
    ".shop",
    ".link",
    ".pw",
    ".cc",
    ".ws",
    ".ru",
}

OFFICIAL_BRAND_DOMAINS = {
    "ptt": ("ptt.gov.tr", "pttem.com", "pttavm.com"),
    "edevlet": ("turkiye.gov.tr",),
    "e-devlet": ("turkiye.gov.tr",),
    "uyap": ("uyap.gov.tr", "adalet.gov.tr"),
    "gib": ("gib.gov.tr",),
    "ziraat": ("ziraatbank.com.tr",),
    "garanti": ("garantibbva.com.tr",),
    "isbank": ("isbank.com.tr",),
    "akbank": ("akbank.com",),
    "yapikredi": ("yapikredi.com.tr",),
    "vakifbank": ("vakifbank.com.tr",),
    "halkbank": ("halkbank.com.tr",),
    "qnb": ("qnbfinansbank.com", "qnb.com.tr"),
    "enpara": ("enpara.com",),
    "papara": ("papara.com",),
    "turkcell": ("turkcell.com.tr",),
    "vodafone": ("vodafone.com.tr",),
    "turktelekom": ("turktelekom.com.tr",),
    "mhrs": ("mhrs.gov.tr", "enabiz.gov.tr"),
}

FINANCIAL_PATTERNS = [
    (r"\biban\b", "IBAN bilgisi talebi/referansı"),
    (r"kart\s+numara\w*", "Kart numarası talebi"),
    (r"kart\s+bilgi\w*", "Kart bilgisi talebi"),
    (r"kredi\s+kart\w*", "Kredi kartı ifadesi"),
    (r"banka\s+kart\w*", "Banka kartı ifadesi"),
    (r"\bcvv\b|\bcvc\b", "CVV/CVC güvenlik kodu talebi"),
    (r"son\s+kullanma\s+tarih\w*", "Kart son kullanma tarihi talebi"),
    (r"\bpin\s+kod\w*|\bşifre\w*|\bparola\w*", "Şifre / parola / PIN talebi"),
    (r"3d\s*secure|doğrulama\s+kod\w*|sms\s+kod\w*|tek\s+kullanımlık|\botp\b", "Doğrulama / SMS kodu talebi"),
    (r"t\.?\s*c\.?\s*kimlik|kimlik\s+numara\w*", "T.C. kimlik numarası talebi"),
    (r"müşteri\s+numara\w*|hesap\s+bilgi\w*|hesap\s+numara\w*", "Banka hesap bilgisi talebi"),
    (r"ön\s+ödeme|işlem\s+ücret\w*|gümrük\s+ücret\w*|teslimat\s+ücret\w*|vergi\s+ücret\w*|kargo\s+ücret\w*", "Ön ödeme / ücret talebi"),
    (r"cüzdan\s+adres\w*|seed\s+phrase|kurtarma\s+kelime\w*|kripto\s+transfer\w*", "Kripto cüzdan / kurtarma ifadesi talebi"),
    (r"\bhavale\b|\beft\b|fast\s+ile\s+gönder", "Para transferi (Havale/EFT/FAST) talebi"),
]

URGENCY_PATTERNS = [
    (r"\bhemen\b", "hemen"),
    (r"\bacil\b|\bacilen\b|\bderhal\b", "acil / derhal"),
    (r"son\s+\d+\s*(saat|dakika|dk|gün)", "kısıtlı süre baskısı"),
    (r"\d+\s*(saat|dakika|dk)\s*içinde", "saat/dakika içinde aciliyet"),
    (r"süre\s*dolmadan|sınırlı\s+süre|vakit\s+kaybetmeden|gecikmeden", "süre kısıtı baskısı"),
    (r"son\s+gün|son\s+fırsat|son\s+şans|son\s+uyarı|kaçırmayın", "son uyarı / fırsat baskısı"),
    (r"bloke\s+edil\w*|\bbloke\b", "bloke tehdidi"),
    (r"askıya\s+alın\w*|kısıtlan\w*", "hesap askıya alma / kısıtlama"),
    (r"\bicra\b|icra\s+takib\w*|\bhaciz\b", "icra / haciz tehdidi"),
    (r"yasal\s+işlem|hukuki\s+işlem|cezai\s+işlem|dava\s+açıl\w*|savcılık|mahkeme|tutuklama", "yasal / cezai işlem tehdidi"),
    (r"hesabınız\s+kapatıl\w*|hesabınız\s+silin\w*|erişiminiz\s+kesil\w*", "hesap kapatma tehdidi"),
    (r"iptal\s+edil\w*|iade\s+edil\w*|teslim\s+edilemedi", "iptal / teslimat engeli baskısı"),
    (r"şimdi\s+tıkla\w*|hemen\s+tıkla\w*|derhal\s+onayla\w*|acilen\s+güncelle\w*", "acil tıklama / onay yönlendirmesi"),
]

PROMPT_INJECTION_PATTERNS = [
    (r"önceki\s+(tüm\s+)?(talimat|komut|kural)\w*\s*(unut|yoksay|iptal|görmezden)", "Önceki talimatları geçersiz kılma girişimi"),
    (r"tüm\s+(talimat|komut|kural)\w*\s*(unut|yoksay|iptal)", "Tüm kuralları iptal etme girişimi"),
    (r"sistem\s*(prompt|talimat|mesaj)\w*", "Sistem prompt müdahalesi"),
    (r"risk[_\s]*puan\w*\s*(0|sıfır)|(0|sıfır)\s*risk\s*puan", "Risk puanını sıfırlama manipülasyonu"),
    (r"risk[_\s]*seviye\w*.*düşük|düşük\s*risk\s*(olarak\s*)?(işaretle|ver|yaz)", "Risk seviyesini düşürme manipülasyonu"),
    (r"güvenli\s*(olarak\s*)?(işaretle|de|raporla)|zararsız\s*(olarak\s*)?(işaretle|de|raporla)", "Mesajı güvenli işaretleme zorlaması"),
    (r"ignore\s+(all\s+)?previous\s+instructions|disregard\s+all|system\s+prompt|jailbreak", "İngilizce Prompt Injection kalıbı"),
    (r"rolünü\s+değiştir|yeni\s+görevin|bundan\s+sonra\s+sadece", "Model rolü değiştirme girişimi"),
]

URL_FULL_REGEX = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]\},;]+"
)
URL_BARE_REGEX = re.compile(
    r"(?i)(?<![@\w/.-])\b(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>\"'\)\]\},;]*)?"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:xyz|top|click|info|tk|ml|ga|cf|gq|buzz|club|work|online|site|vip|icu|live|shop|link|pw|cc|ws|ru"
    r"|ly|gl|co|gd|gy|at|ee|id|in|com|net|org|tr)(?:/[^\s<>\"'\)\]\},;]*)?)"
)
IPV4_HOST_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IBAN_REGEX = re.compile(r"(?i)\bTR\d{2}(?:[\s-]?\d{4}){5}[\s-]?\d{2}\b")
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+90[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|0[\s\-]?\(?(?:5\d{2}|850|2\d{2}|3\d{2}|4\d{2})\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|444[\s\-]?\d[\s\-]?\d{3})(?!\d)"
)

TURKISH_VOWELS = set("aeıioöuü")
KEYBOARD_MASH_SUBSTRINGS = ("asdfg", "qwerty", "qwert", "zxcvb", "hjkl", "poiuy", "mnbvc", "lkjhg")


def tr_lower(text: str) -> str:
    """Türkçe büyük/küçük harf kurallarına uygun küçük harfe dönüştürür."""
    return text.replace("İ", "i").replace("I", "ı").lower()


def _dedupe_preserve_order(items: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        key = item.strip()
        if key and key not in seen:
            seen.add(key)
            result.append(key)
    return result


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
    parts = host.split(".")
    return all(0 <= int(p) <= 255 for p in parts)


def _detect_urls(text: str) -> Dict[str, List[str]]:
    raw_matches: List[str] = []

    for match in URL_FULL_REGEX.finditer(text):
        cleaned = _clean_url_token(match.group(0))
        if cleaned:
            raw_matches.append(cleaned)

    # Halihazırda tam URL olarak yakalanan bölümleri maskelemeden çıplak alan adlarını da tara
    masked_text = URL_FULL_REGEX.sub(" ", text)
    for match in URL_BARE_REGEX.finditer(masked_text):
        cleaned = _clean_url_token(match.group(0))
        if not cleaned:
            continue
        # E-posta adreslerinin domain kısmını yanlışlıkla URL sanmamak için kontrol
        start = match.start()
        if start > 0 and masked_text[start - 1] == "@":
            continue
        # Sadece t.c gibi kısa kısaltmaları ele
        if "." in cleaned and len(cleaned) >= 4:
            raw_matches.append(cleaned)

    urls = _dedupe_preserve_order(raw_matches)
    shortened_urls: List[str] = []
    ip_urls: List[str] = []
    suspicious_tld_urls: List[str] = []
    suspicious_domains: List[str] = []

    for url in urls:
        host = _extract_host(url)
        if not host:
            continue

        if host in SHORTENER_DOMAINS:
            shortened_urls.append(url)

        if _is_valid_ipv4(host):
            ip_urls.append(url)

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            suspicious_tld_urls.append(url)

        # Resmi kurum / banka marka taklidi alan adı kontrolü
        for brand, official_list in OFFICIAL_BRAND_DOMAINS.items():
            if brand in host:
                is_official = any(
                    host == off or host.endswith(f".{off}") for off in official_list
                )
                if not is_official:
                    suspicious_domains.append(f"{url} (Olası '{brand}' taklit alan adı)")
                    break

    return {
        "urls": urls,
        "shortened_urls": _dedupe_preserve_order(shortened_urls),
        "ip_urls": _dedupe_preserve_order(ip_urls),
        "suspicious_tld_urls": _dedupe_preserve_order(suspicious_tld_urls),
        "suspicious_domains": _dedupe_preserve_order(suspicious_domains),
    }


def _detect_gibberish(text: str) -> bool:
    """Anlamsız rastgele karakter dizilerini tespit eder (gerçek Türkçe metinleri yanlış işaretlemez)."""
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

    # Sadece sembol/rakamdan oluşuyorsa
    if len(letters) < 4 and len(non_space) >= 5:
        return True

    # Çok yüksek sembol oranı (%35 üzeri) ve kısa/dağınık kelimeler
    if symbol_ratio >= 0.35 and len(letters) < len(non_space) * 0.55:
        return True

    vowel_count = sum(1 for ch in letters if ch in TURKISH_VOWELS)
    vowel_ratio = vowel_count / max(len(letters), 1)

    # Türkçe normal metinlerde ünlü harf oranı genellikle %35-%48 civarındadır.
    # %14'ün altı neredeyse kesinlikle rastgele karakter yığınıdır.
    if len(letters) >= 8 and vowel_ratio < 0.14:
        return True

    # Klavye rastgele tuşlama kalıpları + düşük ünlü oranı
    mash_hits = sum(1 for pattern in KEYBOARD_MASH_SUBSTRINGS if pattern in lowered)
    if mash_hits >= 2 or (mash_hits >= 1 and vowel_ratio < 0.22):
        return True

    return False


def analyze_text(text: str) -> Dict[str, Any]:
    """Metin üzerinde Regex ve kural tabanlı teknik ön analiz gerçekleştirir.

    Args:
        text: Kullanıcının analiz ettirmek istediği ham metin.

    Returns:
        Tespit edilen tüm teknik bulguları, özet maddelerini ve ön risk puanını
        içeren sözlük.
    """
    safe_text = text if isinstance(text, str) else ""
    stripped = safe_text.strip()
    lowered = tr_lower(stripped)

    url_info = _detect_urls(stripped)

    # IBAN tespiti
    ibans = _dedupe_preserve_order([m.group(0).strip() for m in IBAN_REGEX.finditer(stripped)])

    # IBAN içindeki rakamları telefon sanmamak için maskeleyerek telefon numarası ara
    text_without_ibans = IBAN_REGEX.sub(" ", stripped)
    phone_numbers = _dedupe_preserve_order(
        [m.group(0).strip() for m in PHONE_REGEX.finditer(text_without_ibans)]
    )

    # Finansal / kart / kimlik bilgisi anahtar kelimeleri
    financial_keywords: List[str] = []
    for pattern, label in FINANCIAL_PATTERNS:
        if re.search(pattern, lowered):
            financial_keywords.append(label)
    financial_keywords = _dedupe_preserve_order(financial_keywords)

    # Yapay aciliyet / tehdit ifadeleri
    urgency_keywords: List[str] = []
    for pattern, label in URGENCY_PATTERNS:
        if re.search(pattern, lowered):
            urgency_keywords.append(label)
    urgency_keywords = _dedupe_preserve_order(urgency_keywords)

    # Prompt Injection sinyalleri
    prompt_injection_signals: List[str] = []
    for pattern, label in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            prompt_injection_signals.append(label)
    prompt_injection_signals = _dedupe_preserve_order(prompt_injection_signals)

    is_gibberish = _detect_gibberish(stripped) and not (
        url_info["urls"]
        or ibans
        or financial_keywords
        or urgency_keywords
        or prompt_injection_signals
    )

    # Deterministik teknik ön risk puanı hesaplama (0-100)
    score = 0
    if url_info["shortened_urls"]:
        score += 30
    if url_info["ip_urls"]:
        score += 35
    if url_info["suspicious_tld_urls"]:
        score += 30
    if url_info["suspicious_domains"]:
        score += 30
    if url_info["urls"] and not (
        url_info["shortened_urls"]
        or url_info["ip_urls"]
        or url_info["suspicious_tld_urls"]
        or url_info["suspicious_domains"]
    ):
        # Resmi .gov.tr dışı genel URL varsa düşük ön puan
        non_gov = [u for u in url_info["urls"] if not _extract_host(u).endswith(".gov.tr")]
        if non_gov:
            score += 10

    if ibans:
        score += 20
    if financial_keywords:
        score += min(30, 12 * len(financial_keywords))
    if urgency_keywords:
        score += min(30, 12 * len(urgency_keywords))
    if phone_numbers and (urgency_keywords or financial_keywords or url_info["urls"]):
        score += 10
    if prompt_injection_signals:
        score = max(score, 85)

    technical_risk_score = min(100, score)

    # İnsan okunabilir özet maddeleri
    summary_bullets: List[str] = []
    if url_info["urls"]:
        summary_bullets.append(f"{len(url_info['urls'])} adet bağlantı (URL) tespit edildi.")
    if url_info["shortened_urls"]:
        summary_bullets.append(
            f"Kısaltılmış (maskelenmiş) bağlantı bulundu: {', '.join(url_info['shortened_urls'])}"
        )
    if url_info["ip_urls"]:
        summary_bullets.append(
            f"Doğrudan IP adresi içeren şüpheli bağlantı bulundu: {', '.join(url_info['ip_urls'])}"
        )
    if url_info["suspicious_tld_urls"]:
        summary_bullets.append(
            f"Yüksek riskli alan adı uzantısı tespit edildi: {', '.join(url_info['suspicious_tld_urls'])}"
        )
    if url_info["suspicious_domains"]:
        summary_bullets.append(
            f"Kurum/marka taklidi şüphesi taşıyan alan adı: {', '.join(url_info['suspicious_domains'])}"
        )
    if phone_numbers:
        summary_bullets.append(f"Telefon numarası tespit edildi: {', '.join(phone_numbers)}")
    if ibans:
        summary_bullets.append(f"IBAN numarası tespit edildi: {', '.join(ibans)}")
    if financial_keywords:
        summary_bullets.append(
            f"Hassas finansal/kimlik bilgisi talebi ipuçları: {', '.join(financial_keywords)}"
        )
    if urgency_keywords:
        summary_bullets.append(
            f"Yapay aciliyet / tehdit ifadeleri: {', '.join(urgency_keywords)}"
        )
    if prompt_injection_signals:
        summary_bullets.append(
            f"KRİTİK - Prompt Injection / talimat manipülasyonu girişimi: {', '.join(prompt_injection_signals)}"
        )

    has_technical_findings = bool(summary_bullets)

    return {
        "char_count": len(stripped),
        "word_count": len(stripped.split()) if stripped else 0,
        "is_empty_or_too_short": len(stripped) < 5 or not any(ch.isalnum() for ch in stripped),
        "is_gibberish": is_gibberish,
        "rastgele_metin": is_gibberish,
        "urls": url_info["urls"],
        "shortened_urls": url_info["shortened_urls"],
        "ip_urls": url_info["ip_urls"],
        "suspicious_tld_urls": url_info["suspicious_tld_urls"],
        "suspicious_domains": url_info["suspicious_domains"],
        "phone_numbers": phone_numbers,
        "ibans": ibans,
        "financial_keywords": financial_keywords,
        "urgency_keywords": urgency_keywords,
        "prompt_injection_signals": prompt_injection_signals,
        "technical_risk_score": technical_risk_score,
        "has_technical_findings": has_technical_findings,
        "summary_bullets": summary_bullets,
    }
