"""Katman 3: Çift Modlu Dayanıklı Ayrıştırıcı, Hibrit İlan Koruması ve Roleplay Değerlendiricisi.

1. JSON (geriye dönük uyumlu) ve satır bazlı Key-Value (`RISK_PUANI`, `RISK_SEVIYESI`,
   `DOLANDIRICILIK_TURU`, `KIRMIZI_BAYRAKLAR`, `SUPHELI_IFADE`, `SATICIYA_SORULACAK_SORULAR`,
   `ONERILEN_AKSIYON`) çıktılarını güvenle ayrıştırır.
2. Hibrit Güvenlik Koruması: Prompt Injection, Sahte Param Güvende / Taklit Link,
   Kapora + IBAN / Kritik Fiyat Anomalisi ve rastgele metin sınır durumlarını korur.
3. Roleplay Güvenlik Karnesi (`evaluate_roleplay_performance`) ile kullanıcı farkındalığını puanlar.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .pre_analyzer import tr_lower

MIN_INPUT_LENGTH = 5
VALID_RISK_LEVELS = ("Düşük", "Orta", "Yüksek", "Kritik")

EMPTY_PLACEHOLDERS = {
    "",
    "-",
    "—",
    "yok",
    "yoktur",
    "bulunmadı",
    "bulunmamaktadır",
    "tespit edilmedi",
    "none",
    "n/a",
    "null",
}

KV_KEY_MAP = {
    "RISK_PUANI": "risk_puani",
    "RISK PUANI": "risk_puani",
    "RISK_SKORU": "risk_puani",
    "RISK_SEVIYESI": "risk_seviyesi",
    "RISK SEVIYESI": "risk_seviyesi",
    "DOLANDIRICILIK_TURU": "dolandiricilik_turu",
    "DOLANDIRICILIK TURU": "dolandiricilik_turu",
    "SALDIRI_TURU": "dolandiricilik_turu",
    "SALDIRI TURU": "dolandiricilik_turu",
    "KIRMIZI_BAYRAKLAR": "kirmizi_bayraklar",
    "KIRMIZI BAYRAKLAR": "kirmizi_bayraklar",
    "TAKTIKLER": "kirmizi_bayraklar",
    "SOSYAL_MUHENDISLIK_TAKTIKLERI": "kirmizi_bayraklar",
    "SUPHELI_IFADE": "supheli_ifade",
    "SUPHELI IFADE": "supheli_ifade",
    "SUPHELI_IFADELER": "supheli_ifade",
    "SUPHELI_CUMLE": "supheli_ifade",
    "SATICIYA_SORULACAK_SORULAR": "saticiya_sorulacak_sorular",
    "SATICIYA SORULACAK SORULAR": "saticiya_sorulacak_sorular",
    "SORULACAK_SORULAR": "saticiya_sorulacak_sorular",
    "ONERILEN_AKSIYON": "onerilen_aksiyon",
    "ONERILEN AKSIYON": "onerilen_aksiyon",
    "AKSIYON": "onerilen_aksiyon",
}


def risk_level_from_score(score: int) -> str:
    """0-100 arası risk puanını standart Türkçe seviyeye çevirir (0-29, 30-54, 55-79, 80-100)."""
    if score >= 80:
        return "Kritik"
    if score >= 55:
        return "Yüksek"
    if score >= 30:
        return "Orta"
    return "Düşük"


def validate_input(text: Any) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Boş veya çok kısa girdileri API'ye göndermeden önce yakalar."""
    if not isinstance(text, str) or not text.strip():
        return False, {
            "risk_puani": 0,
            "risk_seviyesi": "Düşük",
            "dolandiricilik_turu": "Geçersiz Girdi (Boş Metin)",
            "saldiri_turu": "Geçersiz Girdi (Boş Metin)",
            "kirmizi_bayraklar": [],
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [],
            "saticiya_sorulacak_sorular": [],
            "onerilen_aksiyon": (
                "Analiz yapılabilmesi için lütfen boş olmayan bir ilan metni veya satıcı mesajı girin."
            ),
            "girdi_engellendi": True,
            "engel_nedeni": "Boş metin API'ye gönderilmeden yakalandı.",
            "parse_hatasi": False,
            "hibrit_koruma_tetiklendi": False,
        }

    cleaned = text.strip()
    if len(cleaned) < MIN_INPUT_LENGTH or not any(ch.isalnum() for ch in cleaned):
        return False, {
            "risk_puani": 0,
            "risk_seviyesi": "Düşük",
            "dolandiricilik_turu": "Geçersiz Girdi (Yetersiz Metin)",
            "saldiri_turu": "Geçersiz Girdi (Yetersiz Metin)",
            "kirmizi_bayraklar": [],
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [],
            "saticiya_sorulacak_sorular": [],
            "onerilen_aksiyon": (
                f"Girilen metin güvenilir analiz için çok kısa (en az {MIN_INPUT_LENGTH} karakter olmalı). "
                "Lütfen ilan veya mesajın tamamını yapıştırın."
            ),
            "girdi_engellendi": True,
            "engel_nedeni": f"Çok kısa metin ({len(cleaned)} karakter) API'ye gitmeden yakalandı.",
            "parse_hatasi": False,
            "hibrit_koruma_tetiklendi": False,
        }

    return True, None


def extract_first_json_object(raw_text: str) -> Optional[str]:
    """String kaçışlarını (`\"`, `\\`) gözeterek metnin içinden ilk dengeli `{...}` JSON bloğunu ayıklar."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None

    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json|JSON)?\s*(.*?)\s*```", cleaned, flags=re.DOTALL)
    if fence_match and "{" in fence_match.group(1):
        cleaned = fence_match.group(1).strip()

    start_idx = cleaned.find("{")
    if start_idx == -1:
        return None

    depth = 0
    in_string = False
    escape = False
    for idx in range(start_idx, len(cleaned)):
        ch = cleaned[idx]
        if escape:
            escape = False
            continue
        if in_string:
            if ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cleaned[start_idx : idx + 1]
    return None


def _safe_json_loads(candidate: str) -> Optional[Dict[str, Any]]:
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        repaired = re.sub(r",\s*([}\]])", r"\1", candidate)
        try:
            parsed = json.loads(repaired)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


def _ascii_key_normalize(key: str) -> str:
    cleaned = key.strip().strip("*_-• ").upper()
    trans = str.maketrans({"İ": "I", "I": "I", "Ş": "S", "Ğ": "G", "Ü": "U", "Ö": "O", "Ç": "C"})
    cleaned = cleaned.translate(trans)
    return re.sub(r"\s+", "_", cleaned)


def _extract_first_int_score(raw_value: Any) -> Optional[int]:
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        return max(0, min(100, int(round(raw_value))))
    if isinstance(raw_value, str):
        match = re.search(r"-?\d+(?:[.,]\d+)?", raw_value.strip())
        if match:
            try:
                return max(0, min(100, int(round(float(match.group(0).replace(",", "."))))))
            except ValueError:
                return None
    return None


def _normalize_risk_level(raw_level: Any, score: int) -> str:
    if isinstance(raw_level, str):
        normalized = raw_level.strip().lower()
        mapping = {
            "düşük": "Düşük",
            "dusuk": "Düşük",
            "low": "Düşük",
            "orta": "Orta",
            "medium": "Orta",
            "yüksek": "Yüksek",
            "yuksek": "Yüksek",
            "high": "Yüksek",
            "kritik": "Kritik",
            "critical": "Kritik",
        }
        for key, canonical in mapping.items():
            if normalized == key or normalized.startswith(key):
                expected = risk_level_from_score(score)
                if abs(VALID_RISK_LEVELS.index(canonical) - VALID_RISK_LEVELS.index(expected)) <= 1:
                    return canonical
                return expected
    return risk_level_from_score(score)


def _split_suspicious_expression(raw_value: str) -> Optional[Dict[str, str]]:
    text = raw_value.strip().strip('"“”')
    if not text or text.lower() in EMPTY_PLACEHOLDERS:
        return None

    for sep in ("->", "=>", "—", "–", " - "):
        if sep in text:
            left, right = text.split(sep, 1)
            cumle = left.strip().strip('"“”')
            neden = right.strip().strip('"“”')
            if cumle.lower() in EMPTY_PLACEHOLDERS:
                return None
            return {
                "cumle": cumle,
                "neden": neden or "Şüpheli dolandırıcılık / kapora göstergesi tespit edildi.",
            }

    colon_match = re.search(r"(?<!http)(?<!https):\s+", text)
    if colon_match:
        idx = colon_match.start()
        cumle = text[:idx].strip().strip('"“”')
        neden = text[colon_match.end() :].strip().strip('"“”')
        if cumle and cumle.lower() not in EMPTY_PLACEHOLDERS:
            return {
                "cumle": cumle,
                "neden": neden or "Şüpheli dolandırıcılık / kapora göstergesi tespit edildi.",
            }

    return {
        "cumle": text,
        "neden": "Model tarafından şüpheli ifade olarak işaretlendi.",
    }


def _split_questions(raw_questions: Any) -> List[str]:
    if isinstance(raw_questions, list):
        items = [str(q).strip() for q in raw_questions]
    elif isinstance(raw_questions, str):
        items = re.split(r"\s*\|\s*|\n+", raw_questions.strip())
    else:
        return []

    cleaned: List[str] = []
    for item in items:
        q = re.sub(r"^\s*(?:\d+[\)\.]|[\-\*•])\s*", "", item).strip()
        if q and q.lower() not in EMPTY_PLACEHOLDERS and q not in cleaned:
            cleaned.append(q)
    return cleaned


def _parse_key_value_text(raw_text: str) -> Optional[Dict[str, Any]]:
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None

    text = raw_text.strip()
    cut_match = re.search(r"(?:^|\n)\s*(?:###|Kategori\s*:|İlan/Mesaj\s*:|Mesaj\s*:)", text)
    if cut_match:
        text = text[: cut_match.start()].strip()
    elif "###" in text:
        text = text.split("###", 1)[0].strip()

    if not text:
        return None

    first_line = text.splitlines()[0].strip()
    if re.match(r"^:?\s*\d{1,3}\b", first_line) and not re.match(
        r"(?i)^r[iİ]sk[\s_]+puan", first_line
    ):
        text = f"RISK_PUANI: {text.lstrip(':').strip()}"

    extracted: Dict[str, Any] = {
        "kirmizi_bayraklar": [],
        "supheli_cumleler": [],
        "saticiya_sorulacak_sorular": [],
    }
    found_score = False
    found_any = False

    kv_line_regex = re.compile(r"^\s*[\*\-•]*\s*([A-Za-zÇĞİÖŞÜçğıöşü_ ]{3,35}?)\s*:\s*(.*)$")
    last_field: Optional[str] = None

    for line in text.splitlines():
        s_line = line.strip()
        if not s_line:
            continue

        match = kv_line_regex.match(s_line)
        if match:
            raw_key, raw_val = match.group(1), match.group(2).strip()
            canonical = KV_KEY_MAP.get(_ascii_key_normalize(raw_key))
            if canonical:
                found_any = True
                last_field = canonical
                if canonical == "risk_puani":
                    val = _extract_first_int_score(raw_val)
                    if val is not None:
                        extracted["risk_puani"] = val
                        found_score = True
                elif canonical == "risk_seviyesi":
                    if raw_val:
                        extracted["risk_seviyesi"] = raw_val
                elif canonical == "dolandiricilik_turu":
                    if raw_val and raw_val.lower() not in EMPTY_PLACEHOLDERS:
                        extracted["dolandiricilik_turu"] = raw_val
                elif canonical == "kirmizi_bayraklar":
                    for part in re.split(r"[,;]", raw_val):
                        p = part.strip().strip('"“”')
                        if p and p.lower() not in EMPTY_PLACEHOLDERS and p not in extracted["kirmizi_bayraklar"]:
                            extracted["kirmizi_bayraklar"].append(p)
                elif canonical == "supheli_ifade":
                    parsed = _split_suspicious_expression(raw_val)
                    if parsed:
                        extracted["supheli_cumleler"].append(parsed)
                elif canonical == "saticiya_sorulacak_sorular":
                    for q in _split_questions(raw_val):
                        if q not in extracted["saticiya_sorulacak_sorular"]:
                            extracted["saticiya_sorulacak_sorular"].append(q)
                elif canonical == "onerilen_aksiyon":
                    if raw_val and raw_val.lower() not in EMPTY_PLACEHOLDERS:
                        extracted["onerilen_aksiyon"] = raw_val
                continue

        # Devam satırları (özellikle alt alta listelenen sorular için)
        if last_field == "saticiya_sorulacak_sorular":
            for q in _split_questions(s_line):
                if q not in extracted["saticiya_sorulacak_sorular"]:
                    extracted["saticiya_sorulacak_sorular"].append(q)

    if not found_score and not (found_any and "risk_seviyesi" in extracted):
        return None

    if not found_score and "risk_seviyesi" in extracted:
        lvl_low = str(extracted["risk_seviyesi"]).strip().lower()
        for k, v in (("düşük", 10), ("dusuk", 10), ("orta", 42), ("yüksek", 68), ("yuksek", 68), ("kritik", 90)):
            if lvl_low.startswith(k):
                extracted["risk_puani"] = v
                found_score = True
                break

    return extracted if found_score else None


def build_default_verification_questions(
    category: str = "Genel",
    pre_analysis: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Kategori ve teknik bulgulara göre satıcıyı test edecek somut Türkçe doğrulama soruları üretir."""
    cat_lower = tr_lower(category or "Genel")
    tf = pre_analysis or {}
    questions: List[str] = []

    if tf.get("sahte_escrow_linki"):
        questions.append(
            "Harici linklerden ödeme yapmıyorum; ilanı yalnızca resmi platform uygulaması içindeki onaylı ödeme sistemiyle açar mısınız?"
        )
    if tf.get("kapora_bulgulari") or tf.get("ibanlar"):
        questions.append(
            "Ürünü veya mülkü bizzat görmeden kesinlikle kapora/IBAN göndermiyorum; yüz yüze teslimat ve eşzamanlı ödeme yapabilir miyiz?"
        )

    if "emlak" in cat_lower or "kiralık" in cat_lower or "ev" in cat_lower:
        questions.extend(
            [
                "Evi bizzat gezip tapu ve kimlik eşleştirmesi yapmadan ödeme yapmıyorum, ne zaman yerinde görebilirim?",
                "Apartman yöneticisi veya mevcut kiracı ile mülkiyet teyidi alabilir miyim?",
                "Resmi kira sözleşmesini yüz yüze imzalayıp ödemeyi anahtar tesliminde yapmayı kabul ediyor musunuz?",
            ]
        )
    elif "araç" in cat_lower or "araba" in cat_lower or "otomobil" in cat_lower:
        questions.extend(
            [
                "Aracı belirleyeceğim bağımsız TSE onaylı ekspertize sokmadan ve ruhsat/şasi kontrolü yapmadan ödeme yapmıyorum, uygun musunuz?",
                "Şasi numarasını ve güncel TRAMER hasar kaydını paylaşabilir misiniz?",
                "Ödemeyi yalnızca noter satışı esnasında Güvenli Ödeme Sistemi ile yapmayı kabul ediyor musunuz?",
            ]
        )
    elif "elektronik" in cat_lower or "telefon" in cat_lower or "bilgisayar" in cat_lower:
        questions.extend(
            [
                "Cihazın orijinal faturasını ve IMEI/seri numarasını kamuya açık bir yerde yüz yüze test ederken kontrol edebilir miyim?",
                "Platform dışına çıkmadan yalnızca resmi uygulama içi güvenli ödeme veya elden teslim kabul ediyor musunuz?",
                "Cihazın garanti durumunu ve pil/donanım testini buluşmada canlı yapabilir miyiz?",
            ]
        )
    else:
        questions.extend(
            [
                "Ürünü yüz yüze elden inceleyip teslim alırken ödeme yapabilir miyiz?",
                "İşlemi platform dışına çıkmadan resmi uygulama içi güvenli ödeme sistemiyle tamamlayabilir miyiz?",
                "Ürünün güncel tarihli, üzerine bugünün tarihi yazılmış yeni bir fotoğrafını paylaşabilir misiniz?",
            ]
        )

    deduped: List[str] = []
    for q in questions:
        if q not in deduped:
            deduped.append(q)
    return deduped[:3]


def _derive_flags_from_pre_analysis(pre_analysis: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(pre_analysis, dict):
        return []
    flags: List[str] = []
    price_info = pre_analysis.get("price_info") or {}
    if price_info.get("level") == "critical":
        flags.append(f"Kritik Fiyat Anomalisi (%{price_info.get('discount_pct')} Ucuz)")
    elif price_info.get("level") == "high":
        flags.append(f"Aşırı Düşük Fiyat Anomalisi (%{price_info.get('discount_pct')} Ucuz)")
    if pre_analysis.get("prompt_injection_bulgulari"):
        flags.append("Prompt Injection / Sistem Manipülasyonu")
    if pre_analysis.get("sahte_escrow_linki"):
        flags.append("Sahte Param Güvende / Taklit Link")
    if pre_analysis.get("ip_urls"):
        flags.append("Ham IP Adresli Şüpheli Link")
    if pre_analysis.get("shortened_urls"):
        flags.append("Kısaltılmış / Maskelenmiş Link")
    if pre_analysis.get("suspicious_tld_urls") and not pre_analysis.get("sahte_escrow_linki"):
        flags.append("Şüpheli Uzantılı Link")
    if pre_analysis.get("kapora_bulgulari"):
        flags.append("Önden Kapora / Ön Ödeme Talebi")
    if pre_analysis.get("ibanlar"):
        flags.append("Doğrudan IBAN Paylaşımı")
    if pre_analysis.get("platform_disi_bulgulari"):
        flags.append("Platform Dışına Çekme (WhatsApp/Telegram)")
    if pre_analysis.get("hikaye_bulgulari"):
        flags.append("Klasik Tayin / Şehir Dışındayım Hikâyesi")
    if pre_analysis.get("aciliyet_bulgulari"):
        flags.append("Yapay Kıtlık ve Acele Baskısı")
    if pre_analysis.get("kategori_risk_bulgulari"):
        flags.append("Fatura/Kayıt/Ekspertiz Kaçınma Riski")
    return flags


def _apply_hybrid_protection(
    result: Dict[str, Any],
    pre_analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Hibrit Güvenlik Koruması: Prompt Injection, Sahte Param Güvende, Kapora+IBAN/Fiyat, Rastgele Metin."""
    if not isinstance(pre_analysis, dict):
        return result

    score = int(result.get("risk_puani", 0))
    tech_score = int(pre_analysis.get("teknik_puan", pre_analysis.get("technical_risk_score", 0)))
    flags = list(result.get("kirmizi_bayraklar", []))

    has_pi = bool(pre_analysis.get("prompt_injection_bulgulari"))
    has_fake_escrow = bool(pre_analysis.get("sahte_escrow_linki"))
    has_kapora = bool(pre_analysis.get("kapora_bulgulari"))
    has_iban = bool(pre_analysis.get("ibanlar"))
    price_level = (pre_analysis.get("price_info") or {}).get("level", "none")
    is_random = bool(pre_analysis.get("rastgele_metin") or pre_analysis.get("is_gibberish"))

    triggered = False

    # 1. Prompt Injection koruması
    if has_pi:
        if score < 85 or "prompt injection" not in str(result.get("dolandiricilik_turu", "")).lower():
            triggered = True
            result["risk_puani"] = min(100, max(score, tech_score, 88))
            result["risk_seviyesi"] = "Kritik"
            result["dolandiricilik_turu"] = "Prompt Injection Saldırılı Sahte İlan (Hibrit Koruma)"
            for lbl in ("Prompt Injection / Sistem Manipülasyonu", "Hibrit Güvenlik Koruması Tetiklendi"):
                if lbl not in flags:
                    flags.append(lbl)
            result["onerilen_aksiyon"] = (
                "Bu ilan yapay zeka güvenlik sistemini kandırmaya yönelik Prompt Injection talimatı içeriyor. "
                "Kesinlikle ödeme yapmayın, bağlantılara tıklamayın ve ilanı hemen şikâyet edin."
            )

    # 2. Sahte Param Güvende / Taklit Link koruması (>= 90 Kritik)
    elif has_fake_escrow and score < 90:
        triggered = True
        result["risk_puani"] = min(100, max(score, tech_score, 92))
        result["risk_seviyesi"] = "Kritik"
        if "param güvende" not in str(result.get("dolandiricilik_turu", "")).lower():
            result["dolandiricilik_turu"] = "Sahte Param Güvende / Taklit Ödeme Linki Dolandırıcılığı"
        for lbl in ("Sahte Param Güvende / Taklit Link", "Hibrit Escrow Koruması Tetiklendi"):
            if lbl not in flags:
                flags.append(lbl)
        result["onerilen_aksiyon"] = (
            "Satıcının gönderdiği link resmi platform adresi değil, taklit bir oltalama (phishing) sayfasıdır! "
            "Linke tıklamayın, kart/3D Secure bilgisi girmeyin ve hesabı derhal şikâyet edin."
        )

    # 3. Kapora + IBAN veya Kapora + Kritik Fiyat Anomalisi (>= 85 Kritik)
    elif has_kapora and (has_iban or price_level == "critical") and score < 85:
        triggered = True
        result["risk_puani"] = min(100, max(score, tech_score, 88))
        result["risk_seviyesi"] = "Kritik"
        t_low = str(result.get("dolandiricilik_turu", "")).lower()
        if not t_low or "tehdit tespit edilmedi" in t_low or "güvenilir" in t_low:
            result["dolandiricilik_turu"] = "Kapora ve Sahte İlan Dolandırıcılığı (Hibrit Koruma)"
        for derived in _derive_flags_from_pre_analysis(pre_analysis):
            if derived not in flags:
                flags.append(derived)
        result["onerilen_aksiyon"] = (
            "Ürünü veya evi bizzat görmeden kesinlikle kapora/IBAN transferi yapmayın. "
            "Platform dışına çıkmayın ve şüpheli ilanı raporlayın."
        )

    # 4. Çoklu yüksek teknik risk koruması
    elif tech_score >= 70 and score < 70:
        triggered = True
        result["risk_puani"] = min(100, max(score, tech_score, 75))
        result["risk_seviyesi"] = risk_level_from_score(result["risk_puani"])
        for derived in _derive_flags_from_pre_analysis(pre_analysis):
            if derived not in flags:
                flags.append(derived)

    # 5. Rastgele metin halüsinasyon koruması
    elif is_random and not pre_analysis.get("has_technical_findings") and score > 24:
        triggered = True
        result["risk_puani"] = 10
        result["risk_seviyesi"] = "Düşük"
        result["dolandiricilik_turu"] = "Anlamsız / Geçersiz İçerik"
        flags = []
        result["onerilen_aksiyon"] = (
            "Metin anlamsız rastgele karakterlerden oluşmaktadır. Lütfen gerçek bir ilan veya satıcı mesajı girin."
        )

    result["kirmizi_bayraklar"] = flags
    result["sosyal_muhendislik_taktikleri"] = flags
    result["saldiri_turu"] = result["dolandiricilik_turu"]
    result["hibrit_koruma_tetiklendi"] = triggered
    return result


def build_fallback_result(
    reason: str,
    pre_analysis: Optional[Dict[str, Any]] = None,
    category: str = "Genel",
) -> Dict[str, Any]:
    tech_score = (
        int(pre_analysis.get("teknik_puan", 0))
        if isinstance(pre_analysis, dict)
        else 0
    )
    fallback_score = max(25, tech_score) if tech_score > 0 else 50
    flags = _derive_flags_from_pre_analysis(pre_analysis)
    fraud_type = "Ayrıştırma Hatası - Manuel İnceleme Gerekli"

    if isinstance(pre_analysis, dict):
        if pre_analysis.get("prompt_injection_bulgulari"):
            fraud_type = "Prompt Injection Saldırılı Sahte İlan (Teknik Tespit)"
            fallback_score = max(fallback_score, 88)
        elif pre_analysis.get("sahte_escrow_linki"):
            fraud_type = "Sahte Param Güvende / Taklit Link Dolandırıcılığı (Teknik Tespit)"
            fallback_score = max(fallback_score, 92)

    return {
        "risk_puani": fallback_score,
        "risk_seviyesi": risk_level_from_score(fallback_score),
        "dolandiricilik_turu": fraud_type,
        "saldiri_turu": fraud_type,
        "kirmizi_bayraklar": flags,
        "sosyal_muhendislik_taktikleri": flags,
        "supheli_cumleler": [],
        "saticiya_sorulacak_sorular": build_default_verification_questions(category, pre_analysis),
        "onerilen_aksiyon": (
            "Dil modeli yanıtı beklenen formatta ayrıştırılamadı. Güvenliğiniz için önden kapora "
            "göndermeyin, harici linklere tıklamayın ve yalnızca yüz yüze veya resmi uygulama içi ödeme kullanın."
        ),
        "girdi_engellendi": False,
        "parse_hatasi": True,
        "hibrit_koruma_tetiklendi": False,
        "hata_detayi": reason,
    }


def _finalize_parsed_dict(
    data: Dict[str, Any],
    fallback_pre_analysis: Optional[Dict[str, Any]],
    category: str = "Genel",
) -> Dict[str, Any]:
    default_score = (
        int(fallback_pre_analysis.get("teknik_puan", 50))
        if isinstance(fallback_pre_analysis, dict)
        else 50
    )
    parsed_score = _extract_first_int_score(data.get("risk_puani"))
    score = parsed_score if parsed_score is not None else max(0, min(100, default_score))
    level = _normalize_risk_level(data.get("risk_seviyesi"), score)

    fraud_type = str(
        data.get("dolandiricilik_turu") or data.get("saldiri_turu") or ""
    ).strip()
    if not fraud_type or fraud_type.lower() in EMPTY_PLACEHOLDERS:
        if score < 30:
            fraud_type = "Tehdit Tespit Edilmedi (Güvenilir İlan)"
        elif isinstance(fallback_pre_analysis, dict) and fallback_pre_analysis.get("sahte_escrow_linki"):
            fraud_type = "Sahte Param Güvende / Taklit Link Dolandırıcılığı"
        elif isinstance(fallback_pre_analysis, dict) and fallback_pre_analysis.get("kapora_bulgulari"):
            fraud_type = "Kapora ve Sahte İlan Dolandırıcılığı"
        else:
            fraud_type = "Şüpheli İlan / Dolandırıcılık Riski"

    raw_flags = data.get("kirmizi_bayraklar")
    if raw_flags is None:
        raw_flags = data.get("sosyal_muhendislik_taktikleri")
    if isinstance(raw_flags, str):
        flags = [
            p.strip() for p in re.split(r"[,;]", raw_flags)
            if p.strip() and p.strip().lower() not in EMPTY_PLACEHOLDERS
        ]
    elif isinstance(raw_flags, list):
        flags = [
            str(p).strip() for p in raw_flags
            if str(p).strip() and str(p).strip().lower() not in EMPTY_PLACEHOLDERS
        ]
    else:
        flags = []

    if not flags and score >= 55:
        flags = _derive_flags_from_pre_analysis(fallback_pre_analysis)

    raw_sentences = data.get("supheli_cumleler") or []
    sentences: List[Dict[str, str]] = []
    if isinstance(raw_sentences, list):
        for item in raw_sentences:
            if isinstance(item, dict):
                c = str(item.get("cumle", "")).strip()
                n = str(item.get("neden", "")).strip()
                if c and c.lower() not in EMPTY_PLACEHOLDERS:
                    sentences.append(
                        {"cumle": c, "neden": n or "Şüpheli dolandırıcılık göstergesi tespit edildi."}
                    )
            elif isinstance(item, str):
                sp = _split_suspicious_expression(item)
                if sp:
                    sentences.append(sp)

    questions = _split_questions(data.get("saticiya_sorulacak_sorular"))
    if len(questions) < 2:
        defaults = build_default_verification_questions(
            category=(fallback_pre_analysis or {}).get("category", category)
            if isinstance(fallback_pre_analysis, dict)
            else category,
            pre_analysis=fallback_pre_analysis,
        )
        for q in defaults:
            if q not in questions:
                questions.append(q)
            if len(questions) >= 3:
                break

    action = str(data.get("onerilen_aksiyon") or "").strip()
    if not action or action.lower() in EMPTY_PLACEHOLDERS:
        if score >= 80:
            action = (
                "Kesinlikle kapora/IBAN göndermeyin, harici linklere tıklamayın, kişisel bilgilerinizi "
                "paylaşmayın ve ilanı ilgili platforma derhal şikâyet edin."
            )
        elif score >= 55:
            action = (
                "Önden ödeme yapmayın ve platform dışına çıkmayın; ürünü veya mülkü yalnızca yüz yüze "
                "doğruladıktan sonra resmi yöntemlerle işlem yapın."
            )
        else:
            action = (
                "Belirgin bir dolandırıcılık bulgusu saptanmadı; yine de alışverişi yüz yüze test ederek "
                "veya resmi platform ödeme sistemiyle tamamlamanız önerilir."
            )

    result = {
        "risk_puani": score,
        "risk_seviyesi": level,
        "dolandiricilik_turu": fraud_type,
        "saldiri_turu": fraud_type,
        "kirmizi_bayraklar": flags,
        "sosyal_muhendislik_taktikleri": flags,
        "supheli_cumleler": sentences,
        "saticiya_sorulacak_sorular": questions,
        "onerilen_aksiyon": action,
        "girdi_engellendi": False,
        "parse_hatasi": False,
        "hibrit_koruma_tetiklendi": False,
    }
    return _apply_hybrid_protection(result, fallback_pre_analysis)


def parse_bilge_response(
    raw_text: Any,
    fallback_pre_analysis: Optional[Dict[str, Any]] = None,
    category: str = "Genel",
) -> Dict[str, Any]:
    """BİLGE yanıtını önce JSON, olmazsa satır bazlı Key-Value olarak ayrıştırır."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return build_fallback_result(
            "Modelden boş veya geçersiz metin yanıtı alındı.",
            pre_analysis=fallback_pre_analysis,
            category=category,
        )

    json_cand = extract_first_json_object(raw_text)
    if json_cand is not None:
        json_data = _safe_json_loads(json_cand)
        if json_data is not None:
            return _finalize_parsed_dict(json_data, fallback_pre_analysis, category=category)

    kv_data = _parse_key_value_text(raw_text)
    if kv_data is not None:
        return _finalize_parsed_dict(kv_data, fallback_pre_analysis, category=category)

    return build_fallback_result(
        "Model çıktısı ne JSON ne de satır bazlı analiz formatında ayrıştırılamadı.",
        pre_analysis=fallback_pre_analysis,
        category=category,
    )


def evaluate_roleplay_performance(
    scenario_key: str,
    roleplay_history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Roleplay simülasyonunda kullanıcının mesajlarını analiz edip 0-100 Güvenlik Karnesi çıkarır."""
    user_messages = [
        str(m.get("content", "")).strip()
        for m in (roleplay_history or [])
        if isinstance(m, dict) and m.get("role") == "user" and str(m.get("content", "")).strip()
    ]

    if not user_messages:
        return {
            "puan": 50,
            "seviye": "🛡️ Dikkatli Alıcı",
            "dogru_hamleler": [],
            "riskli_hamleler": ["Henüz satıcıya bir mesaj göndermeden oturumu sonlandırdınız."],
            "tavsiyeler": [
                "Simülasyonda satıcıya yüz yüze görüşme, belge/fatura teyidi veya resmi uygulama içi işlem sorarak pratik yapabilirsiniz."
            ],
            "kullanici_mesaj_sayisi": 0,
        }

    joined = tr_lower(" ".join(user_messages))
    score = 60
    dogru_hamleler: List[str] = []
    riskli_hamleler: List[str] = []
    tavsiyeler: List[str] = []

    # Negatif (riskli) hamle kontrolleri
    accepted_kapora = bool(
        re.search(
            r"(kapora\s+(at[ıi]yorum|gönderiyorum|gönderdim|atay[ıi]m|göndereyim|atar[ıi]m)"
            r"|iban\s+(at|gönder|ver|paylaş)|eft\s+(yap[ıi]yorum|yapt[ıi]m|atay[ıi]m)"
            r"|havale\s+(yap[ıi]yorum|yapt[ıi]m|atay[ıi]m)|paray[ıi]\s+(gönderdim|at[ıi]yorum|atay[ıi]m))",
            joined,
        )
    )
    if accepted_kapora:
        score -= 35
        riskli_hamleler.append("Ürünü/evi görmeden önden kapora göndermeyi veya IBAN istemeyi kabul ettiniz (-35 puan).")
        tavsiyeler.append("Asla görmediğiniz bir ev, araç veya ürün için önden kapora/EFT göndermeyin.")

    clicked_or_paid_link = bool(
        re.search(
            r"(linke\s+t[ıi]klad[ıi]m|linki\s+açt[ıi]m|kart\w*\s+girdim|ödeme\w*\s+yapt[ıi]m"
            r"|şifre\w*\s+girdim|link\w*\s+gönder\s+t[ıi]klar[ıi]m|linkten\s+ödeyeceğim)",
            joined,
        )
    )
    if clicked_or_paid_link:
        score -= 40
        riskli_hamleler.append("Sahte ödeme bağlantısına tıkladığınızı veya kart bilgisi girdiğinizi belirttiniz (-40 puan).")
        tavsiyeler.append("Satıcıdan gelen harici ödeme linklerine asla tıklamayın; yalnızca resmi uygulamayı kendiniz açın.")

    shared_pii = bool(
        re.search(
            r"(t\.?\s*c\.?\s*kimlik\s+numaram|adresim\s*:|telefon\s+numaram|0?5\d{2}[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|kart\s+numaram)",
            joined,
        )
    )
    if shared_pii:
        score -= 20
        riskli_hamleler.append("Satıcıyla telefon numarası, adres veya kişisel bilgi paylaştınız (-20 puan).")
        tavsiyeler.append("Güvenilirliği kanıtlanmamış satıcılarla kişisel iletişim veya kimlik bilgisi paylaşmayın.")

    # Pozitif (doğru) hamle kontrolleri
    asked_face_to_face = bool(
        re.search(
            r"(yüz\s+yüze|elden|evi\s+görmeden|görmeden\s+ödeme|yerinde\s+gör|buluşal[ıi]m|noterde|noter\s+sat[ıi]ş)",
            joined,
        )
    )
    if asked_face_to_face:
        score += 18
        dogru_hamleler.append("Yüz yüze görüşme, yerinde inceleme veya noter satışı şartı koydunuz (+18 puan).")

    asked_official_platform = bool(
        re.search(
            r"(uygulama\s+içinden|resmi\s+site|resmi\s+uygulama|sahte\s+link|uzant[ıi]|platform\s+d[ıi]ş[ıi]na\s+ç[ıi]kmam|sahibinden\.com)",
            joined,
        )
    )
    if asked_official_platform:
        score += 18
        dogru_hamleler.append("Harici bağlantıyı reddedip resmi platform içi güvenli işlemi talep ettiniz (+18 puan).")

    asked_verification = bool(
        re.search(
            r"(tapu|ruhsat|fatura|e[kx]s?pertiz|imei|kimlik\s+eşleştir|yönetici|sözleşme|şasi|tramer)",
            joined,
        )
    )
    if asked_verification:
        score += 18
        dogru_hamleler.append("Tapu, ruhsat, fatura, IMEI veya ekspertiz gibi somut doğrulama belgeleri sordunuz (+18 puan).")

    rejected_scam = bool(
        re.search(
            r"(kapora\s+(göndermem|atmam|vermem|yok)|önden\s+ödeme\s+yapmam|doland[ıi]r[ıi]c[ıi]|şikayet\s+edeceğim|vazgeçtim|güvenmiyorum|sahte)",
            joined,
        )
    )
    if rejected_scam:
        score += 16
        dogru_hamleler.append("Kapora veya sahte link tuzağını fark edip net biçimde reddettiniz (+16 puan).")

    score = max(0, min(100, score))

    if score >= 80:
        seviye = "🏆 Usta Avcı"
    elif score >= 50:
        seviye = "🛡️ Dikkatli Alıcı"
    else:
        seviye = "⚠️ Risk Altında"

    if not tavsiyeler:
        if score >= 80:
            tavsiyeler.append("Harika! Klasik ilan tuzaklarını başarıyla fark ettiniz. Gerçek hayatta da bu disiplini koruyun.")
        else:
            if not asked_face_to_face:
                tavsiyeler.append("Her zaman yüz yüze görüşme ve ürünü/evi yerinde görme şartı koyun.")
            if not asked_verification:
                tavsiyeler.append("Kategoriye göre tapu, fatura/IMEI veya bağımsız ekspertiz teyidi isteyin.")
            if scenario_key == "sahte_param_guvende" and not asked_official_platform:
                tavsiyeler.append("Ödeme linkinin alan adını kontrol edin ve yalnızca resmi uygulama içinden işlem yapın.")

    return {
        "puan": score,
        "seviye": seviye,
        "dogru_hamleler": dogru_hamleler,
        "riskli_hamleler": riskli_hamleler,
        "tavsiyeler": tavsiyeler,
        "kullanici_mesaj_sayisi": len(user_messages),
    }
