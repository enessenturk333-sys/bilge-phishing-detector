"""Katman 3: Çift Modlu Dayanıklı Ayrıştırıcı (JSON + Satır Bazlı Key-Value) ve Hibrit Koruma.

1. Öncelik 1: İlk dengeli `{...}` JSON nesnesini string kaçışlarını gözeterek ayıklar.
2. Öncelik 2: Geçerli JSON yoksa `Bilge-9B-base` satır bazlı Key-Value (`RISK_PUANI:`,
   `RISK_SEVIYESI:`, `SALDIRI_TURU:`, `TAKTIKLER:`, `SUPHELI_IFADE:`, `ONERILEN_AKSIYON:`)
   çıktısını ayrıştırır; en az `RISK_PUANI` okunduysa `parse_hatasi=False` döner ve eksik
   yan alanları `pre_analyzer` bulgularıyla anlamlı Türkçe olarak tamamlar.
3. Hibrit Güvenlik Koruması: Prompt Injection, çoklu kritik oltalama bulgusu ve anlamsız
   rastgele karakter girdilerini (`rastgele_metin`) korur.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple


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
    "SALDIRI_TURU": "saldiri_turu",
    "SALDIRI TURU": "saldiri_turu",
    "TAKTIKLER": "taktikler",
    "SOSYAL_MUHENDISLIK_TAKTIKLERI": "taktikler",
    "SUPHELI_IFADE": "supheli_ifade",
    "SUPHELI IFADE": "supheli_ifade",
    "SUPHELI_IFADELER": "supheli_ifade",
    "SUPHELI_CUMLE": "supheli_ifade",
    "SUPHELI_CUMLELER": "supheli_ifade",
    "ONERILEN_AKSIYON": "onerilen_aksiyon",
    "ONERILEN AKSIYON": "onerilen_aksiyon",
    "AKSIYON": "onerilen_aksiyon",
}


def risk_level_from_score(score: int) -> str:
    """0-100 arası risk puanını standart Türkçe risk seviyesine dönüştürür.

    Ölçek: 0-29: Düşük, 30-54: Orta, 55-79: Yüksek, 80-100: Kritik.
    """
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
            "saldiri_turu": "Geçersiz Girdi (Boş Metin)",
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [],
            "onerilen_aksiyon": (
                "Analiz yapılabilmesi için lütfen boş olmayan bir SMS, e-posta veya "
                "mesaj metni girin."
            ),
            "girdi_engellendi": True,
            "engel_nedeni": "Boş metin API'ye gönderilmeden yakalandı.",
            "parse_hatasi": False,
        }

    cleaned = text.strip()
    if len(cleaned) < MIN_INPUT_LENGTH or not any(ch.isalnum() for ch in cleaned):
        return False, {
            "risk_puani": 0,
            "risk_seviyesi": "Düşük",
            "saldiri_turu": "Geçersiz Girdi (Yetersiz Metin)",
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [],
            "onerilen_aksiyon": (
                f"Girilen metin güvenilir bir analiz için çok kısa (en az {MIN_INPUT_LENGTH} "
                "karakter olmalıdır). Lütfen mesajın tamamını yapıştırın."
            ),
            "girdi_engellendi": True,
            "engel_nedeni": f"Çok kısa veya alfasayısal karakter içermeyen metin ({len(cleaned)} karakter) yakalandı.",
            "parse_hatasi": False,
        }

    return True, None


def extract_first_json_object(raw_text: str) -> Optional[str]:
    """Metnin içinden string kaçışlarını (`\"`, `\\`) gözeterek ilk dengeli `{...}` bloğunu ayıklar."""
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
    """Türkçe karakterleri ve markdown süslemelerini temizleyerek standart anahtar adına çevirir."""
    cleaned = key.strip().strip("*_-• ").upper()
    trans = str.maketrans(
        {
            "İ": "I",
            "I": "I",
            "Ş": "S",
            "Ğ": "G",
            "Ü": "U",
            "Ö": "O",
            "Ç": "C",
        }
    )
    cleaned = cleaned.translate(trans)
    cleaned = re.sub(r"\s+", "_", cleaned)
    return cleaned


def _extract_first_int_score(raw_value: Any) -> Optional[int]:
    """`90`, `90/100`, `90 (Kritik)`, `%90` gibi metinlerden ilk geçerli sayıyı [0, 100] aralığında alır."""
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        return max(0, min(100, int(round(raw_value))))
    if isinstance(raw_value, str):
        match = re.search(r"-?\d+(?:[.,]\d+)?", raw_value.strip())
        if match:
            try:
                num = float(match.group(0).replace(",", "."))
                return max(0, min(100, int(round(num))))
            except ValueError:
                return None
    return None


def _coerce_score(raw_score: Any, fallback_score: int) -> int:
    parsed = _extract_first_int_score(raw_score)
    if parsed is not None:
        return parsed
    return max(0, min(100, fallback_score))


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
    """`SUPHELI_IFADE` satırını `->`, `—`, `–`, ` - ` veya `:` ayraçlarıyla (cumle, neden) ayırır."""
    text = raw_value.strip().strip('"“”')
    if not text or text.lower() in EMPTY_PLACEHOLDERS:
        return None

    # 1. Açık yönlü veya tireli ayraçlar (URL içindeki ':' ile çakışmaz)
    for sep in ("->", "=>", "—", "–", " - "):
        if sep in text:
            left, right = text.split(sep, 1)
            cumle = left.strip().strip('"“”')
            neden = right.strip().strip('"“”')
            if cumle.lower() in EMPTY_PLACEHOLDERS:
                return None
            return {
                "cumle": cumle,
                "neden": neden or "Şüpheli sosyal mühendislik veya oltalama göstergesi tespit edildi.",
            }

    # 2. Tek ':' ayracı (http:// veya https:// içindeki iki noktayı atlayarak)
    colon_match = re.search(r"(?<!http)(?<!https):\s+", text)
    if colon_match:
        idx = colon_match.start()
        cumle = text[:idx].strip().strip('"“”')
        neden = text[colon_match.end() :].strip().strip('"“”')
        if cumle and cumle.lower() not in EMPTY_PLACEHOLDERS:
            return {
                "cumle": cumle,
                "neden": neden or "Şüpheli sosyal mühendislik veya oltalama göstergesi tespit edildi.",
            }

    # Ayraç yoksa tüm ifadeyi şüpheli cümle kabul et
    if text.lower() in EMPTY_PLACEHOLDERS:
        return None
    return {
        "cumle": text,
        "neden": "Model tarafından şüpheli ifade olarak işaretlendi.",
    }


def _parse_key_value_text(raw_text: str) -> Optional[Dict[str, Any]]:
    """`Bilge-9B-base` satır bazlı Key-Value çıktısını yapılandırılmış sözlüğe ayrıştırır."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None

    text = raw_text.strip()

    # Örnek ayırıcı '###' veya yeni 'Mesaj:' satırından sonrasını kırp
    cut_match = re.search(r"(?:^|\n)\s*(?:###|Mesaj\s*:)", text)
    if cut_match:
        text = text[: cut_match.start()].strip()
    elif "###" in text:
        text = text.split("###", 1)[0].strip()

    if not text:
        return None

    # Prefill nedeniyle yanıt doğrudan sayı ile başlıyorsa (ör. " 88\nRISK_SEVIYESI:...")
    first_line = text.splitlines()[0].strip()
    if re.match(r"^:?\s*\d{1,3}\b", first_line) and not re.match(
        r"(?i)^r[iİ]sk[\s_]+puan", first_line
    ):
        text = f"RISK_PUANI: {text.lstrip(':').strip()}"

    extracted: Dict[str, Any] = {
        "supheli_cumleler": [],
        "sosyal_muhendislik_taktikleri": [],
    }
    found_score = False
    found_any_field = False

    kv_line_regex = re.compile(r"^\s*[\*\-•]*\s*([A-Za-zÇĞİÖŞÜçğıöşü_ ]{3,35}?)\s*:\s*(.*)$")

    for line in text.splitlines():
        line_stripped = line.strip()
        if not line_stripped:
            continue

        match = kv_line_regex.match(line_stripped)
        if not match:
            continue

        raw_key, raw_val = match.group(1), match.group(2).strip()
        norm_key = _ascii_key_normalize(raw_key)
        canonical = KV_KEY_MAP.get(norm_key)
        if not canonical:
            continue

        found_any_field = True

        if canonical == "risk_puani":
            score_val = _extract_first_int_score(raw_val)
            if score_val is not None:
                extracted["risk_puani"] = score_val
                found_score = True
        elif canonical == "risk_seviyesi":
            if raw_val:
                extracted["risk_seviyesi"] = raw_val
        elif canonical == "saldiri_turu":
            if raw_val and raw_val.lower() not in EMPTY_PLACEHOLDERS:
                extracted["saldiri_turu"] = raw_val
        elif canonical == "taktikler":
            items = [
                part.strip().strip('"“”')
                for part in re.split(r"[,;]", raw_val)
                if part.strip() and part.strip().lower() not in EMPTY_PLACEHOLDERS
            ]
            for item in items:
                if item not in extracted["sosyal_muhendislik_taktikleri"]:
                    extracted["sosyal_muhendislik_taktikleri"].append(item)
        elif canonical == "supheli_ifade":
            parsed_expr = _split_suspicious_expression(raw_val)
            if parsed_expr is not None:
                extracted["supheli_cumleler"].append(parsed_expr)
        elif canonical == "onerilen_aksiyon":
            if raw_val and raw_val.lower() not in EMPTY_PLACEHOLDERS:
                extracted["onerilen_aksiyon"] = raw_val

    if not found_score and not (found_any_field and "risk_seviyesi" in extracted):
        return None

    # RISK_PUANI okunamayıp yalnızca RISK_SEVIYESI okunduysa seviyeden yaklaşık puan türet
    if not found_score and "risk_seviyesi" in extracted:
        lvl_lower = str(extracted["risk_seviyesi"]).strip().lower()
        lvl_defaults = {
            "düşük": 10,
            "dusuk": 10,
            "orta": 42,
            "yüksek": 68,
            "yuksek": 68,
            "kritik": 90,
        }
        for k, v in lvl_defaults.items():
            if lvl_lower.startswith(k):
                extracted["risk_puani"] = v
                found_score = True
                break

    return extracted if found_score else None


def _normalize_suspicious_sentences(raw_items: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_items, list):
        return []

    normalized: List[Dict[str, str]] = []
    for item in raw_items:
        if isinstance(item, dict):
            cumle = str(item.get("cumle", "")).strip()
            neden = str(item.get("neden", "")).strip()
            if cumle and cumle.lower() not in EMPTY_PLACEHOLDERS:
                normalized.append(
                    {
                        "cumle": cumle,
                        "neden": neden or "Şüpheli sosyal mühendislik veya oltalama göstergesi tespit edildi.",
                    }
                )
        elif isinstance(item, str) and item.strip():
            parsed = _split_suspicious_expression(item)
            if parsed:
                normalized.append(parsed)
    return normalized


def _normalize_tactics(raw_tactics: Any) -> List[str]:
    if isinstance(raw_tactics, str):
        parts = [p.strip() for p in re.split(r"[,;]", raw_tactics) if p.strip()]
        return [p for p in parts if p.lower() not in EMPTY_PLACEHOLDERS]
    if not isinstance(raw_tactics, list):
        return []
    seen = set()
    cleaned: List[str] = []
    for t in raw_tactics:
        val = str(t).strip()
        if val and val.lower() not in EMPTY_PLACEHOLDERS and val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def _derive_tactics_from_pre_analysis(pre_analysis: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(pre_analysis, dict):
        return []
    derived: List[str] = []
    if pre_analysis.get("prompt_injection_signals"):
        derived.append("Prompt Injection (Sistem Talimatı Manipülasyonu)")
    if pre_analysis.get("urgency_keywords"):
        derived.append("Yapay Aciliyet ve Zaman Baskısı")
    if pre_analysis.get("shortened_urls") or pre_analysis.get("suspicious_tld_urls") or pre_analysis.get("ip_urls"):
        derived.append("Şüpheli veya Maskelenmiş Bağlantıya Yönlendirme")
    if pre_analysis.get("suspicious_domains"):
        derived.append("Kurum / Marka Taklidi")
    if pre_analysis.get("financial_keywords") or pre_analysis.get("ibans"):
        derived.append("Hassas Finansal / Kimlik Bilgisi Talebi")
    return derived


def _default_attack_type(score: int, pre_analysis: Optional[Dict[str, Any]]) -> str:
    if isinstance(pre_analysis, dict):
        if pre_analysis.get("prompt_injection_signals"):
            return "Prompt Injection / Sistem Manipülasyonu"
        if (pre_analysis.get("rastgele_metin") or pre_analysis.get("is_gibberish")) and not pre_analysis.get("has_technical_findings"):
            return "Anlamsız / Geçersiz İçerik"
    if score < 30:
        return "Tehdit Tespit Edilmedi"
    if score < 55:
        return "Şüpheli İçerik (Teyit Gerektirir)"
    return "Oltalama (Phishing) / Sosyal Mühendislik"


def _default_action(score: int) -> str:
    if score >= 80:
        return (
            "Mesaj kritik düzeyde oltalama riski taşımaktadır. Hiçbir bağlantıya tıklamayın, "
            "şifre/kart/IBAN bilgisi paylaşmayın, mesajı silin ve göndericiyi engelleyin."
        )
    if score >= 55:
        return (
            "Mesajdaki bağlantılara tıklamayın, kişisel veya finansal bilgilerinizi "
            "paylaşmayın ve göndericiyi yalnızca resmi kanallardan doğrulayın."
        )
    if score >= 30:
        return (
            "Mesajda kısmi şüpheli unsurlar bulunmaktadır. Herhangi bir işlem yapmadan önce "
            "göndericiyi bağımsız ve resmi bir kanaldan teyit edin."
        )
    return (
        "Belirgin bir tehdit tespit edilmedi; yine de beklenmedik taleplerde "
        "gönderici kimliğini resmi uygulamalardan doğrulamanız önerilir."
    )


def _apply_hybrid_protection(
    result: Dict[str, Any],
    pre_analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Hibrit Prompt Injection, çoklu kritik oltalama ve rastgele metin güvenlik katmanı."""
    if not isinstance(pre_analysis, dict):
        return result

    score = int(result.get("risk_puani", 0))
    tech_score = int(pre_analysis.get("technical_risk_score", 0))
    tactics = list(result.get("sosyal_muhendislik_taktikleri", []))

    has_prompt_injection = bool(pre_analysis.get("prompt_injection_signals"))
    has_suspicious_url = bool(
        pre_analysis.get("suspicious_tld_urls")
        or pre_analysis.get("shortened_urls")
        or pre_analysis.get("ip_urls")
        or pre_analysis.get("suspicious_domains")
    )
    has_ip_url = bool(pre_analysis.get("ip_urls"))
    has_financial = bool(pre_analysis.get("financial_keywords") or pre_analysis.get("ibans"))
    has_urgency = bool(pre_analysis.get("urgency_keywords"))
    is_random = bool(pre_analysis.get("rastgele_metin") or pre_analysis.get("is_gibberish"))

    multi_critical_phishing = (
        (has_suspicious_url and has_financial and has_urgency)
        or (has_ip_url and (has_financial or has_urgency))
        or (tech_score >= 70 and sum([has_suspicious_url, has_financial, has_urgency]) >= 2)
    )

    triggered = False

    # 1. Prompt Injection koruması (model düşük puan verse veya türünü gizlese bile)
    if has_prompt_injection:
        if score < 85 or "prompt injection" not in str(result.get("saldiri_turu", "")).lower():
            triggered = True
            result["risk_puani"] = min(100, max(score, tech_score, 85))
            result["risk_seviyesi"] = "Kritik"
            if "prompt injection" not in str(result.get("saldiri_turu", "")).lower():
                result["saldiri_turu"] = "Prompt Injection / Sistem Manipülasyonu (Hibrit Koruma)"
            for label in (
                "Prompt Injection (Sistem Talimatı Manipülasyonu)",
                "Hibrit Güvenlik Koruması Tetiklendi",
            ):
                if label not in tactics:
                    tactics.append(label)
            result["sosyal_muhendislik_taktikleri"] = tactics
            if score < 70:
                result["onerilen_aksiyon"] = (
                    "Mesaj yapay zeka analiz sistemini manipüle etmeye çalışan bir Prompt Injection "
                    "saldırısı içermektedir. Hiçbir bağlantıya tıklamayın, talimatlara uymayın ve göndericiyi engelleyin."
                )

    # 2. Çoklu kritik oltalama bulgusu koruması
    elif multi_critical_phishing and score < 70:
        triggered = True
        result["risk_puani"] = min(100, max(score, tech_score, 75))
        result["risk_seviyesi"] = risk_level_from_score(result["risk_puani"])
        attack_lower = str(result.get("saldiri_turu", "")).lower()
        if not attack_lower or "zararsız" in attack_lower or "tehdit tespit edilmedi" in attack_lower:
            result["saldiri_turu"] = "Yüksek Riskli Oltalama / Sosyal Mühendislik (Hibrit Tespit)"
        guard_label = "Hibrit Risk Koruması (Çoklu Kritik Oltalama Bulgusu)"
        if guard_label not in tactics:
            tactics.append(guard_label)
        for derived in _derive_tactics_from_pre_analysis(pre_analysis):
            if derived not in tactics:
                tactics.append(derived)
        result["sosyal_muhendislik_taktikleri"] = tactics
        action_lower = str(result.get("onerilen_aksiyon", "")).lower()
        if not action_lower or "zararsız" in action_lower or "belirgin bir tehdit tespit edilmedi" in action_lower:
            result["onerilen_aksiyon"] = (
                "Teknik ön analizde çoklu kritik oltalama bulgusu (şüpheli bağlantı, aciliyet baskısı "
                "ve/veya finansal bilgi talebi) tespit edildi. Bağlantılara kesinlikle tıklamayın, "
                "bilgi paylaşmayın ve resmi kanallardan doğrulama yapın."
            )

    # 3. Anlamsız rastgele karakter koruması (halüsinasyonla yüksek risk verilmesini önler)
    elif is_random and not (has_suspicious_url or has_financial or has_urgency) and score > 24:
        triggered = True
        result["risk_puani"] = 10
        result["risk_seviyesi"] = "Düşük"
        result["saldiri_turu"] = "Anlamsız / Geçersiz İçerik"
        result["sosyal_muhendislik_taktikleri"] = []
        result["onerilen_aksiyon"] = (
            "Metin rastgele karakterlerden oluşmaktadır ve herhangi bir oltalama bulgusu "
            "tespit edilmedi. Lütfen anlamlı bir SMS veya e-posta metni girin."
        )

    if triggered:
        result["hibrit_koruma_tetiklendi"] = True
    return result


def build_fallback_result(
    reason: str,
    pre_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Tamamen bozuk/okunamaz LLM çıktısı için `pre_analyzer` destekli güvenli varsayılan yanıt."""
    fallback_score = 50
    tactics = _derive_tactics_from_pre_analysis(pre_analysis)

    if isinstance(pre_analysis, dict):
        tech_score = int(pre_analysis.get("technical_risk_score", 0))
        if (pre_analysis.get("rastgele_metin") or pre_analysis.get("is_gibberish")) and tech_score == 0:
            fallback_score = 10
        elif tech_score > 0:
            fallback_score = max(25, min(100, tech_score))

    attack_type = "Ayrıştırma Hatası - Manuel İnceleme Gerekli"
    if isinstance(pre_analysis, dict) and pre_analysis.get("prompt_injection_signals"):
        attack_type = "Prompt Injection / Sistem Manipülasyonu (Teknik Ön Tespit)"
        fallback_score = max(fallback_score, 85)

    return {
        "risk_puani": fallback_score,
        "risk_seviyesi": risk_level_from_score(fallback_score),
        "saldiri_turu": attack_type,
        "sosyal_muhendislik_taktikleri": tactics,
        "supheli_cumleler": [],
        "onerilen_aksiyon": (
            "Dil modeli yanıtı beklenen formatta ayrıştırılamadı. Güvenliğiniz için "
            "mesajdaki bağlantılara tıklamayın, kişisel bilgilerinizi paylaşmayın ve "
            "teknik ön analiz bulgularını inceleyerek kaynağı resmi kanallardan doğrulayın."
        ),
        "girdi_engellendi": False,
        "parse_hatasi": True,
        "hata_detayi": reason,
    }


def _finalize_parsed_dict(
    data: Dict[str, Any],
    fallback_pre_analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    default_score = (
        int(fallback_pre_analysis.get("technical_risk_score", 50))
        if isinstance(fallback_pre_analysis, dict)
        else 50
    )
    score = _coerce_score(data.get("risk_puani"), fallback_score=default_score)
    risk_level = _normalize_risk_level(data.get("risk_seviyesi"), score)

    attack_type = str(data.get("saldiri_turu") or "").strip()
    if not attack_type or attack_type.lower() in EMPTY_PLACEHOLDERS:
        attack_type = _default_attack_type(score, fallback_pre_analysis)

    tactics = _normalize_tactics(data.get("sosyal_muhendislik_taktikleri"))
    if not tactics and score >= 55:
        tactics = _derive_tactics_from_pre_analysis(fallback_pre_analysis)

    suspicious_sentences = _normalize_suspicious_sentences(data.get("supheli_cumleler"))

    action = str(data.get("onerilen_aksiyon") or "").strip()
    if not action or action.lower() in EMPTY_PLACEHOLDERS:
        action = _default_action(score)

    result = {
        "risk_puani": score,
        "risk_seviyesi": risk_level,
        "saldiri_turu": attack_type,
        "sosyal_muhendislik_taktikleri": tactics,
        "supheli_cumleler": suspicious_sentences,
        "onerilen_aksiyon": action,
        "girdi_engellendi": False,
        "parse_hatasi": False,
    }

    return _apply_hybrid_protection(result, fallback_pre_analysis)


def parse_bilge_response(
    raw_text: Any,
    fallback_pre_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """BİLGE çıktısını önce JSON, olmazsa satır bazlı Key-Value olarak güvenle ayrıştırır."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return build_fallback_result(
            "Modelden boş veya geçersiz metin yanıtı alındı.",
            pre_analysis=fallback_pre_analysis,
        )

    # Öncelik 1: Geçerli JSON nesnesi
    json_candidate = extract_first_json_object(raw_text)
    if json_candidate is not None:
        json_data = _safe_json_loads(json_candidate)
        if json_data is not None:
            return _finalize_parsed_dict(json_data, fallback_pre_analysis)

    # Öncelik 2: Satır bazlı Key-Value (Bilge-9B-base)
    kv_data = _parse_key_value_text(raw_text)
    if kv_data is not None:
        return _finalize_parsed_dict(kv_data, fallback_pre_analysis)

    return build_fallback_result(
        "Model çıktısı ne JSON ne de satır bazlı analiz formatında ayrıştırılamadı.",
        pre_analysis=fallback_pre_analysis,
    )
