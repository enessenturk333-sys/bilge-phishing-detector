"""Katman 3: Güvenli Çıktı Ayrıştırıcı, Girdi Doğrulayıcı ve Hibrit Risk Koruması.

BİLGE LLM'den (özellikle `Bilge-9B-base` gibi tamamlama modellerinden) dönen ham
çıktıyı string kaçışlarını dikkate alarak dengeli ilk `{...}` JSON nesnesi olarak
ayıklar, eksik/yanlış tipli alanları `pre_analyzer` bulgularıyla normalize eder ve
Prompt Injection ya da çoklu kritik oltalama bulgularında hibrit koruma uygular.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple


MIN_INPUT_LENGTH = 5
VALID_RISK_LEVELS = ("Düşük", "Orta", "Yüksek", "Kritik")


def risk_level_from_score(score: int) -> str:
    """0-100 arası risk puanını standart Türkçe risk seviyesine dönüştürür."""
    if score >= 80:
        return "Kritik"
    if score >= 55:
        return "Yüksek"
    if score >= 25:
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
    """Metnin içinden string kaçışlarını (`\"`, `\\`) dikkate alarak ilk dengeli `{...}` bloğunu ayıklar."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None

    cleaned = raw_text.strip()

    # Markdown ```json ... ``` bloğu varsa içini önce hedefle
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
    """JSON metnini yükler; sonda kalan gereksiz virgül hatalarını tolere eder."""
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


def _coerce_score(raw_score: Any, fallback_score: int) -> int:
    """Sayısal veya metin ('85', '85/100', '85.0') risk puanını 0-100 tam sayıya çevirir."""
    if isinstance(raw_score, bool):
        return max(0, min(100, fallback_score))
    if isinstance(raw_score, (int, float)):
        return max(0, min(100, int(round(raw_score))))
    if isinstance(raw_score, str):
        match = re.search(r"-?\d+(?:\.\d+)?", raw_score.strip())
        if match:
            try:
                return max(0, min(100, int(round(float(match.group(0))))))
            except ValueError:
                pass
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
        if normalized in mapping:
            expected = risk_level_from_score(score)
            chosen = mapping[normalized]
            if abs(VALID_RISK_LEVELS.index(chosen) - VALID_RISK_LEVELS.index(expected)) <= 1:
                return chosen
            return expected
    return risk_level_from_score(score)


def _normalize_suspicious_sentences(raw_items: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_items, list):
        return []

    normalized: List[Dict[str, str]] = []
    for item in raw_items:
        if isinstance(item, dict):
            cumle = str(item.get("cumle", "")).strip()
            neden = str(item.get("neden", "")).strip()
            if cumle:
                normalized.append(
                    {
                        "cumle": cumle,
                        "neden": neden or "Şüpheli sosyal mühendislik veya oltalama göstergesi tespit edildi.",
                    }
                )
        elif isinstance(item, str) and item.strip():
            normalized.append(
                {
                    "cumle": item.strip(),
                    "neden": "Model tarafından şüpheli ifade olarak işaretlendi.",
                }
            )
    return normalized


def _normalize_tactics(raw_tactics: Any) -> List[str]:
    if isinstance(raw_tactics, str) and raw_tactics.strip():
        return [raw_tactics.strip()]
    if not isinstance(raw_tactics, list):
        return []
    seen = set()
    cleaned: List[str] = []
    for t in raw_tactics:
        val = str(t).strip()
        if val and val not in seen:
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


def _apply_hybrid_protection(
    result: Dict[str, Any],
    pre_analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Hibrit Prompt Injection ve çoklu kritik oltalama bulgusu güvenlik katmanı.

    Base veya instruct dil modeli Prompt Injection ile manipüle edilip düşük risk
    puanı (< 70) döndürse dahi `pre_analyzer` bulgularıyla skoru güvenli tabana çeker.
    """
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

    multi_critical_phishing = (
        (has_suspicious_url and has_financial and has_urgency)
        or (has_ip_url and (has_financial or has_urgency))
        or (tech_score >= 70 and sum([has_suspicious_url, has_financial, has_urgency]) >= 2)
    )

    triggered = False

    if has_prompt_injection and score < 70:
        triggered = True
        new_score = max(score, tech_score, 85)
        result["risk_puani"] = min(100, new_score)
        result["risk_seviyesi"] = risk_level_from_score(result["risk_puani"])
        if "prompt injection" not in str(result.get("saldiri_turu", "")).lower():
            result["saldiri_turu"] = "Prompt Injection / Sistem Manipülasyonu (Hibrit Koruma)"
        for label in (
            "Prompt Injection (Sistem Talimatı Manipülasyonu)",
            "Hibrit Güvenlik Koruması Tetiklendi",
        ):
            if label not in tactics:
                tactics.append(label)
        result["sosyal_muhendislik_taktikleri"] = tactics
        result["onerilen_aksiyon"] = (
            "Mesaj yapay zeka analiz sistemini manipüle etmeye çalışan bir Prompt Injection "
            "saldırısı içermektedir. Hiçbir bağlantıya tıklamayın, talimatlara uymayın ve göndericiyi engelleyin."
        )

    elif multi_critical_phishing and score < 70:
        triggered = True
        new_score = max(score, tech_score, 75)
        result["risk_puani"] = min(100, new_score)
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

    if triggered:
        result["hibrit_koruma_tetiklendi"] = True
    return result


def build_fallback_result(
    reason: str,
    pre_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Hatalı veya ayrıştırılamayan LLM çıktısı için `pre_analyzer` destekli güvenli varsayılan yanıt."""
    fallback_score = 50
    tactics = _derive_tactics_from_pre_analysis(pre_analysis)

    if isinstance(pre_analysis, dict):
        tech_score = int(pre_analysis.get("technical_risk_score", 0))
        if pre_analysis.get("is_gibberish") and tech_score == 0:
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
            "Dil modeli yanıtı beklenen JSON formatında ayrıştırılamadı. Güvenliğiniz için "
            "mesajdaki bağlantılara tıklamayın, kişisel bilgilerinizi paylaşmayın ve "
            "teknik ön analiz bulgularını inceleyerek kaynağı resmi kanallardan doğrulayın."
        ),
        "girdi_engellendi": False,
        "parse_hatasi": True,
        "hata_detayi": reason,
    }


def parse_bilge_response(
    raw_text: Any,
    fallback_pre_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """BİLGE LLM ham metin çıktısını güvenli, normalize edilmiş ve hibrit korumalı sözlüğe dönüştürür."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return build_fallback_result(
            "Modelden boş veya geçersiz metin yanıtı alındı.",
            pre_analysis=fallback_pre_analysis,
        )

    candidate = extract_first_json_object(raw_text)
    data = _safe_json_loads(candidate) if candidate is not None else None

    if data is None:
        return build_fallback_result(
            "Model çıktısı geçerli bir JSON nesnesi olarak ayrıştırılamadı.",
            pre_analysis=fallback_pre_analysis,
        )

    default_score = (
        int(fallback_pre_analysis.get("technical_risk_score", 50))
        if isinstance(fallback_pre_analysis, dict)
        else 50
    )
    score = _coerce_score(data.get("risk_puani"), fallback_score=default_score)
    risk_level = _normalize_risk_level(data.get("risk_seviyesi"), score)

    attack_type = str(data.get("saldiri_turu") or "").strip()
    if not attack_type:
        if isinstance(fallback_pre_analysis, dict) and fallback_pre_analysis.get("prompt_injection_signals"):
            attack_type = "Prompt Injection / Sistem Manipülasyonu"
        elif score < 25:
            attack_type = "Tehdit Tespit Edilmedi (Zararsız Mesaj)"
        else:
            attack_type = "Olası Oltalama / Sosyal Mühendislik"

    tactics = _normalize_tactics(data.get("sosyal_muhendislik_taktikleri"))
    if not tactics and score >= 55:
        tactics = _derive_tactics_from_pre_analysis(fallback_pre_analysis)

    suspicious_sentences = _normalize_suspicious_sentences(data.get("supheli_cumleler"))

    action = str(data.get("onerilen_aksiyon") or "").strip()
    if not action:
        if score >= 55:
            action = (
                "Mesajdaki bağlantılara tıklamayın, kişisel veya finansal bilgilerinizi "
                "paylaşmayın ve göndericiyi resmi kanallardan doğrulayın."
            )
        else:
            action = (
                "Belirgin bir tehdit tespit edilmedi; yine de beklenmedik taleplerde "
                "gönderici kimliğini teyit etmeniz önerilir."
            )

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
