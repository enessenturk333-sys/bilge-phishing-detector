"""Katman 3: Güvenli Çıktı Ayrıştırıcı ve Girdi Doğrulayıcı.

BİLGE LLM'den dönen ham metni (Markdown kod blokları veya ek açıklamalar içerse dahi)
güvenli biçimde temizleyip doğrular, eksik/bozuk JSON durumunda uygulamayı çökertmeden
güvenli varsayılan değerlerle yapılandırılmış çıktı üretir.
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
    """Boş veya çok kısa girdileri API'ye göndermeden önce yakalar.

    Returns:
        (True, None) geçerli girdi ise;
        (False, güvenli_sonuç_sözlüğü) girdi geçersiz/çok kısa ise.
    """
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


def _extract_json_candidate(raw_text: str) -> str:
    """Markdown kod bloklarını ve çevreleyen metinleri temizleyip JSON adayını çıkarır."""
    cleaned = raw_text.strip()

    # 1. ```json ... ``` veya ``` ... ``` bloğunu yakala
    fence_match = re.search(r"```(?:json|JSON)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        return fence_match.group(1).strip()

    # 2. Açık/kapalı markdown işareti varsa soy
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json|JSON)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned).strip()

    # 3. En dıştaki dengeli { ... } bloğunu bul
    start_idx = cleaned.find("{")
    if start_idx == -1:
        return cleaned

    depth = 0
    in_string = False
    escape = False
    for idx in range(start_idx, len(cleaned)):
        ch = cleaned[idx]
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if not in_string:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return cleaned[start_idx : idx + 1]

    # Dengeli kapanış bulunamadıysa son '}' karakterine kadar dene
    end_idx = cleaned.rfind("}")
    if end_idx > start_idx:
        return cleaned[start_idx : end_idx + 1]

    return cleaned


def _safe_json_loads(candidate: str) -> Optional[Dict[str, Any]]:
    """JSON metnini yükler; basit sonda virgül hatalarını tolere eder."""
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        # Kapanış parantezlerinden hemen önceki gereksiz virgülleri temizle
        repaired = re.sub(r",\s*([}\]])", r"\1", candidate)
        try:
            parsed = json.loads(repaired)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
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
        if normalized in mapping:
            expected = risk_level_from_score(score)
            chosen = mapping[normalized]
            # Puan ile seviye aşırı çelişiyorsa puanı esas al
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
    return [str(t).strip() for t in raw_tactics if str(t).strip()]


def build_fallback_result(
    reason: str,
    pre_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Hatalı veya ayrıştırılamayan LLM çıktısı için güvenli varsayılan yanıt üretir."""
    fallback_score = 50
    tactics: List[str] = []

    if isinstance(pre_analysis, dict):
        tech_score = int(pre_analysis.get("technical_risk_score", 0))
        if tech_score > 0:
            fallback_score = max(25, min(100, tech_score))
        if pre_analysis.get("prompt_injection_signals"):
            tactics.append("Prompt Injection Şüphesi")
        if pre_analysis.get("urgency_keywords"):
            tactics.append("Yapay Aciliyet / Baskı")
        if pre_analysis.get("financial_keywords") or pre_analysis.get("ibans"):
            tactics.append("Hassas Finansal Bilgi Talebi")

    return {
        "risk_puani": fallback_score,
        "risk_seviyesi": risk_level_from_score(fallback_score),
        "saldiri_turu": "Ayrıştırma Hatası - Manuel İnceleme Gerekli",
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
    """BİLGE LLM ham metin çıktısını güvenli ve şemaya tam uyumlu sözlüğe dönüştürür."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return build_fallback_result(
            "Modelden boş veya geçersiz metin yanıtı alındı.",
            pre_analysis=fallback_pre_analysis,
        )

    candidate = _extract_json_candidate(raw_text)
    data = _safe_json_loads(candidate)

    if data is None:
        return build_fallback_result(
            "Model çıktısı geçerli bir JSON nesnesi olarak ayrıştırılamadı.",
            pre_analysis=fallback_pre_analysis,
        )

    # risk_puani doğrulaması
    raw_score = data.get("risk_puani")
    try:
        score = int(round(float(raw_score)))
    except (TypeError, ValueError):
        score = (
            int(fallback_pre_analysis.get("technical_risk_score", 50))
            if isinstance(fallback_pre_analysis, dict)
            else 50
        )
    score = max(0, min(100, score))

    risk_level = _normalize_risk_level(data.get("risk_seviyesi"), score)

    attack_type = str(data.get("saldiri_turu") or "").strip()
    if not attack_type:
        attack_type = (
            "Tehdit Tespit Edilmedi (Zararsız Mesaj)"
            if score < 25
            else "Olası Oltalama / Sosyal Mühendislik"
        )

    tactics = _normalize_tactics(data.get("sosyal_muhendislik_taktikleri"))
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

    return {
        "risk_puani": score,
        "risk_seviyesi": risk_level,
        "saldiri_turu": attack_type,
        "sosyal_muhendislik_taktikleri": tactics,
        "supheli_cumleler": suspicious_sentences,
        "onerilen_aksiyon": action,
        "girdi_engellendi": False,
        "parse_hatasi": False,
    }
