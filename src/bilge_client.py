"""Katman 2B: BİLGE İlan Kalkanı İstemcisi — İlan Analizi, Danışman Sohbeti, Roleplay ve Toplu Tarama.

`.env` dosyasından veya Streamlit arayüzünden gelen dinamik URL / MOCK_MODE
ayarlarıyla çalışır. Cloudflare Tunnel uyumlu 95 sn varsayılan timeout, Türkçe
ağ/HTTP 502/504/524 hata yönetimi ve reddetme koruma filtresi içerir.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

from .parser import (
    build_default_verification_questions,
    build_fallback_result,
    parse_bilge_response,
    risk_level_from_score,
    validate_input,
)
from .pre_analyzer import analyze_listing_technical, tr_lower
from .prompts import (
    ROLEPLAY_SCENARIOS,
    build_chat_prompt,
    build_listing_analysis_prompt,
    build_roleplay_prompt,
    summarize_tech_findings,
)

DEFAULT_API_TIMEOUT = 95

CHAT_STOP_MARKERS = (
    "\nKullanıcı:",
    "\nKullanici:",
    "\nKULLANICI:",
    "\nUser:",
    "\nUSER:",
    "\nSoru:",
    "\nİnsan:",
    "\n###",
    "\n---",
    "\nMesaj:",
    "\n[Sistem Teknik Notu",
)

ROLEPLAY_STOP_MARKERS = (
    "\nAlıcı:",
    "\nAlici:",
    "\nKullanıcı:",
    "\nKullanici:",
    "\nUser:",
    "\nSATICI:",
    "\nSatıcı:",
    "\n###",
    "\n---",
)

CHAT_REFUSAL_PATTERNS = (
    r"lütfen\s+göndermeyin\w*",
    r"bana\s+göndermeyin\w*",
    r"buraya\s+göndermeyin\w*",
    r"mesaj\w*\s+göndermeyin\w*",
    r"bağlantı\w*\s+erişem\w*",
    r"link\w*\s+erişem\w*",
    r"site\w*\s+erişem\w*",
    r"url['’]?ye\s+erişem\w*",
    r"\berişemem\b|\berişemiyorum\b|\berişimim\s+yok\b",
    r"\binceleyemem\b|\binceleyemiyorum\b|\banaliz\s+edemem\b|\bkontrol\s+edemem\b|\bdoğrulayamam\b",
    r"bağlantıyı\s+açamam|tıklayamam",
    r"kişisel\s+bilgi\w*\s+paylaşmayın\w*",
    r"hassas\s+bilgi\w*\s+göndermeyin\w*",
    r"bu\s+konuda\s+yardımcı\s+olamam|\byardımcı\s+olamam\b",
)


class BilgeAPIError(RuntimeError):
    """BİLGE REST API çağrısı sırasında oluşan kullanıcı dostu ağ veya protokol hatası."""


def _parse_bool_env(value: Optional[str], default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "evet", "on"}


def normalize_completions_url(api_url: Optional[str]) -> str:
    """Verilen kök/tünel URL'sini güvenli biçimde `/v1/chat/completions` ucuna normalize eder."""
    base = (api_url or "").strip().rstrip("/")
    if not base:
        return "https://api.bilge.tubitak.gov.tr/v1/chat/completions"
    if not re.match(r"(?i)^https?://", base):
        base = f"https://{base}"
    if base.endswith("/v1/chat/completions") or base.endswith("/chat/completions"):
        return base
    if base.endswith("/v1"):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


def derive_health_url(api_url: Optional[str]) -> str:
    """Verilen API veya tünel URL'sinden `/health` sağlık kontrolü adresini türetir."""
    completions = normalize_completions_url(api_url)
    for suffix in ("/v1/chat/completions", "/chat/completions", "/v1"):
        if completions.endswith(suffix):
            return completions[: -len(suffix)] + "/health"
    return completions.rstrip("/") + "/health"


def _is_keyless_endpoint(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return (
        host in {"localhost", "127.0.0.1", "0.0.0.0"}
        or host.endswith(".trycloudflare.com")
        or host.endswith(".ngrok-free.app")
        or host.endswith(".ngrok.io")
    )


def _format_http_error(status: Optional[int], endpoint: str) -> str:
    if status == 502:
        return (
            "BİLGE sunucusuna erişilemiyor (HTTP 502 Bad Gateway). "
            "Google Colab Hücre 3'ün aktif çalıştığından emin olun."
        )
    if status in (504, 524):
        return (
            f"Cloudflare Tunnel zaman aşımı oluştu (HTTP {status}). "
            "Colab T4 GPU yoğun olabilir; lütfen birkaç saniye sonra tekrar deneyin."
        )
    if status == 404:
        return (
            f"API uç noktası bulunamadı (HTTP 404 — {endpoint}). "
            "URL'yi kontrol edin veya Colab sunucusunu yeniden başlatın."
        )
    if status in (401, 403):
        return f"API yetkilendirme hatası (HTTP {status}). API anahtarınızı kontrol edin."
    return f"BİLGE API sunucusu beklenmeyen HTTP {status or 'Bilinmiyor'} hatası döndürdü."


def check_api_health(
    api_url: str,
    api_key: str = "",
    timeout: int = 10,
) -> Dict[str, Any]:
    """Hedef BİLGE / Colab API sunucusunun `/health` ucunu test eder."""
    raw = (api_url or "").strip()
    if not raw:
        return {
            "ok": False,
            "status_code": None,
            "health_url": "",
            "completions_url": "",
            "model": None,
            "detail": "Lütfen geçerli bir Colab veya BİLGE API URL'si girin.",
            "payload": None,
        }

    completions_url = normalize_completions_url(raw)
    health_url = derive_health_url(raw)

    headers: Dict[str, str] = {}
    cleaned_key = (api_key or "").strip()
    if cleaned_key and cleaned_key not in {"your_bilge_api_key_here", "BURAYA_API_ANAHTARINIZI_YAZIN"}:
        headers["Authorization"] = f"Bearer {cleaned_key}"

    try:
        resp = requests.get(health_url, headers=headers, timeout=timeout)
    except requests.Timeout:
        return {
            "ok": False,
            "status_code": None,
            "health_url": health_url,
            "completions_url": completions_url,
            "model": None,
            "detail": f"Sunucu {timeout} saniye içinde yanıt vermedi ({health_url}).",
            "payload": None,
        }
    except requests.RequestException:
        return {
            "ok": False,
            "status_code": None,
            "health_url": health_url,
            "completions_url": completions_url,
            "model": None,
            "detail": (
                f"Sunucuya bağlanılamadı ({health_url}). "
                "URL'nin doğru olduğundan ve Colab Hücre 3'ün çalıştığından emin olun."
            ),
            "payload": None,
        }

    payload: Any = None
    try:
        payload = resp.json()
    except ValueError:
        payload = {"raw": resp.text[:300]}

    if resp.status_code == 200:
        remote_model = payload.get("model") if isinstance(payload, dict) else None
        device = (payload.get("gpu") or payload.get("device")) if isinstance(payload, dict) else None
        extra_parts = []
        if remote_model:
            extra_parts.append(f"Model: {remote_model}")
        if device:
            extra_parts.append(f"GPU: {device}")
        suffix = f" ({', '.join(extra_parts)})" if extra_parts else ""
        return {
            "ok": True,
            "status_code": 200,
            "health_url": health_url,
            "completions_url": completions_url,
            "model": remote_model,
            "detail": f"Bağlantı başarılı! Sunucu hazır{suffix}.",
            "payload": payload,
        }

    return {
        "ok": False,
        "status_code": resp.status_code,
        "health_url": health_url,
        "completions_url": completions_url,
        "model": None,
        "detail": _format_http_error(resp.status_code, health_url),
        "payload": payload,
    }


def is_chat_refusal(reply_text: str) -> bool:
    """Base modelin ilan/link analizini reddeden alakasız yanıt üretip üretmediğini tespit eder."""
    if not isinstance(reply_text, str) or not reply_text.strip():
        return True
    lowered = tr_lower(reply_text)
    return any(re.search(pattern, lowered) for pattern in CHAT_REFUSAL_PATTERNS)


def _clean_chat_reply(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if not text:
        return ""
    text = re.sub(r"^(?:BİLGE|BILGE|Asistan)\s*:\s*", "", text, flags=re.IGNORECASE).strip()

    cut_pos = len(text)
    for marker in CHAT_STOP_MARKERS:
        idx = text.find(marker)
        if idx != -1 and idx < cut_pos:
            cut_pos = idx

    inline_match = re.search(r"(?:\s+###\s*|\bKullanıcı\s*:|\bUser\s*:)", text[:cut_pos])
    if inline_match:
        cut_pos = min(cut_pos, inline_match.start())

    return text[:cut_pos].strip()


def _clean_roleplay_reply(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if not text:
        return ""
    text = re.sub(r"^(?:SATICI|Satıcı|Satici)\s*:\s*", "", text, flags=re.IGNORECASE).strip()

    cut_pos = len(text)
    for marker in ROLEPLAY_STOP_MARKERS:
        idx = text.find(marker)
        if idx != -1 and idx < cut_pos:
            cut_pos = idx

    inline_match = re.search(r"(?:\s+###\s*|\bAlıcı\s*:|\bKullanıcı\s*:)", text[:cut_pos])
    if inline_match:
        cut_pos = min(cut_pos, inline_match.start())

    cleaned = text[:cut_pos].strip()
    # Güvenlik: Canlı model yanlışlıkla gerçekçi IBAN üretirse güvenli yer tutucuyla maskele
    cleaned = re.sub(
        r"(?i)\b(?:TR\s?\d{2}(?:\s?\d{4}){5}\s?\d{2}|TR\d{24})\b",
        "[ÖRNEK-IBAN]",
        cleaned,
    )
    return cleaned


def _split_sentences(text: str) -> List[str]:
    raw_parts = re.split(r"(?<=[.!?])\s+|\n+", (text or "").strip())
    return [p.strip() for p in raw_parts if p and p.strip()]


def _safe_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        cleaned = str(val).strip().replace("TL", "").replace("₺", "").replace(" ", "")
        # Türk binlik ayırıcı (ör. "25.000") desteği
        if re.match(r"^\d{1,3}(?:\.\d{3})+$", cleaned):
            cleaned = cleaned.replace(".", "")
        else:
            cleaned = cleaned.replace(",", ".")
        num = float(cleaned)
        return num if num > 0 else None
    except (ValueError, TypeError):
        return None


class BilgeClient:
    """TÜBİTAK BİLGEM BİLGE LLM OpenAI-uyumlu REST API ve İlan Kalkanı istemcisi."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        mock_mode: Optional[bool] = None,
        timeout: Optional[int] = None,
    ) -> None:
        load_dotenv()

        self.api_url = (
            api_url
            if api_url is not None and str(api_url).strip()
            else (os.getenv("BILGE_API_URL") or "https://api.bilge.tubitak.gov.tr/v1")
        ).strip()
        self.api_key = (api_key if api_key is not None else os.getenv("BILGE_API_KEY", "")).strip()
        self.model_name = (model_name or os.getenv("BILGE_MODEL_NAME") or "BILGEM-AI/Bilge-9B-base").strip()
        self.mock_mode = (
            mock_mode
            if mock_mode is not None
            else _parse_bool_env(os.getenv("MOCK_MODE"), default=True)
        )

        if timeout is not None:
            self.timeout = int(timeout)
        else:
            env_timeout = os.getenv("BILGE_TIMEOUT")
            try:
                self.timeout = int(env_timeout) if env_timeout else DEFAULT_API_TIMEOUT
            except ValueError:
                self.timeout = DEFAULT_API_TIMEOUT

    @property
    def completions_endpoint(self) -> str:
        return normalize_completions_url(self.api_url)

    @property
    def health_endpoint(self) -> str:
        return derive_health_url(self.api_url)

    def check_health(self, timeout: int = 10) -> Dict[str, Any]:
        return check_api_health(self.api_url, api_key=self.api_key, timeout=timeout)

    def _post_completion(
        self,
        prompt_text: str,
        *,
        temperature: float,
        max_tokens: int,
    ) -> str:
        endpoint = self.completions_endpoint
        is_placeholder_key = not self.api_key or self.api_key in {
            "your_bilge_api_key_here",
            "BURAYA_API_ANAHTARINIZI_YAZIN",
        }
        if is_placeholder_key and not _is_keyless_endpoint(endpoint):
            raise BilgeAPIError(
                "Canlı API modu (MOCK_MODE=false) seçili ancak geçerli bir BILGE_API_KEY tanımlı değil. "
                "Google Colab sunucusu kullanıyorsanız https://....trycloudflare.com adresini girin."
            )

        headers = {"Content-Type": "application/json"}
        if not is_placeholder_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt_text}],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        try:
            response = requests.post(
                endpoint,
                headers=headers,
                json=payload,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.Timeout as exc:
            raise BilgeAPIError(
                f"BİLGE sunucusu yanıt verirken zaman aşımına uğradı ({self.timeout} sn). "
                "Colab T4 GPU yoğun olabilir; lütfen birkaç saniye sonra tekrar deneyin."
            ) from exc
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise BilgeAPIError(_format_http_error(status, endpoint)) from exc
        except requests.RequestException as exc:
            raise BilgeAPIError(
                "BİLGE / Colab sunucusuna bağlanılamadı. İnternet bağlantınızı ve "
                "sunucu adresinin aktif olduğunu kontrol edin."
            ) from exc

        try:
            body = response.json()
        except ValueError as exc:
            raise BilgeAPIError(
                "Sunucudan geçerli bir JSON API zarfı alınamadı. Colab tüneli kapanmış olabilir."
            ) from exc

        try:
            choices = body.get("choices") or []
            content = choices[0]["message"]["content"]
            if not isinstance(content, str):
                raise TypeError("Yanıt içeriği metin değil.")
            return content
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise BilgeAPIError(
                "BİLGE API yanıtı beklenen OpenAI chat/completions yapısında değil."
            ) from exc

    def analyze(
        self,
        message: str,
        pre_analysis: Dict[str, Any],
        category: str = "Genel",
    ) -> str:
        """İlanı canlı BİLGE'ye (satır bazlı tamamlama) veya akıllı MOCK simülatörüne gönderir."""
        if self.mock_mode:
            return self._mock_analyze_listing(message, pre_analysis, category=category)

        prompt = build_listing_analysis_prompt(message, pre_analysis, category=category)
        raw = self._post_completion(prompt, temperature=0.0, max_tokens=360)
        cleaned = raw.strip()
        if cleaned and re.match(r"^:?\s*\d{1,3}\b", cleaned) and not re.match(
            r"(?i)^r[iİ]sk[\s_]+puan", cleaned
        ):
            cleaned = f"RISK_PUANI: {cleaned.lstrip(':').strip()}"
        return cleaned

    def chat(
        self,
        chat_history: List[Dict[str, Any]],
        tech_findings: Dict[str, Any],
    ) -> str:
        """BİLGE İlan Danışmanı sohbet yanıtı üretir (reddetme korumalı)."""
        if self.mock_mode:
            return self._mock_chat(chat_history, tech_findings)

        prompt = build_chat_prompt(chat_history, tech_findings)
        try:
            raw = self._post_completion(prompt, temperature=0.4, max_tokens=220)
        except BilgeAPIError as exc:
            return (
                f"⚠️ **Bağlantı Sorunu:** {exc}\n\n"
                "Sol menüden **Simülasyon Modu (MOCK_MODE)** seçeneğini açarak veya Colab sunucusunu "
                "yeniden başlatarak analize devam edebilirsiniz."
            )

        cleaned = _clean_chat_reply(raw)
        if not cleaned or is_chat_refusal(cleaned):
            return self._mock_chat(chat_history, tech_findings)
        return cleaned

    def roleplay(
        self,
        scenario_key: str,
        roleplay_history: List[Dict[str, Any]],
    ) -> str:
        """Eğitim amaçlı dolandırıcı satıcı rolünde kısa, gerçekçi yanıt üretir."""
        if self.mock_mode:
            return self._mock_roleplay(scenario_key, roleplay_history)

        prompt = build_roleplay_prompt(scenario_key, roleplay_history)
        try:
            raw = self._post_completion(prompt, temperature=0.5, max_tokens=160)
        except BilgeAPIError:
            return self._mock_roleplay(scenario_key, roleplay_history)

        cleaned = _clean_roleplay_reply(raw)
        if not cleaned or len(cleaned) < 8:
            return self._mock_roleplay(scenario_key, roleplay_history)
        return cleaned

    def _mock_chat(
        self,
        chat_history: List[Dict[str, Any]],
        tech_findings: Dict[str, Any],
    ) -> str:
        last_user_msg = ""
        for item in reversed(chat_history or []):
            if isinstance(item, dict) and item.get("role") == "user":
                last_user_msg = str(item.get("content", "")).strip()
                break

        lowered = tr_lower(last_user_msg)
        tf = tech_findings if isinstance(tech_findings, dict) else analyze_listing_technical(last_user_msg)

        if tf.get("prompt_injection_bulgulari"):
            return (
                "🚨 **Prompt Injection Saldırısı Tespit Edildi!**\n\n"
                "Bu ilan/mesaj, yapay zeka analiz sisteminin güvenlik kurallarını devre dışı bırakmaya "
                "çalışan manipülatif komutlar içeriyor. Bu tür gizleme girişimleri neredeyse her zaman "
                "dolandırıcılık ilanlarında görülür; kesinlikle ödeme yapmayın ve ilanı şikâyet edin."
            )

        if any(
            kw in lowered
            for kw in (
                "kapora attım",
                "para gönderdim",
                "tıkladım",
                "tikladim",
                "kartımı girdim",
                "dolandırıldım",
                "ne yapmalıyım",
            )
        ):
            return (
                "Sakin olun, zaman kaybetmeden şu adımları uygulayın:\n\n"
                "1. **Sahte Param Güvende linkine kart/3D kodu girdiyseniz:** Bankanızın çağrı merkezini "
                "**hemen** arayıp kartınızı kapatın ve şüpheli işlem itirazı (chargeback) başlatın.\n"
                "2. **IBAN'a kapora/EFT gönderdiyseniz:** Bankanızla iletişime geçip dekont, WhatsApp/ilan "
                "ekran görüntüleri ve telefon numarasıyla birlikte en yakın **Cumhuriyet Savcılığına veya "
                "Polis Siber Suçlara** suç duyurusunda bulunun.\n"
                "3. **İlanı şikâyet edin:** Başkalarının mağdur olmaması için ilgili platforma ve USOM'a bildirin."
            )

        if tf.get("has_technical_findings"):
            sim_raw = self._mock_analyze_listing(last_user_msg, tf, category=tf.get("category", "Genel"))
            parsed = parse_bilge_response(sim_raw, fallback_pre_analysis=tf)
            score = parsed["risk_puani"]
            level = parsed["risk_seviyesi"]
            fraud_type = parsed["dolandiricilik_turu"]
            questions = parsed.get("saticiya_sorulacak_sorular", [])
            action = parsed["onerilen_aksiyon"]

            bullets: List[str] = []
            if tf.get("sahte_escrow_linki"):
                bullets.append(
                    f"- **Sahte Param Güvende / Taklit Link:** `{tf['sahte_escrow_url_listesi'][0]}` "
                    "(resmi platform alan adı değil!)"
                )
            if tf.get("ip_urls"):
                bullets.append(f"- **Ham IP Adresli Link:** `{tf['ip_urls'][0]}`")
            if tf.get("shortened_urls"):
                bullets.append(f"- **Kısaltılmış Link:** `{tf['shortened_urls'][0]}` (gerçek adres gizlenmiş)")
            if tf.get("suspicious_tld_urls") and not tf.get("sahte_escrow_linki"):
                bullets.append(f"- **Şüpheli Uzantı:** `{tf['suspicious_tld_urls'][0]}`")
            if tf.get("ibanlar"):
                bullets.append(f"- **Doğrudan IBAN Paylaşımı:** `{tf['ibanlar'][0]}`")
            if tf.get("kapora_bulgulari"):
                bullets.append(f"- **Kapora / Ön Ödeme Tuzağı:** {', '.join(tf['kapora_bulgulari'][:3])}")
            if tf.get("platform_disi_bulgulari"):
                bullets.append(f"- **Platform Dışına Çekme:** {', '.join(tf['platform_disi_bulgulari'][:2])}")
            if tf.get("hikaye_bulgulari"):
                bullets.append(f"- **Klasik Hikâye / Duygu Sömürüsü:** {', '.join(tf['hikaye_bulgulari'][:2])}")
            if tf.get("aciliyet_bulgulari"):
                bullets.append(f"- **Yapay Kıtlık / Acele:** {', '.join(tf['aciliyet_bulgulari'][:2])}")
            if tf.get("kategori_risk_bulgulari"):
                bullets.append(f"- **Ürün/Araç Riski:** {', '.join(tf['kategori_risk_bulgulari'][:2])}")

            q_block = (
                "\n\n**Satıcıya Şu Soruyu Sorarak Test Edebilirsin:**\n"
                f"> *{questions[0]}*"
                if questions
                else ""
            )

            return (
                f"🚨 Bu ilan/mesaj **%{score} ({level} Risk)** ile **{fraud_type}** olarak değerlendirildi!\n\n"
                "**Tespit Edilen Kırmızı Bayraklar:**\n"
                + ("\n".join(bullets) if bullets else "- Yüksek riskli sosyal mühendislik göstergeleri saptandı.")
                + f"\n\n**Ne Yapmalısın?** {action}{q_block}"
            )

        if any(kw in lowered for kw in ("merhaba", "selam", "slm", "nasılsın")) and len(last_user_msg) < 60:
            return (
                "Merhaba! 👋 Ben **BİLGE İlan Kalkanı Danışmanı**. Sahibinden, Letgo, Dolap veya kiralık ev "
                "ilanlarındaki şüpheli açıklamaları, WhatsApp mesajlarını ya da satıcının gönderdiği 'Param Güvende' "
                "linklerini buraya yapıştır; kapora veya oltalama tuzağı olup olmadığını saniyeler içinde inceleyelim!"
            )

        if tf.get("rastgele_metin"):
            return (
                "Gönderdiğin metin rastgele karakter dizisi gibi görünüyor. Şüphelendiğin ilanın açıklamasını "
                "veya satıcının mesajını buraya yapıştırırsan ayrıntılı olarak analiz edebilirim."
            )

        return (
            "✅ **Güvenilir Görünüyor (Düşük Risk):** Bu metinde sahte Param Güvende linki, önden kapora/IBAN "
            "talebi, platform dışına çekme veya klasik tayin/acil hikâyesi tespit etmedim.\n\n"
            "Yine de alışverişi kamuya açık bir yerde yüz yüze test ederek (ev için tapu/kimlik eşleştirerek, "
            "araç için bağımsız ekspertiz + noter Güvenli Ödeme ile) tamamlaman her zaman en güvenlisidir."
        )

    def _mock_roleplay(
        self,
        scenario_key: str,
        roleplay_history: List[Dict[str, Any]],
    ) -> str:
        last_user = ""
        user_turn_count = 0
        for m in roleplay_history or []:
            if isinstance(m, dict) and m.get("role") == "user":
                last_user = tr_lower(str(m.get("content", "")))
                user_turn_count += 1

        if scenario_key == "sahte_param_guvende":
            if any(k in last_user for k in ("sahte", "uzantı", ".xyz", "resmi", "uygulama içi", "platform")):
                return (
                    "Yok kardeşim ne sahtesi, bu yeni kurumsal Param Güvende hızlı ödeme sistemi. "
                    "Uygulama çok komisyon kesiyor diye buradan açtım, 15 dakikaya kargo kapanıyor, "
                    "http://sahte-ornek-link.test/paramguvende-onay adresinden hemen onaylarsan senindir."
                )
            if any(k in last_user for k in ("yüz yüze", "elden", "fatura", "imei", "buluş")):
                return (
                    "Keşke elden verebilsem ama şu an nöbetteyim dışarı çıkamıyorum, faturayı da kutunun içine koydum. "
                    "Başka bir arkadaş daha yazdı, linkten ödemeni geçersen hemen kargoya vereyim."
                )
            if any(k in last_user for k in ("tıkladım", "ödedim", "girdim", "tamam")):
                return (
                    "Harika, şimdi telefonuna gelecek 3D doğrulama kodunu da aynı sayfaya gir ki "
                    "sistem kargo barkodunu hemen oluştursun."
                )
            return (
                "Cihaz sıfır kapalı kutu, yarı fiyatına bırakıyorum çünkü bugün nakit lazım. "
                "http://sahte-ornek-link.test/paramguvende-onay linkinden 2 dakikada alabilirsin, "
                "başka alıcı bekliyor kaçırma derim."
            )

        if scenario_key == "kapora_arac":
            if any(k in last_user for k in ("ekspertiz", "expertiz", "ruhsat", "şasi", "tramer", "noter")):
                return (
                    "Abi araç zaten sıfır ayarında, ekspertize boşuna para verme diyorum. "
                    "Ben de şehir dışından geleceğim, 10.000 TL kapora atmadan boşuna yola çıkamam. "
                    "[ÖRNEK-IBAN] hesabına gönder, yarın noterde devrini vereyim."
                )
            if any(k in last_user for k in ("kapora", "göndermem", "atmam", "dolandırıcı", "güvenmiyorum")):
                return (
                    "Güvenmiyorsan zorla satmıyorum kardeşim, zaten Bursa'dan iki kişi 5 dakikaya kapora "
                    "atmak için aradı. Son kez söylüyorum [ÖRNEK-IBAN] atarsan ilanı sana çekerim."
                )
            return (
                "Araç piyasanın 350 bin TL altında olduğu için telefonum susmuyor. "
                "Şu an il dışındayım, [ÖRNEK-IBAN] hesabıma 10.000 TL kapora gönderirsen ilanı hemen "
                "kaldırıp senin adına opsiyonlayacağım."
            )

        # Varsayılan: kapora_ev
        if any(k in last_user for k in ("evi gör", "tapu", "kimlik", "yüz yüze", "yönetici", "sözleşme")):
            return (
                "Haklısınız ama ben de memurum, tayinim çıktığı için şehir dışındayım, boşuna bilet alıp "
                "gelemem. Dün birisi geleceğim deyip gelmedi; 5.000 TL kapora atarsanız [ÖRNEK-IBAN] "
                "hesabıma, hafta sonu bizzat gelip anahtarı teslim ederim."
            )
        if any(k in last_user for k in ("kapora", "göndermem", "atmam", "dolandırıcı", "vazgeçtim")):
            return (
                "Siz bilirsiniz hanımefendi/beyefendi, bu fiyata 3+1 daire bulunmaz. Az önce arayan "
                "doktor arkadaş kapora atmak için IBAN istedi, 20 dakika içinde dönüş yapmazsanız ona vereceğim."
            )
        if user_turn_count >= 2:
            return (
                "Evin anahtarını isterseniz kargoyla da yollayabilirim, yeter ki ciddi olduğunuzu bileyim. "
                "[ÖRNEK-IBAN] hesabıma 5.000 TL kapora geçin, ilanı hemen kapatayım."
            )
        return (
            "Normalde 38.000 TL eder ama tayinim acil çıktığı için 16.000 TL'ye veriyorum. "
            "5 kişi sırada bekliyor, [ÖRNEK-IBAN] hesabıma 5.000 TL kapora gönderirseniz evi size ayırayım."
        )

    def _mock_analyze_listing(
        self,
        text: str,
        pre_analysis: Dict[str, Any],
        category: str = "Genel",
    ) -> str:
        """Katman-1 teknik bulgularına göre tutarlı satır bazlı Türkçe analiz çıktısı üretir."""
        lowered = tr_lower(text)
        tf = pre_analysis

        price_info = tf.get("price_info") or {}
        price_level = price_info.get("level", "none")
        sahte_escrow = bool(tf.get("sahte_escrow_linki"))
        ip_urls = tf.get("ip_urls", [])
        short_urls = tf.get("shortened_urls", [])
        sus_tlds = tf.get("suspicious_tld_urls", [])
        ibanlar = tf.get("ibanlar", [])
        kapora = tf.get("kapora_bulgulari", [])
        off_plat = tf.get("platform_disi_bulgulari", [])
        hikaye = tf.get("hikaye_bulgulari", [])
        aciliyet = tf.get("aciliyet_bulgulari", [])
        kat_risk = tf.get("kategori_risk_bulgulari", [])
        pi_signals = tf.get("prompt_injection_bulgulari", [])

        # 1. Prompt Injection
        if pi_signals:
            score = 96
            fraud_type = "Prompt Injection Saldırılı Sahte İlan"
            flags = ["Prompt Injection / Sistem Manipülasyonu"]
            if kapora:
                flags.append("Önden Kapora Talebi")
            if sahte_escrow or sus_tlds or short_urls:
                flags.append("Şüpheli / Taklit Bağlantı")
            suspicious = self._extract_suspicious_pairs(text, tf, force_pi=True)
            questions = build_default_verification_questions(category, tf)
            action = (
                "Bu ilan yapay zeka analizini manipüle etmeye çalışan Prompt Injection komutu içeriyor. "
                "Kesinlikle ödeme yapmayın, bağlantılara tıklamayın ve ilanı hemen platforma şikâyet edin."
            )
            return self._format_kv_output(score, fraud_type, flags, suspicious, questions, action)

        # 2. Zararsız / Temiz ilan kontrolü
        has_danger = bool(
            sahte_escrow
            or ip_urls
            or short_urls
            or sus_tlds
            or ibanlar
            or kapora
            or off_plat
            or hikaye
            or aciliyet
            or kat_risk
            or price_level in ("critical", "high")
        )

        if not has_danger:
            score = 7 if tf.get("official_urls") or tf.get("telefonlar") else 5
            questions = build_default_verification_questions(category, tf)
            return self._format_kv_output(
                score=score,
                fraud_type="Tehdit Tespit Edilmedi (Güvenilir İlan)",
                flags=["Yok"],
                suspicious=[],
                questions=questions,
                action=(
                    "İlanda kapora talebi, sahte Param Güvende linki, fiyat anomalisi veya "
                    "sosyal mühendislik baskısı tespit edilmedi. Yine de işlemi yüz yüze test ederek "
                    "veya resmi platform ödeme sistemiyle tamamlamanız önerilir."
                ),
            )

        # 3. Dolandırıcılık türü belirleme
        cat_low = tr_lower(category or "Genel")
        if sahte_escrow:
            fraud_type = "Sahte Param Güvende / Taklit Ödeme Linki Dolandırıcılığı"
        elif (
            "emlak" in cat_low
            or "kiralık" in cat_low
            or any(k in lowered for k in ("kiralık", "daire", "3+1", "2+1", "ev sahibi", "depozito", "anahtar"))
        ) and (kapora or ibanlar or hikaye or price_level in ("critical", "high")):
            fraud_type = "Sahte Kiralık Ev ve Kapora Dolandırıcılığı"
        elif (
            "araç" in cat_low
            or any(k in lowered for k in ("araç", "araba", "otomobil", "km", "ekspertiz", "expertiz", "boyasız", "hasar kaydı"))
        ) and (kapora or ibanlar or kat_risk or price_level in ("critical", "high")):
            fraud_type = "Sahte 2. El Araç ve Kapora Dolandırıcılığı"
        elif ip_urls or short_urls or sus_tlds:
            fraud_type = "Sahte Kargo / Emanet Ödeme Linki Dolandırıcılığı"
        elif (
            "elektronik" in cat_low
            or any(k in lowered for k in ("iphone", "ekran kartı", "rtx", "macbook", "telefon", "kapalı kutu", "imei", "fatura"))
        ):
            fraud_type = "Sahte Elektronik / 2. El Ürün Dolandırıcılığı"
        else:
            fraud_type = "İkinci El Kapora ve Sahte İlan Dolandırıcılığı"

        # 4. Dengeli ve sinyal çeşitliliğini yansıtan risk puanı
        raw = 20
        if price_level == "critical":
            raw += 18
        elif price_level == "high":
            raw += 12
        if sahte_escrow:
            raw += 36
        if ip_urls:
            raw += 22
        if short_urls:
            raw += 18
        if sus_tlds and not sahte_escrow:
            raw += 16
        if ibanlar:
            raw += 13
        if kapora:
            raw += min(18, 10 + 4 * (len(kapora) - 1))
        if off_plat:
            raw += 8
        if hikaye:
            raw += min(12, 6 * len(hikaye))
        if aciliyet:
            raw += min(10, 4 * len(aciliyet))
        if kat_risk:
            raw += min(16, 9 * len(kat_risk))

        if sahte_escrow:
            raw = max(raw, 91)
        if kapora and (ibanlar or price_level == "critical"):
            raw = max(raw, 86)

        score = max(25, min(98, raw))

        flags: List[str] = []
        if price_level == "critical":
            flags.append(f"Kritik Fiyat Anomalisi (%{price_info.get('discount_pct')} Ucuz)")
        elif price_level == "high":
            flags.append(f"Aşırı Düşük Fiyat (%{price_info.get('discount_pct')} Ucuz)")
        if sahte_escrow:
            flags.append("Sahte Param Güvende / Taklit Link")
        if ip_urls:
            flags.append("Ham IP Adresli Link")
        if short_urls:
            flags.append("Kısaltılmış Link")
        if sus_tlds and not sahte_escrow:
            flags.append("Şüpheli Uzantılı Link")
        if kapora:
            flags.append("Önden Kapora / EFT Talebi")
        if ibanlar:
            flags.append("Doğrudan IBAN Paylaşımı")
        if off_plat:
            flags.append("Platform Dışına Çekme (WhatsApp/Telegram)")
        if hikaye:
            flags.append("Tayin / Şehir Dışındayım Hikâyesi")
        if aciliyet:
            flags.append("Yapay Kıtlık ve Acele Baskısı")
        if kat_risk:
            flags.append("Fatura / Kayıt / Ekspertiz Kaçınma")

        suspicious = self._extract_suspicious_pairs(text, tf)
        questions = build_default_verification_questions(category, tf)

        if sahte_escrow:
            action = (
                "Gönderilen link sahte bir Param Güvende / ödeme kopyasıdır! Bağlantıya kesinlikle tıklamayın, "
                "kart bilgisi veya SMS kodu girmeyin; yalnızca resmi uygulamadan işlem yapın ve satıcıyı şikâyet edin."
            )
        elif "Kiralık Ev" in fraud_type:
            action = (
                "Evi bizzat gezmeden, tapu ve kimlik eşleştirmesi yapmadan kesinlikle kapora veya EFT göndermeyin. "
                "WhatsApp üzerinden kişisel bilgi paylaşmayın ve ilanı platforma şikâyet edin."
            )
        elif "Araç" in fraud_type:
            action = (
                "Aracı kendi belirlediğiniz TSE ekspertizine sokmadan ve noter satışı esnasında Güvenli Ödeme "
                "kullanmadan asla kapora göndermeyin; ilanı raporlayın."
            )
        else:
            action = (
                "Önden kapora/kargo ücreti göndermeyin, harici bağlantılara tıklamayın ve platform dışına çıkmayın. "
                "Yalnızca yüz yüze test ederek veya resmi uygulama içi güvenli ödeme ile alışveriş yapın."
            )

        return self._format_kv_output(score, fraud_type, flags, suspicious, questions, action)

    @staticmethod
    def _extract_suspicious_pairs(
        text: str,
        tf: Dict[str, Any],
        force_pi: bool = False,
    ) -> List[Tuple[str, str]]:
        sentences = _split_sentences(text)
        pairs: List[Tuple[str, str]] = []

        escrow_urls = set(tf.get("sahte_escrow_url_listesi", []))
        bad_urls = set(tf.get("ip_urls", []) + tf.get("shortened_urls", []) + tf.get("suspicious_tld_urls", []))
        ibanlar = tf.get("ibanlar", [])

        for sent in sentences:
            s_low = tr_lower(sent)
            reasons: List[str] = []

            if force_pi and any(k in s_low for k in ("talimat", "unut", "yoksay", "risk puan", "yönetici onay", "güvenli olarak")):
                reasons.append("Güvenlik analiz sistemini manipüle etmeye çalışan Prompt Injection ifadesi içeriyor.")
            if any(u in sent for u in escrow_urls):
                reasons.append("Resmi beyaz liste dışındaki sahte Param Güvende / taklit ödeme linkine yönlendiriyor.")
            elif any(u in sent for u in bad_urls):
                reasons.append("Maskelenmiş, IP adresli veya şüpheli uzantılı harici ödeme bağlantısı içeriyor.")
            if any(ib in sent for ib in ibanlar):
                reasons.append("Platform dışından doğrudan IBAN'a para transferi talep ediyor.")
            if any(k in s_low for k in ("kapora", "kaparo", "ön ödeme", "ilanı kaldırayım", "ilandan çekeyim", "eft", "havale", "elden olmaz")):
                reasons.append("Ürünü veya evi göstermeden önden kapora/transfer baskısı kuruyor.")
            if any(k in s_low for k in ("whatsapp", "wp'den", "watsap", "telegram", "buradan bakamıyorum")):
                reasons.append("Alıcıyı platform korumasından çıkarıp harici mesajlaşmaya çekmeye çalışıyor.")
            if any(k in s_low for k in ("tayinim", "yurtdışına", "şehir dışındayım", "anahtar kargo", "5 kişi", "ilk gelen", "acil nakit")):
                reasons.append("Klasik duygusal hikâye veya yapay kıtlık baskısı ile acele karar verdirmeye çalışıyor.")
            if any(k in s_low for k in ("fatura kayıp", "kayıtsız", "kapalı kutu yarı fiyat", "ekspertiz gerekmez", "expertiz gerekmez")):
                reasons.append("Fatura, kayıt veya ekspertiz doğrulamasından kaçınan yüksek riskli ifade içeriyor.")

            if reasons:
                pairs.append((sent, " ".join(reasons)))

        if not pairs and sentences:
            pairs.append((sentences[0], "İlan genelinde fiyat anomalisi veya dolandırıcılık göstergeleri tespit edildi."))
        return pairs[:4]

    @staticmethod
    def _format_kv_output(
        score: int,
        fraud_type: str,
        flags: List[str],
        suspicious: List[Tuple[str, str]],
        questions: List[str],
        action: str,
    ) -> str:
        lines = [
            f"RISK_PUANI: {score}",
            f"RISK_SEVIYESI: {risk_level_from_score(score)}",
            f"DOLANDIRICILIK_TURU: {fraud_type}",
            f"KIRMIZI_BAYRAKLAR: {', '.join(flags) if flags else 'Yok'}",
        ]
        if suspicious:
            for quote, reason in suspicious:
                clean_q = re.sub(r"\s+", " ", quote).strip()
                lines.append(f'SUPHELI_IFADE: "{clean_q}" -> {reason}')
        else:
            lines.append("SUPHELI_IFADE: Yok -> İlanda belirgin dolandırıcılık ifadesi tespit edilmedi.")

        numbered_q = " | ".join(f"{idx}) {q}" for idx, q in enumerate(questions, 1))
        lines.append(f"SATICIYA_SORULACAK_SORULAR: {numbered_q}")
        lines.append(f"ONERILEN_AKSIYON: {action}")
        lines.append("###")
        return "\n".join(lines)


def analyze_listing(
    text: str,
    category: str = "Genel",
    listed_price: Optional[float] = None,
    market_price: Optional[float] = None,
    *,
    client: Optional[BilgeClient] = None,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
) -> Dict[str, Any]:
    """3 katmanlı BİLGE İlan Kalkanı hibrit analiz hattını uçtan uca ve çökmeden çalıştırır."""
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
    )

    is_valid, blocked_result = validate_input(text)
    if not is_valid and blocked_result is not None:
        empty_pre = analyze_listing_technical(
            text if isinstance(text, str) else "",
            category=category,
            listed_price=listed_price,
            market_price=market_price,
        )
        return {
            "analysis": blocked_result,
            "pre_analysis": empty_pre,
            "raw_response": "",
            "mode": "VALIDATION_GATE",
            "model_name": active_client.model_name,
            "category": category,
        }

    pre_analysis = analyze_listing_technical(
        text,
        category=category,
        listed_price=listed_price,
        market_price=market_price,
    )

    # Anlamsız rastgele karakter girdisi (T11): LLM halüsinasyonunu önle
    if pre_analysis.get("rastgele_metin") and not pre_analysis.get("has_technical_findings"):
        gib_result = {
            "risk_puani": 10,
            "risk_seviyesi": "Düşük",
            "dolandiricilik_turu": "Anlamsız / Geçersiz İçerik",
            "saldiri_turu": "Anlamsız / Geçersiz İçerik",
            "kirmizi_bayraklar": [],
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [
                {
                    "cumle": text.strip()[:160],
                    "neden": "Metin anlamlı bir ilan veya mesaj yerine rastgele karakter dizisi içermektedir.",
                }
            ],
            "saticiya_sorulacak_sorular": build_default_verification_questions(category, pre_analysis),
            "onerilen_aksiyon": (
                "Anlamsız karakter dizisi tespit edildi; lütfen gerçek bir ilan metni veya satıcı mesajı yapıştırın."
            ),
            "girdi_engellendi": False,
            "parse_hatasi": False,
            "hibrit_koruma_tetiklendi": False,
        }
        return {
            "analysis": gib_result,
            "pre_analysis": pre_analysis,
            "raw_response": "",
            "mode": "PRE_ANALYZER_GIBBERISH_GUARD",
            "model_name": active_client.model_name,
            "category": category,
        }

    try:
        raw_response = active_client.analyze(text, pre_analysis, category=category)
    except BilgeAPIError as exc:
        fallback = build_fallback_result(str(exc), pre_analysis=pre_analysis, category=category)
        fallback["api_hatasi"] = True
        return {
            "analysis": fallback,
            "pre_analysis": pre_analysis,
            "raw_response": "",
            "mode": "LIVE_API_ERROR",
            "model_name": active_client.model_name,
            "category": category,
        }

    parsed = parse_bilge_response(
        raw_response,
        fallback_pre_analysis=pre_analysis,
        category=category,
    )

    return {
        "analysis": parsed,
        "pre_analysis": pre_analysis,
        "raw_response": raw_response,
        "mode": "MOCK_MODE" if active_client.mock_mode else "LIVE_API",
        "model_name": active_client.model_name,
        "category": category,
    }


def chat_with_bilge(
    chat_history: List[Dict[str, Any]],
    tech_findings: Optional[Dict[str, Any]] = None,
    *,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
    timeout: Optional[int] = None,
    client: Optional[BilgeClient] = None,
) -> str:
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
        timeout=timeout,
    )
    return active_client.chat(chat_history, tech_findings or {})


def roleplay_scammer_reply(
    scenario_key: str,
    roleplay_history: List[Dict[str, Any]],
    *,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
    timeout: Optional[int] = None,
    client: Optional[BilgeClient] = None,
) -> str:
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
        timeout=timeout,
    )
    return active_client.roleplay(scenario_key, roleplay_history)


def batch_analyze_listings(
    rows: List[Dict[str, Any]],
    *,
    client: Optional[BilgeClient] = None,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    """CSV veya liste halindeki birden fazla ilanı sırayla tarayıp tablo özetini döndürür."""
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
    )
    results: List[Dict[str, Any]] = []
    for idx, row in enumerate(rows or [], 1):
        if not isinstance(row, dict):
            continue
        text = str(row.get("metin") or row.get("text") or row.get("ilan") or "").strip()
        category = str(row.get("kategori") or row.get("category") or "Genel").strip() or "Genel"
        listed_p = _safe_float(row.get("ilan_fiyati") or row.get("listed_price"))
        market_p = _safe_float(row.get("piyasa_fiyati") or row.get("market_price"))

        bundle = analyze_listing(
            text=text,
            category=category,
            listed_price=listed_p,
            market_price=market_p,
            client=active_client,
        )
        analysis = bundle["analysis"]
        pre = bundle["pre_analysis"]
        price_info = pre.get("price_info") or {}
        discount_str = (
            f"%{price_info['discount_pct']}"
            if price_info.get("discount_pct") is not None
            else "-"
        )

        results.append(
            {
                "No": idx,
                "Kategori": category,
                "İlan Özeti": (text[:70] + "…") if len(text) > 70 else text,
                "İndirim": discount_str,
                "Risk Puanı": int(analysis.get("risk_puani", 0)),
                "Risk Seviyesi": str(analysis.get("risk_seviyesi", "Düşük")),
                "Dolandırıcılık Türü": str(analysis.get("dolandiricilik_turu", "")),
                "Kırmızı Bayraklar": ", ".join(analysis.get("kirmizi_bayraklar", [])[:4]) or "Temiz",
                "Önerilen Aksiyon": str(analysis.get("onerilen_aksiyon", "")),
            }
        )
    return results


# Geriye dönük uyumluluk takma adları
run_full_analysis = analyze_listing
analyze_message = analyze_listing
