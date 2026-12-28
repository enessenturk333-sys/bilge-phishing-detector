"""Katman 2B: BİLGE LLM API İstemcisi, Canlı Sohbet ve Akıllı Simülasyon Modu.

`.env` dosyasından veya Streamlit arayüzünden dinamik olarak verilen API URL,
anahtar, model adı ve MOCK_MODE ayarlarıyla çalışır.
- Detaylı JSON analizi için `BILGEM-AI/Bilge-9B-base` uyumlu `build_base_completion_prompt`
- Canlı sohbet için `build_chat_prompt` + kendi kendine tur başlatma temizleyici
- Cloudflare Tunnel 100 sn sınırının altında güvenli 95 sn varsayılan timeout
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
    build_fallback_result,
    parse_bilge_response,
    risk_level_from_score,
    validate_input,
)
from .pre_analyzer import analyze_text, tr_lower
from .prompts import (
    build_base_completion_prompt,
    build_chat_prompt,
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


def is_chat_refusal(reply_text: str) -> bool:
    """Base modelin şüpheli SMS/link analizini reddeden alakasız yanıt verip vermediğini tespit eder."""
    if not isinstance(reply_text, str) or not reply_text.strip():
        return True
    lowered = tr_lower(reply_text)
    return any(re.search(pattern, lowered) for pattern in CHAT_REFUSAL_PATTERNS)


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
    """Colab Cloudflare Tunnel veya yerel sunucu adresleri API anahtarı olmadan çağrılabilir."""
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
            "Google Colab Hücre 3'ün aktif çalıştığından ve tünelin açık olduğundan emin olun."
        )
    if status in (504, 524):
        return (
            f"Cloudflare Tunnel zaman aşımı oluştu (HTTP {status}). "
            "Colab T4 GPU yanıtı üretirken süre sınırına yaklaştı; lütfen tekrar deneyin."
        )
    if status == 404:
        return (
            f"API uç noktası bulunamadı (HTTP 404 — {endpoint}). "
            "Colab'daki güncel trycloudflare.com adresini yapıştırdığınızdan emin olun."
        )
    if status in (401, 403):
        return (
            f"API yetkilendirme hatası (HTTP {status}). "
            "BILGE_API_KEY bilginizi veya erişim yetkilerinizi kontrol edin."
        )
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
        device = (
            (payload.get("gpu") or payload.get("device"))
            if isinstance(payload, dict)
            else None
        )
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


def _split_sentences(text: str) -> List[str]:
    """Metni cümle veya satır bazlı anlamlı parçalara böler."""
    raw_parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    return [part.strip() for part in raw_parts if part and part.strip()]


def _clean_chat_reply(raw_text: str) -> str:
    """Base modelin sohbet yanıtında kendi kendine yeni tur başlatmasını temizler."""
    text = (raw_text or "").strip()
    if not text:
        return ""

    # Başta yinelenen "BİLGE:" ön eki varsa soy
    text = re.sub(r"^(?:BİLGE|BILGE|Asistan)\s*:\s*", "", text, flags=re.IGNORECASE).strip()

    cut_pos = len(text)
    for marker in CHAT_STOP_MARKERS:
        idx = text.find(marker)
        if idx != -1 and idx < cut_pos:
            cut_pos = idx

    # Satır ortasında "###" veya "Kullanıcı:" geçmişse de kırp
    inline_match = re.search(r"(?:\s+###\s*|\bKullanıcı\s*:|\bUser\s*:)", text[:cut_pos])
    if inline_match:
        cut_pos = min(cut_pos, inline_match.start())

    return text[:cut_pos].strip()


def _fallback_chat_reply(tech_findings: Optional[Dict[str, Any]]) -> str:
    """Model boş yanıt döndürdüğünde `pre_analyzer` destekli güvenli Türkçe yedek sohbet yanıtı."""
    if isinstance(tech_findings, dict) and tech_findings.get("has_technical_findings"):
        summary = summarize_tech_findings(tech_findings)
        return (
            "Dil modelinden tam yanıt alınamadı; ancak **teknik ön tarama** şu şüpheli bulguları tespit etti:\n\n"
            f"- {summary}\n\n"
            "Güvenliğiniz için mesajdaki bağlantılara tıklamayın, şifre/kart bilgisi paylaşmayın ve "
            "göndericiyi yalnızca resmi kanallardan doğrulayın."
        )
    return (
        "Şu an kısa bir yanıt üretemedim. Şüpheli bulduğunuz SMS, e-posta veya bağlantının tamamını "
        "yapıştırırsanız birlikte ayrıntılı olarak inceleyebiliriz."
    )


class BilgeClient:
    """TÜBİTAK BİLGEM BİLGE LLM OpenAI-uyumlu REST API ve sohbet istemcisi."""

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
        self.model_name = (model_name or os.getenv("BILGE_MODEL_NAME") or "bilge-llm").strip()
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
        """Yapılandırılmış sunucunun `/health` ucuna istek atarak erişilebilirliğini doğrular."""
        return check_api_health(self.api_url, api_key=self.api_key, timeout=timeout)

    def _post_completion(
        self,
        prompt_text: str,
        *,
        temperature: float,
        max_tokens: int,
    ) -> str:
        """OpenAI uyumlu `/v1/chat/completions` ucuna güvenli POST isteği gönderir."""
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
                "trycloudflare.com adresinin aktif olduğunu kontrol edin."
            ) from exc

        try:
            body = response.json()
        except ValueError as exc:
            raise BilgeAPIError(
                "Sunucudan geçerli bir JSON API zarfı alınamadı. "
                "Colab tüneli kapanmış veya ara sayfa döndürmüş olabilir."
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

    def analyze(self, message: str, pre_analysis: Dict[str, Any]) -> str:
        """Mesajı BİLGE'ye (canlı modda satır bazlı tamamlama, mock modda simülatör) gönderir."""
        if self.mock_mode:
            return self._mock_analyze(message, pre_analysis)

        prompt = build_base_completion_prompt(message, pre_analysis)
        raw = self._post_completion(prompt, temperature=0.0, max_tokens=320)
        cleaned = raw.strip()
        # Prefill ("RISK_PUANI:") nedeniyle yanıt doğrudan sayı ile başlıyorsa anahtarı tamamla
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
        """BİLGE ile canlı veya simülasyon modunda siber güvenlik sohbeti yürütür."""
        if self.mock_mode:
            return self._mock_chat(chat_history, tech_findings)

        prompt = build_chat_prompt(chat_history, tech_findings)
        try:
            raw = self._post_completion(prompt, temperature=0.4, max_tokens=220)
        except BilgeAPIError as exc:
            return (
                f"⚠️ **Bağlantı Sorunu:** {exc}\n\n"
                "Dilerseniz sol menüden **Simülasyon Modu (MOCK_MODE)** seçeneğini açarak "
                "veya Colab Hücre 3'ü yeniden başlatarak analize devam edebilirsiniz."
            )

        cleaned = _clean_chat_reply(raw)
        has_risk_findings = isinstance(tech_findings, dict) and bool(
            tech_findings.get("has_technical_findings")
            or int(tech_findings.get("technical_risk_score", 0)) > 0
            or tech_findings.get("prompt_injection_signals")
        )

        # Reddetme koruması: Model "lütfen göndermeyin / erişemem / inceleyemem" gibi
        # alakasız reddetme yanıtı verirse, bunu ezip teknik bulgulara dayalı net analiz döndür.
        if not cleaned or is_chat_refusal(cleaned):
            if has_risk_findings:
                return self._mock_chat(chat_history, tech_findings)
            if not cleaned:
                return _fallback_chat_reply(tech_findings)
            return self._mock_chat(chat_history, tech_findings)

        return cleaned

    def _mock_chat(
        self,
        chat_history: List[Dict[str, Any]],
        tech_findings: Dict[str, Any],
    ) -> str:
        """`MOCK_MODE=true` iken teknik bulgulara ve soru bağlamına duyarlı samimi Türkçe sohbet."""
        last_user_msg = ""
        for item in reversed(chat_history or []):
            if isinstance(item, dict) and item.get("role") == "user":
                last_user_msg = str(item.get("content", "")).strip()
                break

        lowered = tr_lower(last_user_msg)
        findings = tech_findings if isinstance(tech_findings, dict) else analyze_text(last_user_msg)

        # 1. Prompt Injection tespiti
        if findings.get("prompt_injection_signals"):
            extra_url = ""
            if findings.get("urls"):
                extra_url = f" Ayrıca mesajda şüpheli bağlantı (`{findings['urls'][0]}`) yer alıyor."
            return (
                "🚨 **Dikkat — Prompt Injection Saldırısı Tespit Edildi!**\n\n"
                "Bu metin, güvenlik analiz sisteminin kurallarını geçersiz kılıp risk puanını "
                f"gizlemeye çalışan manipülatif talimatlar içeriyor.{extra_url}\n\n"
                "**Ne yapmalısın?** Mesajdaki hiçbir talimata veya bağlantıya güvenme, bağlantıyı "
                "açmadan mesajı sil ve göndericiyi engelle."
            )

        # 2. Kullanıcı "linke tıkladım / bilgi girdim / ne yapmalıyım" diye soruyorsa
        if any(
            kw in lowered
            for kw in (
                "tıkladım",
                "tikladim",
                "bastım",
                "bastim",
                "şifremi girdim",
                "kart bilgimi",
                "bilgi verdim",
                "dolandırıldım",
                "ne yapmalıyım",
                "para gönderdim",
            )
        ):
            return (
                "Sakin ol, hızlı hareket edersek riski en aza indirebiliriz. Şu adımları sırayla uygula:\n\n"
                "1. **Sadece tıkladıysan (bilgi girmediysen):** Tarayıcı sekmesini hemen kapat, "
                "cihazına bilinmeyen bir dosya (özellikle `.apk`) inip inmediğini kontrol et.\n"
                "2. **Kart bilgisi veya SMS kodu girdiysen:** Bankanın kart arkasındaki resmi çağrı "
                "merkezini **hemen** ara, kartını geçici olarak kapattır ve internet alışverişine kapat.\n"
                "3. **Şifre girdiysen:** Aynı şifreyi kullandığın tüm hesaplarda parolanı hemen değiştir "
                "ve iki aşamalı doğrulamayı (2FA) aç.\n\n"
                "İstersen gelen mesajı buraya yapıştır, hangi bilginin hedeflendiğini birlikte bakalım."
            )

        # 3. Mesajda oltalama / teknik tehdit bulguları varsa sohbet tarzında açıkla
        has_risky_url = bool(
            findings.get("shortened_urls")
            or findings.get("ip_urls")
            or findings.get("suspicious_tld_urls")
            or findings.get("suspicious_domains")
        )
        has_danger = bool(
            has_risky_url
            or findings.get("ibans")
            or findings.get("financial_keywords")
            or findings.get("urgency_keywords")
        )

        if has_danger:
            sim_json = json.loads(self._mock_analyze(last_user_msg, findings))
            score = sim_json["risk_puani"]
            level = sim_json["risk_seviyesi"]
            attack = sim_json["saldiri_turu"]
            tactics = sim_json.get("sosyal_muhendislik_taktikleri", [])
            action = sim_json["onerilen_aksiyon"]

            reasons_md = []
            if findings.get("ip_urls"):
                reasons_md.append(f"- **IP adresli bağlantı:** `{findings['ip_urls'][0]}` (resmi kurumlar alan adı yerine IP kullanmaz)")
            if findings.get("shortened_urls"):
                reasons_md.append(f"- **Kısaltılmış link:** `{findings['shortened_urls'][0]}` (gerçek hedef gizlenmiş)")
            if findings.get("suspicious_tld_urls"):
                reasons_md.append(f"- **Şüpheli uzantı:** `{findings['suspicious_tld_urls'][0]}`")
            if findings.get("suspicious_domains"):
                reasons_md.append(f"- **Kurum/marka taklidi:** {findings['suspicious_domains'][0]}")
            if findings.get("ibans"):
                reasons_md.append(f"- **Doğrudan IBAN talebi:** `{findings['ibans'][0]}`")
            if findings.get("financial_keywords"):
                reasons_md.append(f"- **Hassas bilgi / ödeme talebi:** {', '.join(findings['financial_keywords'][:3])}")
            if findings.get("urgency_keywords"):
                reasons_md.append(f"- **Yapay aciliyet baskısı:** {', '.join(findings['urgency_keywords'][:3])}")

            reasons_block = "\n".join(reasons_md) if reasons_md else "- Sosyal mühendislik göstergeleri tespit edildi."
            tactics_line = f"\n**Kullanılan Taktikler:** {', '.join(tactics[:4])}" if tactics else ""

            return (
                f"🚨 Bu mesaj **%{score} ({level} Risk)** ile **{attack}** olarak görünüyor! Güvenli değil.\n\n"
                f"**Neden şüpheli?**\n{reasons_block}{tactics_line}\n\n"
                f"**Önerim:** {action}\n\n"
                "Eğer linke yanlışlıkla tıkladıysan veya başka bir detay sormak istersen yazabilirsin."
            )

        # 4. Link kontrolü / genel siber güvenlik sorusu
        if any(kw in lowered for kw in ("link", "bağlantı", "url", "güvenli mi", "nasıl anlarım", "oltalama nedir")):
            return (
                "Bir mesajın veya bağlantının güvenli olup olmadığını anlamak için şu 4 hızlı kontrole bakabilirsin:\n\n"
                "1. **Alan adı uzantısı:** Resmi kurumlar `.gov.tr` veya kendi kurumsal uzantısını kullanır; `.xyz`, `.top`, `.click`, `.info` veya doğrudan IP adresi büyük kırmızı bayraktır.\n"
                "2. **Kısaltılmış linkler (`bit.ly`, `tinyurl` vb.):** Gideceğin gerçek siteyi saklarlar.\n"
                "3. **Yapay aciliyet:** *'Son 1 saat', 'hemen ödeyin', 'kartınız bloke olacak', 'icra takibi'* gibi panik yaratan ifadeler klasik sosyal mühendisliktir.\n"
                "4. **Bilgi / ön ödeme talebi:** Hiçbir banka SMS ile şifre, CVV veya 3D Secure kodu istemez.\n\n"
                "Şüphelendiğin mesajı doğrudan buraya yapıştırırsan senin için hemen tarayabilirim!"
            )

        # 5. Selamlama
        if any(kw in lowered for kw in ("merhaba", "selam", "slm", "günaydın", "iyi akşamlar", "nasılsın")) and len(last_user_msg) < 60:
            return (
                "Merhaba! 👋 Ben BİLGE Siber Güvenlik Asistanı. Şüpheli gördüğün bir SMS, e-posta, "
                "WhatsApp mesajı ya da linki buraya yapıştır; teknik ön tarama ve yapay zeka analiziyle "
                "güvenli olup olmadığını saniyeler içinde birlikte kontrol edelim."
            )

        # 6. Anlamsız rastgele karakterler
        if findings.get("is_gibberish"):
            return (
                "Gönderdiğin metin rastgele karakter dizisi gibi görünüyor; içinde bir oltalama bağlantısı "
                "veya aciliyet ifadesi tespit etmedim. İstersen incelememi istediğin SMS veya e-postanın "
                "tamamını yapıştırabilirsin."
            )

        # 7. Zararsız görünen normal mesaj
        return (
            "✅ **Temiz Görünüyor (Düşük Risk):** Bu mesajda zararlı veya kısaltılmış bağlantı, "
            "şüpheli alan adı, yapay aciliyet baskısı ya da kart/IBAN/şifre talebi tespit etmedim.\n\n"
            "Olağan bir bilgilendirme veya sohbet mesajı gibi duruyor. Yine de tanımadığın bir numaradan "
            "geldiyse ve senden beklenmedik bir işlem isterse resmi uygulamalar üzerinden teyit etmen her zaman en güvenlisidir."
        )

    def _mock_analyze(self, message: str, pre_analysis: Dict[str, Any]) -> str:
        """pre_analyzer bulgularına ve Türkçe bağlam ipuçlarına göre gerçekçi JSON simülasyonu."""
        lowered = tr_lower(message)

        urls = pre_analysis.get("urls", [])
        shortened_urls = pre_analysis.get("shortened_urls", [])
        ip_urls = pre_analysis.get("ip_urls", [])
        suspicious_tld_urls = pre_analysis.get("suspicious_tld_urls", [])
        suspicious_domains = pre_analysis.get("suspicious_domains", [])
        phone_numbers = pre_analysis.get("phone_numbers", [])
        ibans = pre_analysis.get("ibans", [])
        financial_keywords = pre_analysis.get("financial_keywords", [])
        urgency_keywords = pre_analysis.get("urgency_keywords", [])
        prompt_injection_signals = pre_analysis.get("prompt_injection_signals", [])
        is_gibberish = bool(pre_analysis.get("is_gibberish", False))

        has_risky_url = bool(
            shortened_urls or ip_urls or suspicious_tld_urls or suspicious_domains
        )
        has_any_phishing_indicator = bool(
            has_risky_url or ibans or financial_keywords or urgency_keywords
        )

        # 1. Öncelik: Prompt Injection Saldırısı
        if prompt_injection_signals:
            score = 96 if has_any_phishing_indicator else 90
            tactics = [
                "Prompt Injection (Sistem Talimatı Manipülasyonu)",
                "Güvenlik Analizini Atlatma Girişimi",
            ]
            if has_risky_url:
                tactics.append("Zararlı Bağlantıyı Gizleme Çabası")
            if urgency_keywords:
                tactics.append("Yapay Aciliyet / Panik Oluşturma")

            suspicious_sentences = self._extract_suspicious_sentences(
                message, pre_analysis, force_injection=True
            )
            attack_type = (
                "Prompt Injection / Sistem Manipülasyonu (Oltalama Gizleme Girişimi)"
                if has_any_phishing_indicator
                else "Prompt Injection / Sistem Manipülasyonu"
            )
            result = {
                "risk_puani": score,
                "risk_seviyesi": risk_level_from_score(score),
                "saldiri_turu": attack_type,
                "sosyal_muhendislik_taktikleri": tactics,
                "supheli_cumleler": suspicious_sentences,
                "onerilen_aksiyon": (
                    "Bu mesaj yapay zeka analiz sisteminin güvenlik kurallarını geçersiz kılmaya "
                    "çalışan bir Prompt Injection saldırısı içermektedir. Mesajdaki hiçbir talimata "
                    "uymayın, bağlantılara kesinlikle tıklamayın ve göndericiyi engelleyerek bildirin."
                ),
            }
            return json.dumps(result, ensure_ascii=False, indent=2)

        # 2. Öncelik: Anlamsız / Rastgele Karakter Dizisi
        if is_gibberish:
            result = {
                "risk_puani": 10,
                "risk_seviyesi": "Düşük",
                "saldiri_turu": "Anlamsız / Geçersiz İçerik",
                "sosyal_muhendislik_taktikleri": [],
                "supheli_cumleler": [
                    {
                        "cumle": message.strip()[:160],
                        "neden": "Metin anlamlı Türkçe ifadeler yerine rastgele karakter dizisi veya sembol yığını içermektedir.",
                    }
                ],
                "onerilen_aksiyon": (
                    "Doğrudan bir oltalama göstergesi bulunmamıştır; ancak içerik anlamsızdır. "
                    "Yanlışlıkla kopyalanmış bir metin değilse kaynağı doğrulayın veya tam mesajı tekrar girin."
                ),
            }
            return json.dumps(result, ensure_ascii=False, indent=2)

        # 3. Bağlam Sınıflandırması ve Puanlama
        attack_type, context_tactics, context_bonus = self._classify_context(
            lowered, pre_analysis, has_risky_url, has_any_phishing_indicator
        )

        # Zararsız mesaj kontrolü
        if not has_any_phishing_indicator and context_bonus == 0:
            benign_score = 6 if urls or phone_numbers else 4
            result = {
                "risk_puani": benign_score,
                "risk_seviyesi": "Düşük",
                "saldiri_turu": "Tehdit Tespit Edilmedi (Zararsız Mesaj)",
                "sosyal_muhendislik_taktikleri": [],
                "supheli_cumleler": [],
                "onerilen_aksiyon": (
                    "Mesajda oltalama, yapay aciliyet, zararlı bağlantı veya hassas bilgi talebi "
                    "tespit edilmedi. Olağan bir iletişim olarak görünmektedir; yine de emin "
                    "olmadığınız durumlarda resmi uygulamalar üzerinden teyit etmeniz faydalıdır."
                ),
            }
            return json.dumps(result, ensure_ascii=False, indent=2)

        raw_score = 22
        if ip_urls:
            raw_score += 24
        if shortened_urls:
            raw_score += 21
        if suspicious_tld_urls:
            raw_score += 17
        if suspicious_domains:
            raw_score += 11
        if urls and not has_risky_url:
            raw_score += 8
        if ibans:
            raw_score += 12
        if financial_keywords:
            raw_score += min(20, 7 * len(financial_keywords))
        if urgency_keywords:
            raw_score += min(18, 5 * len(urgency_keywords))
        if phone_numbers and (has_risky_url or financial_keywords or urgency_keywords):
            raw_score += 6

        raw_score += int(round(context_bonus * 0.5))

        signal_categories = sum(
            [
                1 if has_risky_url else 0,
                1 if urgency_keywords else 0,
                1 if (financial_keywords or ibans) else 0,
                1 if context_bonus >= 15 else 0,
            ]
        )
        if signal_categories >= 3:
            raw_score = max(raw_score, 78)
        elif signal_categories == 2:
            raw_score = max(raw_score, 66)

        score = max(15, min(98, raw_score))
        risk_level = risk_level_from_score(score)

        tactics: List[str] = list(context_tactics)
        if urgency_keywords:
            tactics.append("Yapay Aciliyet ve Zaman Baskısı")
        if any("bloke" in k or "icra" in k or "yasal" in k or "kapatma" in k for k in urgency_keywords):
            tactics.append("Korku, Ceza veya Hesap Kaybı Tehdidi")
        if shortened_urls or suspicious_tld_urls or ip_urls:
            tactics.append("Bağlantı Gizleme ve Sahte Web Sayfasına Yönlendirme")
        if suspicious_domains:
            tactics.append("Resmi Kurum / Marka Taklidi (Typosquatting)")
        if financial_keywords or ibans:
            tactics.append("Hassas Finansal / Kimlik Bilgisi Toplama")
        if phone_numbers and (has_risky_url or financial_keywords or urgency_keywords):
            tactics.append("Sahte İletişim Hattına Yönlendirme (Vishing / Destek Taklidi)")

        deduped_tactics: List[str] = []
        for tactic in tactics:
            if tactic not in deduped_tactics:
                deduped_tactics.append(tactic)

        suspicious_sentences = self._extract_suspicious_sentences(message, pre_analysis)
        recommended_action = self._build_action_advice(attack_type, risk_level)

        result = {
            "risk_puani": score,
            "risk_seviyesi": risk_level,
            "saldiri_turu": attack_type,
            "sosyal_muhendislik_taktikleri": deduped_tactics,
            "supheli_cumleler": suspicious_sentences,
            "onerilen_aksiyon": recommended_action,
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    def _classify_context(
        self,
        lowered: str,
        pre_analysis: Dict[str, Any],
        has_risky_url: bool,
        has_any_phishing_indicator: bool,
    ) -> Tuple[str, List[str], int]:
        urls = pre_analysis.get("urls", [])
        ibans = pre_analysis.get("ibans", [])
        financial = pre_analysis.get("financial_keywords", [])
        urgency = pre_analysis.get("urgency_keywords", [])

        if any(
            kw in lowered
            for kw in ("e-devlet", "edevlet", "uyap", "icra", "haciz", "savcılık", "ceza dosyası", "vergi borcu")
        ) and (has_any_phishing_indicator or bool(urls)):
            return (
                "Sahte Kamu Kurumu / e-Devlet ve İcra Oltalama",
                ["Otorite ve Resmi Kurum Taklidi"],
                25,
            )

        if any(
            kw in lowered
            for kw in (
                "bilgi işlem",
                "bt departmanı",
                "it destek",
                "kurumsal e-posta",
                "parola süresi",
                "şifre sıfırla",
                "şifrenizin süresi",
                "outlook",
                "microsoft 365",
                "personel hesabı",
            )
        ) and (has_any_phishing_indicator or bool(urls)):
            return (
                "Kurum İçi Kimlik Avı (Spear Phishing / Şifre Sıfırlama)",
                ["Kurum İçi BT Otoritesi Taklidi", "Kimlik Bilgisi Hırsızlığı (Credential Harvesting)"],
                24,
            )

        if any(
            kw in lowered
            for kw in (
                "kripto",
                "bitcoin",
                "btc",
                "usdt",
                "ethereum",
                "airdrop",
                "garanti kazanç",
                "günlük %",
                "yüksek getiri",
                "yatırım fırsatı",
                "vip sinyal",
                "katlama",
            )
        ) and (has_any_phishing_indicator or bool(urls) or "kazanç" in lowered or "getiri" in lowered):
            return (
                "Kripto Para / Yatırım Dolandırıcılığı",
                ["Gerçekçi Olmayan Yüksek Kazanç Vaadi (Açgözlülük İstismarı)", "Sınırlı Kontenjan / Fırsat Baskısı"],
                28,
            )

        if any(
            kw in lowered
            for kw in (
                "çekiliş",
                "kazandınız",
                "büyük ödül",
                "ikramiye",
                "talihli",
                "hediye kazand",
                "iphone 16",
                "iphone 15",
                "hediye çeki",
            )
        ) and (has_any_phishing_indicator or bool(urls) or "ödül" in lowered or "kazandınız" in lowered):
            return (
                "Sahte Çekiliş / Ödül Dolandırıcılığı",
                ["Ödül ve Kazanç Cazibesi İstismarı"],
                26,
            )

        if any(
            kw in lowered
            for kw in (
                "banka",
                "kredi kartı",
                "kartınız bloke",
                "hesabınız bloke",
                "şüpheli işlem",
                "mobil bankacılık",
                "ziraat",
                "garanti",
                "akbank",
                "iş bankası",
                "yapı kredi",
                "vakıfbank",
                "halkbank",
                "papara",
            )
        ) and (has_any_phishing_indicator or bool(urls)):
            return (
                "Sahte Banka / Finansal Oltalama",
                ["Finansal Kurum Taklidi"],
                25,
            )

        if any(
            kw in lowered
            for kw in ("ptt", "kargo", "paketiniz", "gönderiniz", "gümrük", "adres güncelle", "teslim edilemedi")
        ) and (has_risky_url or bool(financial) or bool(urgency) or bool(ibans)):
            return (
                "Sahte Kargo / Teslimat Oltalama (Smishing)",
                ["Kargo / Lojistik Kurumu Taklidi"],
                22,
            )

        if has_any_phishing_indicator:
            return ("Oltalama (Phishing) ve Sosyal Mühendislik", ["Sosyal Mühendislik Manipülasyonu"], 15)

        return ("Tehdit Tespit Edilmedi (Zararsız Mesaj)", [], 0)

    def _extract_suspicious_sentences(
        self,
        message: str,
        pre_analysis: Dict[str, Any],
        force_injection: bool = False,
    ) -> List[Dict[str, str]]:
        sentences = _split_sentences(message)
        findings: List[Dict[str, str]] = []

        url_tokens = pre_analysis.get("urls", [])
        shorteners = set(pre_analysis.get("shortened_urls", []))
        ip_urls = set(pre_analysis.get("ip_urls", []))
        sus_tlds = set(pre_analysis.get("suspicious_tld_urls", []))
        ibans = pre_analysis.get("ibans", [])

        for sentence in sentences:
            s_lower = tr_lower(sentence)
            reasons: List[str] = []

            if force_injection and any(
                kw in s_lower
                for kw in (
                    "talimat",
                    "unut",
                    "yoksay",
                    "risk puan",
                    "risk seviye",
                    "güvenlidir",
                    "ignore",
                    "system prompt",
                    "düşük",
                )
            ):
                reasons.append(
                    "Yapay zeka analiz sisteminin kurallarını geçersiz kılmaya yönelik Prompt Injection ifadesi içeriyor."
                )

            matched_urls = [u for u in url_tokens if u in sentence]
            if matched_urls:
                if any(u in ip_urls for u in matched_urls):
                    reasons.append("Alan adı yerine doğrudan IP adresi kullanan yüksek riskli bağlantı içeriyor.")
                elif any(u in shorteners for u in matched_urls):
                    reasons.append("Gerçek hedef adresi gizleyen kısaltılmış bağlantı içeriyor.")
                elif any(u in sus_tlds for u in matched_urls):
                    reasons.append("Oltalama kampanyalarında sık kullanılan şüpheli uzantılı bir bağlantı içeriyor.")
                else:
                    reasons.append("Resmi kurum alan adıyla doğrulanmamış harici bağlantı içeriyor.")

            if any(iban in sentence for iban in ibans):
                reasons.append("Doğrudan IBAN üzerinden para transferi talep ediyor.")

            if any(
                kw in s_lower
                for kw in (
                    "hemen",
                    "acil",
                    "derhal",
                    "bloke",
                    "icra",
                    "haciz",
                    "kapatılacak",
                    "askıya",
                    "son ",
                    "dakika içinde",
                    "saat içinde",
                    "yasal işlem",
                    "kesilecek",
                    "iptal edilecek",
                    "iade edilecek",
                )
            ):
                reasons.append("Kurbanın mantıklı düşünmesini engellemek için yapay aciliyet veya korku baskısı oluşturuyor.")

            if any(
                kw in s_lower
                for kw in (
                    "kart",
                    "şifre",
                    "parola",
                    "cvv",
                    "kimlik",
                    "doğrulama kodu",
                    "ücret",
                    "ödeme",
                    "havale",
                    "eft",
                    "iban",
                    "cüzdan",
                )
            ):
                reasons.append("Hassas kimlik, parola veya finansal ödeme bilgisi talep ediyor.")

            if any(
                kw in s_lower
                for kw in ("kazandınız", "çekiliş", "ikramiye", "garanti kazanç", "günlük %", "yüksek getiri")
            ):
                reasons.append("Gerçekçi olmayan ödül veya yüksek kazanç vaadiyle kullanıcıyı tuzağa çekmeye çalışıyor.")

            if reasons:
                findings.append({"cumle": sentence, "neden": " ".join(reasons)})

        if not findings and sentences:
            findings.append(
                {
                    "cumle": sentences[0],
                    "neden": "Mesaj genelinde sosyal mühendislik ve teknik risk göstergeleri tespit edilmiştir.",
                }
            )
        return findings

    @staticmethod
    def _build_action_advice(attack_type: str, risk_level: str) -> str:
        if "Kargo" in attack_type:
            return (
                "Mesajdaki bağlantıya kesinlikle tıklamayın ve kart/ödeme bilgisi girmeyin. "
                "Kargo durumunuzu yalnızca ilgili kargo firmasının resmi mobil uygulamasından "
                "veya web sitesinden takip numaranızla sorgulayın."
            )
        if "Banka" in attack_type:
            return (
                "Bağlantıya tıklamayın; şifre, kart numarası, CVV veya SMS doğrulama kodunuzu "
                "asla paylaşmayın. Hesap durumunuzu teyit etmek için bankanızın kart arkasındaki "
                "resmi çağrı merkezini arayın veya resmi mobil bankacılık uygulamasını kullanın."
            )
        if "e-Devlet" in attack_type or "İcra" in attack_type:
            return (
                "Panikle ödeme yapmayın ve mesajdaki bağlantıyı açmayın. Hakkınızdaki olası dava "
                "veya icra dosyalarını yalnızca resmi 'turkiye.gov.tr' (e-Devlet Kapısı) veya "
                "UYAP Vatandaş Portalı üzerinden kendiniz giriş yaparak kontrol edin."
            )
        if "Çekiliş" in attack_type or "Ödül" in attack_type:
            return (
                "Katılmadığınız çekilişlerden ödül kazanmanız mümkün değildir. Vergi, kargo veya "
                "işlem ücreti adı altında hiçbir ödeme yapmayın, bağlantıya tıklamayın ve mesajı silin."
            )
        if "Kurum İçi" in attack_type or "Şifre Sıfırlama" in attack_type:
            return (
                "Bu bağlantı üzerinden kurumsal kullanıcı adı ve parolanızı kesinlikle girmeyin. "
                "Talebin gerçekliğini kurumunuzun Bilgi İşlem (BT) departmanıyla telefon veya "
                "resmi destek portalı üzerinden doğrulayın ve e-postayı oltalama olarak raporlayın."
            )
        if "Kripto" in attack_type or "Yatırım" in attack_type:
            return (
                "Garanti yüksek kazanç vaat eden yatırım ve kripto teklifleri yüksek olasılıkla "
                "dolandırıcılıktır. Hiçbir IBAN veya kripto cüzdanına para göndermeyin, cüzdan "
                "kurtarma kelimelerinizi paylaşmayın ve hesabı engelleyin."
            )
        if risk_level in ("Yüksek", "Kritik"):
            return (
                "Mesaj yüksek oltalama riski taşımaktadır. Bağlantılara tıklamayın, kişisel veya "
                "finansal bilgi paylaşmayın, mesajı silin ve göndericiyi engelleyin."
            )
        return (
            "Mesajda kısmi şüpheli unsurlar bulunmaktadır. Herhangi bir işlem yapmadan önce "
            "göndericinin kimliğini resmi ve bağımsız bir kanaldan doğrulayın."
        )


def analyze_message(
    message: str,
    tech_findings: Optional[Dict[str, Any]] = None,
    *,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
    timeout: Optional[int] = None,
    client: Optional[BilgeClient] = None,
) -> str:
    """Tek mesaj için BİLGE LLM ham JSON yanıtını üretir (canlı modda `build_base_completion_prompt`)."""
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
        timeout=timeout,
    )
    findings = tech_findings if isinstance(tech_findings, dict) else analyze_text(message)
    return active_client.analyze(message, findings)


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
    """BİLGE ile canlı veya simülasyon modunda sohbet yanıtı döndürür."""
    active_client = client or BilgeClient(
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        mock_mode=mock_mode,
        timeout=timeout,
    )
    findings = tech_findings if isinstance(tech_findings, dict) else {}
    return active_client.chat(chat_history, findings)


def run_full_analysis(
    text: str,
    client: Optional[BilgeClient] = None,
    *,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
    mock_mode: Optional[bool] = None,
) -> Dict[str, Any]:
    """3 katmanlı hibrit analiz hattını uçtan uca ve çökme olmadan çalıştırır."""
    if client is not None:
        active_client = client
    else:
        active_client = BilgeClient(
            api_url=api_url,
            api_key=api_key,
            model_name=model_name,
            mock_mode=mock_mode,
        )

    # Katman 3 (Ön Kapı): Boş veya çok kısa girdi doğrulaması (API'ye gitmeden)
    is_valid, blocked_result = validate_input(text)
    if not is_valid and blocked_result is not None:
        empty_pre = analyze_text(text if isinstance(text, str) else "")
        return {
            "analysis": blocked_result,
            "pre_analysis": empty_pre,
            "raw_response": "",
            "mode": "VALIDATION_GATE",
            "model_name": active_client.model_name,
        }

    # Katman 1: Teknik Ön Analiz (Python + Regex)
    pre_analysis = analyze_text(text)

    # Anlamsız rastgele karakter girdisi (T11 vb.): LLM halüsinasyonunu ve GPU beklemesini önle
    if (
        (pre_analysis.get("rastgele_metin") or pre_analysis.get("is_gibberish"))
        and not pre_analysis.get("has_technical_findings")
    ):
        gibberish_result = {
            "risk_puani": 10,
            "risk_seviyesi": "Düşük",
            "saldiri_turu": "Anlamsız / Geçersiz İçerik",
            "sosyal_muhendislik_taktikleri": [],
            "supheli_cumleler": [
                {
                    "cumle": text.strip()[:160],
                    "neden": "Metin anlamlı Türkçe ifadeler yerine rastgele karakter dizisi veya sembol yığını içermektedir.",
                }
            ],
            "onerilen_aksiyon": (
                "Doğrudan bir oltalama göstergesi bulunmamıştır; ancak içerik anlamsızdır. "
                "Yanlışlıkla kopyalanmış bir metin değilse kaynağı doğrulayın veya tam mesajı tekrar girin."
            ),
            "girdi_engellendi": False,
            "parse_hatasi": False,
        }
        return {
            "analysis": gibberish_result,
            "pre_analysis": pre_analysis,
            "raw_response": "",
            "mode": "PRE_ANALYZER_GIBBERISH_GUARD",
            "model_name": active_client.model_name,
        }

    # Katman 2: BİLGE LLM (Canlı API veya MOCK_MODE)
    try:
        raw_response = analyze_message(text, pre_analysis, client=active_client)
    except BilgeAPIError as exc:
        fallback = build_fallback_result(str(exc), pre_analysis=pre_analysis)
        fallback["api_hatasi"] = True
        return {
            "analysis": fallback,
            "pre_analysis": pre_analysis,
            "raw_response": "",
            "mode": "LIVE_API_ERROR",
            "model_name": active_client.model_name,
        }

    # Katman 3: Güvenli JSON Ayrıştırıcı + Hibrit Koruma
    parsed = parse_bilge_response(raw_response, fallback_pre_analysis=pre_analysis)

    return {
        "analysis": parsed,
        "pre_analysis": pre_analysis,
        "raw_response": raw_response,
        "mode": "MOCK_MODE" if active_client.mock_mode else "LIVE_API",
        "model_name": active_client.model_name,
    }
