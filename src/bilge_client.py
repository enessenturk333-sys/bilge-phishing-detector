"""Katman 2B: BİLGE LLM API İstemcisi ve Akıllı Simülasyon Modu.

`.env` dosyasından BILGE_API_URL, BILGE_API_KEY, BILGE_MODEL_NAME ve MOCK_MODE
ayarlarını okur. OpenAI uyumlu `/chat/completions` REST API formatında istek atar.
MOCK_MODE=true iken gerçek API anahtarı gerektirmeden `pre_analyzer` bulgularına
dayalı gerçekçi ve tutarlı Türkçe JSON analiz çıktısı üretir.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

from .parser import build_fallback_result, parse_bilge_response, risk_level_from_score, validate_input
from .pre_analyzer import analyze_text, tr_lower
from .prompts import SYSTEM_PROMPT, build_user_prompt


class BilgeAPIError(RuntimeError):
    """BİLGE REST API çağrısı sırasında oluşan ağ veya protokol hatası."""


def _parse_bool_env(value: Optional[str], default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "evet", "on"}


def _split_sentences(text: str) -> List[str]:
    """Metni cümle veya satır bazlı anlamlı parçalara böler."""
    raw_parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    return [part.strip() for part in raw_parts if part and part.strip()]


class BilgeClient:
    """TÜBİTAK BİLGEM BİLGE LLM OpenAI-uyumlu REST API istemcisi."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        mock_mode: Optional[bool] = None,
        timeout: Optional[int] = None,
    ) -> None:
        load_dotenv()

        self.api_url = (api_url or os.getenv("BILGE_API_URL") or "https://api.bilge.tubitak.gov.tr/v1").strip()
        self.api_key = (api_key if api_key is not None else os.getenv("BILGE_API_KEY", "")).strip()
        self.model_name = (model_name or os.getenv("BILGE_MODEL_NAME") or "bilge-llm").strip()
        self.mock_mode = (
            mock_mode
            if mock_mode is not None
            else _parse_bool_env(os.getenv("MOCK_MODE"), default=True)
        )
        env_timeout = os.getenv("BILGE_TIMEOUT", "30")
        try:
            self.timeout = timeout if timeout is not None else int(env_timeout)
        except ValueError:
            self.timeout = 30

    @property
    def completions_endpoint(self) -> str:
        base = self.api_url.rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        return f"{base}/chat/completions"

    def analyze(self, message: str, pre_analysis: Dict[str, Any]) -> str:
        """Mesajı BİLGE LLM'e (veya MOCK_MODE aktifse simülatöre) gönderip ham JSON döndürür."""
        if self.mock_mode:
            return self._mock_analyze(message, pre_analysis)
        return self._live_api_request(message, pre_analysis)

    def _live_api_request(self, message: str, pre_analysis: Dict[str, Any]) -> str:
        if not self.api_key or self.api_key in {"your_bilge_api_key_here", "BURAYA_API_ANAHTARINIZI_YAZIN"}:
            raise BilgeAPIError(
                "Canlı API modu (MOCK_MODE=false) seçili ancak geçerli bir BILGE_API_KEY tanımlı değil."
            )

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(message, pre_analysis)},
            ],
            "temperature": 0.1,
        }

        try:
            response = requests.post(
                self.completions_endpoint,
                headers=headers,
                json=payload,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.Timeout as exc:
            raise BilgeAPIError(f"BİLGE API isteği zaman aşımına uğradı ({self.timeout} sn).") from exc
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "Bilinmiyor"
            raise BilgeAPIError(f"BİLGE API HTTP hatası döndürdü (HTTP {status}).") from exc
        except requests.RequestException as exc:
            raise BilgeAPIError(f"BİLGE API sunucusuna bağlanılamadı: {exc}") from exc

        try:
            body = response.json()
            choices = body.get("choices") or []
            content = choices[0]["message"]["content"]
            if not isinstance(content, str):
                raise ValueError("Yanıt içeriği metin formatında değil.")
            return content
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise BilgeAPIError(
                "BİLGE API yanıtı beklenen OpenAI chat/completions yapısında değil."
            ) from exc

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

        # Risk puanı hesabı (teknik bulgular + bağlamsal ağırlık, doygunluk dengeli)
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

        # Çoklu tehlike sinyali birleşim alt tabanı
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

        # Sosyal mühendislik taktikleri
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

        # Yinelenen taktikleri sırayı koruyarak temizle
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
        """Mesajın tematik saldırı türünü ve bağlamsal ek puanını belirler."""
        urls = pre_analysis.get("urls", [])
        ibans = pre_analysis.get("ibans", [])
        financial = pre_analysis.get("financial_keywords", [])
        urgency = pre_analysis.get("urgency_keywords", [])

        # 1. Sahte e-Devlet / İcra / Hukuki Tehdit
        if any(
            kw in lowered
            for kw in ("e-devlet", "edevlet", "uyap", "icra", "haciz", "savcılık", "ceza dosyası", "vergi borcu")
        ) and (has_any_phishing_indicator or bool(urls)):
            return (
                "Sahte Kamu Kurumu / e-Devlet ve İcra Oltalama",
                ["Otorite ve Resmi Kurum Taklidi"],
                25,
            )

        # 2. Kurum İçi Sahte Şifre Sıfırlama / BT Oltalama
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

        # 3. Kripto / Yatırım Tuzağı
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

        # 4. Sahte Çekiliş / Ödül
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

        # 5. Sahte Banka / Kart Blokesi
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

        # 6. Sahte PTT / Kargo / Teslimat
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


def run_full_analysis(
    text: str,
    client: Optional[BilgeClient] = None,
) -> Dict[str, Any]:
    """3 katmanlı hibrit analiz hattını uçtan uca ve çökme olmadan çalıştırır."""
    active_client = client or BilgeClient()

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

    # Katman 2: BİLGE LLM (Canlı API veya MOCK_MODE)
    try:
        raw_response = active_client.analyze(text, pre_analysis)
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

    # Katman 3: Güvenli JSON Ayrıştırıcı
    parsed = parse_bilge_response(raw_response, fallback_pre_analysis=pre_analysis)

    return {
        "analysis": parsed,
        "pre_analysis": pre_analysis,
        "raw_response": raw_response,
        "mode": "MOCK_MODE" if active_client.mock_mode else "LIVE_API",
        "model_name": active_client.model_name,
    }
