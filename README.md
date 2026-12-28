# 🛡️ BİLGE İlan Kalkanı — İkinci El & Kiralık Ev Sahte İlan / Kapora Dolandırıcılığı Dedektörü

[![From Hugging Face](https://img.shields.io/badge/%F0%9F%A4%97%20From%20Hugging%20Face-BILGEM--AI%2FBilge--9B--base-FFD21E?style=for-the-badge)](https://huggingface.co/BILGEM-AI/Bilge-9B-base)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb)

- 🤗 **From Hugging Face (Resmi Model):** [https://huggingface.co/BILGEM-AI/Bilge-9B-base](https://huggingface.co/BILGEM-AI/Bilge-9B-base)
- 🚀 **Google Colab Ücretsiz T4 GPU + Tek Tık Canlı Web Sitesi:** [https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb](https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb)

**BİLGE İlan Kalkanı**, Türkiye'deki ikinci el alışveriş platformları (Sahibinden, Letgo, Dolap, Arabam vb.) ve kiralık emlak ilanlarında yaygın görülen **kapora dolandırıcılığı**, **sahte "Param Güvende" / taklit ödeme linkleri (typosquatting)**, **aşırı düşük yem fiyat anomalileri** ve **platform dışına çekme tuzaklarını** tespit etmek için **TÜBİTAK BİLGEM BİLGE (`BILGEM-AI/Bilge-9B-base`)** ile geliştirilmiş 3 katmanlı hibrit yapay zeka güvenlik platformudur.

---

## ✨ Öne Çıkan Özellikler

1. **🔍 Detaylı İlan & Kapora Analizi:**
   - **Fiyat Anomali Motoru:** İlan fiyatı ile piyasa fiyatını karşılaştırarak `%50+` (Kritik Yem) ve `%35–49` (Aşırı Düşük) indirim anomalilerini otomatik işaretler.
   - **Sahte "Param Güvende" & Typosquatting Dedektörü:** Resmi platform beyaz listesi dışındaki taklit alan adlarını (`difflib.SequenceMatcher >= 0.72` + anahtar kelime eşleşmesi) anında yakalar.
   - **🖍️ Metin Üzerinde İşaretli Tuzaklar:** İlan metnindeki kapora, IBAN, sahte link ve hikâye kalıplarını XSS-güvenli (`html.escape`) renkli `<mark>` vurgularıyla gösterir.
   - **🎯 Satıcıyı Test Etme Soruları + HTML Rapor & USOM/CİMER İhbar Taslağı:** Kategoriye özel doğrulama soruları, yazdırılabilir tek dosya HTML rapor indirme ve kopyalanabilir resmi şikâyet taslağı üretir.
2. **💬 BİLGE İlan Danışmanı (Canlı Sohbet):**
   - Şüpheli ilan metinlerini, WhatsApp mesajlarını veya ödeme linklerini yapıştırarak BİLGE ile karşılıklı sohbet edin (reddetme koruma filtresi ve teknik ön tarama uyarı şeridiyle).
3. **🎭 Dolandırıcıyla Pratik Yap (Eğitim Simülasyonu + Güvenlik Karnesi):**
   - 3 gerçekçi senaryoda (Ucuz Kiralık Ev + Tayin, Sahte Param Güvende iPhone, Şehir Dışı Kapora Araç) satıcıyla güvenli yer tutucularla (`[ÖRNEK-IBAN]`, `http://sahte-ornek-link.test`) pazarlık yapıp sonunda 0–100 **Dolandırıcılık Farkındalık Karnesi** alın.
4. **📊 Toplu İlan Tarama (CSV):**
   - CSV dosyanızı yükleyin veya tek tıkla 8 ilanlık örnek veri setini tarayıp özet metrikleri, risk dağılım grafiğini ve indirilebilir CSV raporunu görün.
5. **🔐 6 Haneli PIN Destekli Şifreli Hugging Face Token Kasası:**
   - `PBKDF2-HMAC-SHA256` (310.000 iterasyon, benzersiz salt) + `Fernet` (AES) şifreleme ve 5 hatalı denemede 60 saniye brute-force kilidi ile uzun `hf_...` token'ınızı güvenle saklayıp 6 rakamla hızlı giriş yapın.

---

## 🏗️ 3 Katmanlı Hibrit Mimari

```text
İlan Metni + Kategori + (Opsiyonel İlan / Piyasa Fiyatı)
      │
      ▼
[Katman 1: İlan & Kapora Teknik Motoru — src/pre_analyzer.py]
  • Fiyat Anomali Motoru (%50+ Kritik Yem / %35+ Aşırı Düşük)
  • Sahte Param Güvende / Typosquatting + Kısa/IP/Şüpheli Uzantılı Linkler
  • Türk IBAN, Kapora / Ön Ödeme, WhatsApp / Platform Dışına Çekme
  • Tayin / Yurtdışı Hikâyeleri, Yapay Kıtlık, Fatura/Ekspertiz Kaçınma
  • XSS-Güvenli Inline Highlighting + Prompt Injection & Rastgele Metin Koruması
      │
      ▼
[Katman 2: BİLGE-9B-base Entegrasyonu — src/prompts.py & src/bilge_client.py]
  • Satır bazlı kırılmaz few-shot tamamlama (`RISK_PUANI:` prefill)
  • Canlı Sohbet (`BİLGE:` prefill + reddetme koruması) ve Roleplay (`SATICI:` prefill)
  • Colab T4 GPU'da `BilgeStoppingCriteria` (yalnızca yeni token dilimi) + `MOCK_MODE`
      │
      ▼
[Katman 3: Çift Modlu Ayrıştırıcı & Hibrit Koruma — src/parser.py & src/report_export.py]
  • JSON + Satır Bazlı Key-Value ayrıştırıcı, kategoriye özel doğrulama soruları
  • Sahte Param Güvende (>=90), Kapora+IBAN/Fiyat (>=85), Prompt Injection (>=85) kalkanı
  • Roleplay Güvenlik Karnesi, Yazdırılabilir HTML Rapor ve USOM/CİMER İhbar Taslağı
```

---

## ☁️ Google Colab (Ücretsiz T4 GPU) ile Tek Tıkla Canlı Web Sitesi

Bilgisayarınızda PowerShell açmadan veya URL kopyalamadan **BİLGE İlan Kalkanı**'nı doğrudan Google Colab T4 GPU üzerinde açabilirsiniz:

1. Üstteki **Open in Colab** rozetine tıklayın ve **Çalışma Zamanı → Çalışma zamanı türünü değiştir → T4 GPU** seçin.
2. **Çalışma Zamanı → Tümünü Çalıştır (Run all)** deyin:
   - **Hücre 1–3:** Paketler, `cloudflared`, 6 haneli PIN destekli HF girişi, 4-bit `Bilge-9B-base` ve 3 modlu FastAPI GPU sunucusu (`127.0.0.1:8000`) açılır.
   - **Hücre 4:** 12 gerçekçi ilan/kapora senaryosu canlı BİLGE üzerinde çalıştırılıp `tests/test_results.md` raporu gösterilir.
   - **Hücre 5:** Streamlit arayüzü canlı BİLGE'ye bağlı olarak başlatılır ve Cloudflare Tunnel üzerinden tek tık web sitesi butonu üretilir.
3. En altta beliren **🛡️ BİLGE İlan Kalkanı Canlı Web Sitesini Aç** butonuna tıklayın!

---

## 📁 Proje Klasör Yapısı

```text
bilge-phishing-detector/
├── app.py                        # 4 modlu BİLGE İlan Kalkanı Streamlit arayüzü
├── colab/
│   └── bilge_colab_server.ipynb  # 5 hücreli Google Colab T4 GPU + Tek Tık Canlı Web Sitesi
├── src/
│   ├── __init__.py
│   ├── pre_analyzer.py           # Katman 1: Fiyat anomalisi, sahte Param Güvende, kapora/IBAN, HTML vurgulama
│   ├── prompts.py                # Katman 2A: İlan analizi, sohbet ve 3 roleplay senaryosu promptları
│   ├── bilge_client.py           # Katman 2B: OpenAI-uyumlu BİLGE istemcisi, sohbet, roleplay, toplu tarama
│   ├── parser.py                 # Katman 3: Çift modlu ayrıştırıcı, hibrit koruma, roleplay karnesi
│   ├── report_export.py          # Yazdırılabilir HTML rapor ve USOM/CİMER ihbar taslağı üreticisi
│   └── token_vault.py            # 6 haneli PIN destekli PBKDF2+Fernet Token Kasası (brute-force korumalı)
├── tests/
│   ├── test_cases.json           # 12 gerçekçi Türkiye ilan/kapora test senaryosu
│   ├── run_tests.py              # 12 senaryo + tüm birim testleri ve Markdown rapor üreticisi
│   └── test_results.md           # Otomatik oluşturulan test sonuç raporu
├── requirements.txt
├── .env.example
├── .gitignore                    # .env, .vault/, *token_vault*.json, .venv/, history.json hariç
└── README.md
```

---

## ⚙️ Yerel Kurulum ve Çalıştırma (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env

# Otomatik 12 senaryo + tüm birim testlerini çalıştır
.\.venv\Scripts\python.exe tests/run_tests.py

# Web uygulamasını başlat
.\.venv\Scripts\streamlit.exe run app.py
```
