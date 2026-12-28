# 🛡️ BİLGE Oltalama (Phishing) ve Sosyal Mühendislik Dedektörü

[![From Hugging Face](https://img.shields.io/badge/%F0%9F%A4%97%20From%20Hugging%20Face-BILGEM--AI%2FBilge--9B--base-FFD21E?style=for-the-badge)](https://huggingface.co/BILGEM-AI/Bilge-9B-base)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb)

- 🤗 **From Hugging Face (Resmi Model):** [https://huggingface.co/BILGEM-AI/Bilge-9B-base](https://huggingface.co/BILGEM-AI/Bilge-9B-base)
- 🚀 **Google Colab T4 GPU + Tek Tık Canlı Web Sitesi:** [https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb](https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb)

TÜBİTAK BİLGEM **BİLGE Büyük Dil Modeli (LLM)** entegrasyonu ile geliştirilmiş, Türkçe SMS, e-posta ve anlık mesajlardaki oltalama (phishing), sosyal mühendislik ve Prompt Injection saldırılarını tespit eden **3 katmanlı hibrit** Python + Streamlit web uygulamasıdır.

---

## 🎯 Proje Amacı

Geleneksel anahtar kelime filtreleri bağlama dayalı sosyal mühendislik saldırılarını kaçırabilirken, yalnızca dil modellerine dayalı çözümler ise deterministik teknik göstergeleri (IP adresli URL, kısaltılmış link, IBAN deseni vb.) veya Prompt Injection saldırılarını gözden kaçırabilmektedir. Bu proje, **deterministik teknik ön analiz**, **BİLGE LLM anlamsal değerlendirmesi** ve **güvenli çıktı ayrıştırma** katmanlarını birleştirerek hem güvenilir hem de açıklanabilir Türkçe tehdit analizi sunar.

---

## 🏗️ 3 Katmanlı Hibrit Mimari

```text
Kullanıcı Mesajı
      │
      ▼
[Ön Doğrulama Kapısı — src/parser.py]
  • Boş veya çok kısa girdileri API'ye gitmeden yakalar
      │
      ▼
[Katman 1: Teknik Ön Analiz — src/pre_analyzer.py]
  • URL, kısaltılmış link (bit.ly, tinyurl, t.co, goo.gl vb.)
  • IP adresli URL'ler ve şüpheli uzantılar (.xyz, .top, .click, .info, .tk vb.)
  • Taklit kurum/marka alan adları, telefon numaraları, IBAN ve finansal anahtar kelimeler
  • Yapay aciliyet ifadeleri ("hemen", "son 1 saat", "bloke", "icra", "hesabınız kapatılacak")
  • Prompt Injection sinyalleri ve anlamsız metin kontrolü
      │
      ▼
[Katman 2: BİLGE LLM Entegrasyonu — src/bilge_client.py & src/prompts.py]
  • OpenAI uyumlu `/chat/completions` REST API çağrısı (`requests`)
  • Prompt Injection korumalı ve katı JSON zorlayıcı Türkçe sistem promptu
  • API anahtarı olmadan tam test için akıllı simülasyon modu (`MOCK_MODE=true`)
      │
      ▼
[Katman 3: Güvenli Çıktı Ayrıştırıcı — src/parser.py]
  • Markdown kod bloklarını (```json ... ```) temizler ve şemayı doğrular
  • Hatalı/eksik JSON yanıtlarında çökmeden güvenli varsayılan çıktı üretir
      │
      ▼
[Streamlit Türkçe Arayüz — app.py]
  • Sol menüden iki çalışma modu:
    1) 💬 BİLGE ile Sohbet & SMS Testi (canlı sohbet + teknik ön tarama şeridi)
    2) 🔍 Detaylı Rapor Analizi (renkli risk göstergesi, taktikler, şüpheli cümleler, history.json)
  • Dinamik BİLGE / Colab API URL ayarı ve `/health` bağlantı testi
```

---

## 📁 Proje Klasör Yapısı

```text
bilge-phishing-detector/
├── app.py                  # Streamlit Türkçe web arayüzü
├── requirements.txt        # Proje bağımlılıkları
├── .env.example            # API yapılandırma şablonu (gerçek anahtar içermez)
├── .gitignore              # Git dışı bırakılacak dosyalar (.env, .venv, history.json vb.)
├── README.md               # Proje dokümantasyonu
├── colab/
│   └── bilge_colab_server.ipynb  # Google Colab ücretsiz T4 GPU BİLGE API sunucusu + Cloudflare Tunnel
├── src/
│   ├── __init__.py
│   ├── pre_analyzer.py     # Katman 1: Python + Regex teknik ön analiz modülü
│   ├── prompts.py          # Katman 2A: BİLGE Türkçe sistem promptu ve istek oluşturucu
│   ├── bilge_client.py     # Katman 2B: OpenAI-uyumlu BİLGE REST API istemcisi + MOCK_MODE
│   └── parser.py           # Katman 3: Girdi doğrulayıcı ve güvenli JSON ayrıştırıcı
└── tests/
    ├── test_cases.json     # 12 Türkçe test senaryosu (6 oltalama, 3 zararsız, 3 sınır durumu)
    ├── run_tests.py        # Otomatik test çalıştırıcı ve rapor üretici
    └── test_results.md     # Otomatik oluşturulan Markdown test sonuç raporu
```

---

## ☁️ Google Colab (Ücretsiz T4 GPU) ile Tek Tıkla Canlı Web Sitesi

Yerel bilgisayarınızda PowerShell açmadan veya URL kopyalamadan **TÜBİTAK BİLGEM BİLGE (`BILGEM-AI/Bilge-9B-base`)** modelini Google Colab ücretsiz T4 GPU üzerinde çalıştırıp doğrudan canlı web arayüzünü açabilirsiniz:

1. **Colab Notebook'u Açın ve T4 GPU Seçin:**
   - Sayfanın üstündeki **Open in Colab** rozetine (veya [bu bağlantıya](https://colab.research.google.com/github/enessenturk333-sys/bilge-phishing-detector/blob/main/colab/bilge_colab_server.ipynb)) tıklayın.
   - **Çalışma Zamanı (Runtime) → Çalışma zamanı türünü değiştir → T4 GPU** seçeneğini aktif edin.
2. **"Tümünü Çalıştır" (Run All) Deyin:**
   - **Hücre 1–3:** Paketler, `cloudflared`, 4-bit `Bilge-9B-base` modeli ve optimize FastAPI sunucusu (`127.0.0.1:8000`) başlatılır.
   - **Hücre 4:** 12 senaryoluk canlı BİLGE testi satır satır çalıştırılıp `tests/test_results.md` raporu gösterilir.
   - **Hücre 5:** Streamlit web arayüzü canlı BİLGE'ye bağlı olarak başlatılır ve Cloudflare Tunnel üzerinden herkese açık tek tık linki üretilir.
3. **Tıklayıp Konuşun:**
   - En altta beliren **🌐 BİLGE AI Canlı Web Sitesini Aç (Tıkla ve Konuş)** butonuna tıklayın (Colab sekmesini açık bıraktığınız sürece site aktif kalır).

---

## ⚙️ Kurulum

### 1. Sanal Ortam Oluşturma ve Bağımlılıkları Yükleme

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. `.env` Yapılandırması

`.env.example` dosyasını `.env` olarak kopyalayın:

```powershell
Copy-Item .env.example .env
```

`.env` dosya içeriği:

```env
BILGE_API_URL=https://api.bilge.tubitak.gov.tr/v1
BILGE_API_KEY=your_bilge_api_key_here
BILGE_MODEL_NAME=bilge-llm
MOCK_MODE=true
BILGE_TIMEOUT=95
```

- **Simülasyon Modu (`MOCK_MODE=true`):** BİLGE API anahtarı girilmeden önce `pre_analyzer.py` bulgularına göre gerçekçi ve tutarlı Türkçe JSON analiz sonuçları üretir.
- **Canlı BİLGE API Modu (`MOCK_MODE=false`):** TÜBİTAK BİLGEM tarafından sağlanan geçerli `BILGE_API_URL`, `BILGE_API_KEY` ve `BILGE_MODEL_NAME` değerleri ile `/chat/completions` uç noktasına doğrudan istek gönderir.

---

## 🚀 Uygulamayı Çalıştırma

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

(Sanal ortam aktif ise doğrudan `streamlit run app.py` komutunu kullanabilirsiniz.)

---

## 🧪 Otomatik Testleri Çalıştırma

12 senaryoluk test paketini (6 oltalama, 3 zararsız, 3 sınır durumu) ve güvenli ayrıştırıcı kontrollerini çalıştırmak için:

```powershell
.\.venv\Scripts\python.exe tests/run_tests.py
```

Test tamamlandığında:
- Terminale renkli/hizalı özet tablo basılır.
- Proje raporunda doğrudan kullanılabilecek Markdown tablosu `tests/test_results.md` dosyasına yazılır.

---

## 📋 Beklenen JSON Çıktı Şeması

```json
{
  "risk_puani": 92,
  "risk_seviyesi": "Kritik",
  "saldiri_turu": "Sahte Kargo / Teslimat Oltalama (Smishing)",
  "sosyal_muhendislik_taktikleri": [
    "Kargo / Lojistik Kurumu Taklidi",
    "Yapay Aciliyet ve Zaman Baskısı"
  ],
  "supheli_cumleler": [
    {
      "cumle": "Hemen onaylayın: http://ptt-kargo-teslimat.xyz/guncelle",
      "neden": "Şüpheli uzantılı sahte alan adı ve acil tıklama yönlendirmesi içeriyor."
    }
  ],
  "onerilen_aksiyon": "Bağlantıya tıklamayın, kargo durumunuzu yalnızca resmi uygulamadan kontrol edin."
}
```
