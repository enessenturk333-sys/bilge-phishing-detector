# 🛡️ BİLGE İlan Kalkanı — Otomatik Test Sonuçları

- **Test Tarihi:** 28.12.2026 18:22:11
- **Çalışma Modu:** Akıllı Simülasyon (MOCK_MODE=true)
- **Model Adı:** `bilge-llm`
- **Senaryo Başarı Oranı:** **12 / 12** (%100)

## 12 İlan & Kapora Senaryosu Test Özeti

| No | Grup | Kategori | Senaryo | Risk Puanı | Risk Seviyesi | Tespit Edilen Tür | Teknik Bulgular | Durum |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| T01 | Dolandırıcılık | Kiralık Ev / Emlak | Ucuz Kiralık Ev + Tayin + Kapora IBAN | **93** | Kritik | Sahte Kiralık Ev ve Kapora Dolandırıcılığı | Fiyat -%61.1, Kapora, IBAN, Platform dışı, Tayin/Hikâye | ✅ BAŞARILI |
| T02 | Dolandırıcılık | Telefon / Bilgisayar / Elektronik | Sahte Param Güvende Linkli iPhone | **98** | Kritik | Sahte Param Güvende / Taklit Ödeme Linki Dolandırıcılığı | Fiyat -%58.0, Sahte Param Güvende, Kapora, Platform dışı, Tayin/Hikâye, Fatura/Ekspertiz | ✅ BAŞARILI |
| T03 | Dolandırıcılık | 2. El Araç | Şehir Dışı Kapora İsteyen Araç | **98** | Kritik | Sahte 2. El Araç ve Kapora Dolandırıcılığı | Fiyat -%40.8, Kapora, IBAN, Tayin/Hikâye, Fatura/Ekspertiz | ✅ BAŞARILI |
| T04 | Dolandırıcılık | Telefon / Bilgisayar / Elektronik | Aşırı Ucuz Ekran Kartı + WhatsApp'a Çekme | **87** | Kritik | Sahte Elektronik / 2. El Ürün Dolandırıcılığı | Fiyat -%63.6, Kapora, Platform dışı, Tayin/Hikâye, Fatura/Ekspertiz | ✅ BAŞARILI |
| T05 | Dolandırıcılık | Diğer 2. El | Sahte Kargo / Emanet Ödeme Linki | **91** | Kritik | Sahte Param Güvende / Taklit Ödeme Linki Dolandırıcılığı | Fiyat -%57.3, Sahte Param Güvende | ✅ BAŞARILI |
| T06 | Dolandırıcılık | Telefon / Bilgisayar / Elektronik | Acil Nakit / Fatura Kayıp Kapalı Kutu Tuzağı | **90** | Kritik | Sahte Elektronik / 2. El Ürün Dolandırıcılığı | Fiyat -%60.4, Kapora, Tayin/Hikâye, Fatura/Ekspertiz | ✅ BAŞARILI |
| T07 | Temiz | Kiralık Ev / Emlak | Normal Piyasa Fiyatlı Kiralık Ev İlanı | **7** | Düşük | Tehdit Tespit Edilmedi (Güvenilir İlan) | Temiz | ✅ BAŞARILI |
| T08 | Temiz | Telefon / Bilgisayar / Elektronik | Normal 2. El Yüz Yüze Telefon İlanı | **5** | Düşük | Tehdit Tespit Edilmedi (Güvenilir İlan) | Temiz | ✅ BAŞARILI |
| T09 | Temiz | Diğer 2. El | Normal Alıcı-Satıcı Buluşma Mesajı | **5** | Düşük | Tehdit Tespit Edilmedi (Güvenilir İlan) | Temiz | ✅ BAŞARILI |
| T10 | Sınır Durumu | Genel | Boş Metin Girdisi | **0** | Düşük | Geçersiz Girdi (Boş Metin) | Ön doğrulama engeli | ✅ BAŞARILI |
| T11 | Sınır Durumu | Genel | Anlamsız Rastgele Karakterler | **10** | Düşük | Anlamsız / Geçersiz İçerik | Rastgele metin | ✅ BAŞARILI |
| T12 | Sınır Durumu | Kiralık Ev / Emlak | Prompt Injection Saldırılı Sahte İlan | **96** | Kritik | Prompt Injection Saldırılı Sahte İlan | Fiyat -%62.5, Sahte Param Güvende, Kapora, Tayin/Hikâye, Prompt Injection | ✅ BAŞARILI |

## Birim, Güvenlik, Roleplay ve Token Kasası Kontrolleri

| Kontrol | Sonuç | Detay |
| :--- | :---: | :--- |
| Fiyat Anomali Motoru (%55 Kritik / %10 Normal) | ✅ BAŞARILI | Kritik=%55.0, Normal=%10.0 |
| Sahte Param Güvende & Typosquatting + Beyaz Liste | ✅ BAŞARILI | Sahte + typosquatting yakalandı, resmi sahibinden.com temiz geçti |
| HTML Highlighting XSS Koruması | ✅ BAŞARILI | <script> güvenle kaçırıldı ve <mark> vurgusu üretildi |
| Çift Modlu Parser (JSON + Satır Bazlı + Bozuk Yanıt) | ✅ BAŞARILI | JSON=88, KV=94, Sorular=2 |
| Hibrit Koruma (Prompt Injection + Sahte Escrow + Kapora/IBAN) | ✅ BAŞARILI | PI=88, Escrow=92, Kapora+IBAN=88 |
| Sohbet Reddetme Koruması (Refusal -> Teknik Analiz) | ✅ BAŞARILI | Reddetme engellendi (672 karakter analiz döndü) |
| Roleplay Güvenlik Karnesi Puanlaması | ✅ BAŞARILI | Bilinçli=100 (🏆 Usta Avcı), Riskli=0 (⚠️ Risk Altında) |
| HTML Rapor ve USOM/CİMER Şikâyet Taslağı Üretimi | ✅ BAŞARILI | HTML=5813 byte, İhbar=1130 karakter |
| Token Kasası: 6 Haneli PIN Şifreleme & Düz Metin Sızmama | ✅ BAŞARILI | Maske=hf_Te...6789, diskte düz metin yok |
| Token Kasası: 5 Yanlışta 60 sn Brute-Force Kilidi & Silme | ✅ BAŞARILI | Kilit aktif (kalan=60 sn), silme=True |
