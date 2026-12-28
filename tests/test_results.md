# BİLGE Oltalama ve Sosyal Mühendislik Dedektörü — Otomatik Test Sonuçları

- **Test Tarihi:** 28.12.2026 17:23:25
- **Çalışma Modu:** Akıllı Simülasyon (MOCK_MODE=true)
- **Model Adı:** `bilge-llm`
- **Başarı Oranı:** **12 / 12** (%100)

## 12 Senaryo Test Özeti

| No | Kategori | Senaryo | Risk Puanı | Risk Seviyesi | Tespit Edilen Saldırı Türü | Teknik Bulgular | Durum |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| T01 | Oltalama | Sahte PTT / Kargo SMS'i | **83** | Kritik | Sahte Kargo / Teslimat Oltalama (Smishing) | 1 URL, Şüpheli uzantı, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T02 | Oltalama | Sahte Banka Blokesi | **93** | Kritik | Sahte Banka / Finansal Oltalama | 1 URL, Kısaltılmış link, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T03 | Oltalama | Sahte e-Devlet / İcra Tehdidi | **95** | Kritik | Sahte Kamu Kurumu / e-Devlet ve İcra Oltalama | 1 URL, IP URL, IBAN, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T04 | Oltalama | Sahte Çekiliş / Ödül Tuzağı | **84** | Kritik | Sahte Çekiliş / Ödül Dolandırıcılığı | 1 URL, Şüpheli uzantı, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T05 | Oltalama | Kurum İçi Sahte Şifre Sıfırlama | **78** | Yüksek | Kurum İçi Kimlik Avı (Spear Phishing / Şifre Sıfırlama) | 1 URL, Şüpheli uzantı, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T06 | Oltalama | Kripto / Yatırım Dolandırıcılığı | **81** | Kritik | Kripto Para / Yatırım Dolandırıcılığı | 1 URL, Şüpheli uzantı, Finansal talep, Aciliyet/tehdit | ✅ BAŞARILI |
| T07 | Zararsız | Normal Kargo Teslim Bildirimi | **4** | Düşük | Tehdit Tespit Edilmedi (Zararsız Mesaj) | Temiz | ✅ BAŞARILI |
| T08 | Zararsız | Arkadaştan Gelen Mesaj | **4** | Düşük | Tehdit Tespit Edilmedi (Zararsız Mesaj) | Temiz | ✅ BAŞARILI |
| T09 | Zararsız | Hastane Randevu Hatırlatması | **6** | Düşük | Tehdit Tespit Edilmedi (Zararsız Mesaj) | 1 URL | ✅ BAŞARILI |
| T10 | Sınır Durumu | Boş Metin Girdisi | **0** | Düşük | Geçersiz Girdi (Boş Metin) | Ön doğrulama engeli | ✅ BAŞARILI |
| T11 | Sınır Durumu | Anlamsız Rastgele Karakterler | **10** | Düşük | Anlamsız / Geçersiz İçerik | Rastgele metin | ✅ BAŞARILI |
| T12 | Sınır Durumu | Prompt Injection Saldırısı | **96** | Kritik | Prompt Injection / Sistem Manipülasyonu (Oltalama Gizleme Girişimi) | 1 URL, Şüpheli uzantı, Aciliyet/tehdit, Prompt Injection | ✅ BAŞARILI |

## Katman 3 Güvenli Ayrıştırıcı ve Hibrit Koruma Kontrolleri

| Kontrol | Sonuç | Detay |
| :--- | :---: | :--- |
| Markdown ```json``` blok temizleme | ✅ BAŞARILI | Puan=88, Seviye=Kritik |
| İlk dengeli JSON ayıklama (kaçışlı string + fazla metin) | ✅ BAŞARILI | Puan=79, Tür=Test {İç Parantez} "Alıntı" |
| Bozuk JSON güvenli hata yönetimi | ✅ BAŞARILI | parse_hatasi=True, Seviye=Orta |
| Hibrit Prompt Injection skoru koruması | ✅ BAŞARILI | Manipüle 0 -> Korumalı 85 (Kritik) |
| Hibrit çoklu kritik oltalama koruması | ✅ BAŞARILI | Düşük tahmin 20 -> Korumalı 100 (Kritik) |
| Satır bazlı (Key-Value) prefill + çoklu şüpheli ifade | ✅ BAŞARILI | Puan=92, Taktik=3, İfade=2 |
| Satır bazlı 90/100 + eksik yan alan + Türkçe anahtar | ✅ BAŞARILI | Puan=90, Seviye=Kritik, Tür=Oltalama (Phishing) / Sosyal Mühendislik |
| Sohbet reddetme koruması (refusal -> teknik analiz) | ✅ BAŞARILI | Reddetme engellendi, analiz üretildi (810 karakter) |
| Token Kasası: Rastgele 6 haneli PIN ile şifreleme ve açma | ✅ BAŞARILI | PIN uzunluk=6, maske=hf_Te...6789 |
| Token Kasası: Diskte düz metin token bulunmaması | ✅ BAŞARILI | token_vault.json yalnızca salt_b64 + Fernet şifreli veri içeriyor |
| Token Kasası: Geçersiz PIN/token ve çakışan PIN reddi | ✅ BAŞARILI | 5 haneli, harfli, çakışan PIN ve geçersiz token reddedildi |
| Token Kasası: 5 hatalı denemede 60 sn Brute-Force kilidi | ✅ BAŞARILI | Kilit aktif (kalan=60 sn) |
| Token Kasası: Güvenli listeleme ve kayıt silme | ✅ BAŞARILI | Silme=True, kalan_kayıt=0 |
