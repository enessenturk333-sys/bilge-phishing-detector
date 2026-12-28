"""BİLGE İlan Kalkanı — Yazdırılabilir HTML Rapor ve Resmi Şikâyet/İhbar Taslağı Üreticisi."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any, Dict, List

from .pre_analyzer import render_highlighted_html

RISK_COLORS = {
    "Düşük": ("#16a34a", "#f0fdf4", "#86efac"),
    "Orta": ("#ca8a04", "#fefce8", "#fde047"),
    "Yüksek": ("#ea580c", "#fff7ed", "#fdba74"),
    "Kritik": ("#dc2626", "#fef2f2", "#fca5a5"),
}


def generate_html_report(
    listing_text: str,
    category: str,
    result: Dict[str, Any],
    tech_findings: Dict[str, Any],
) -> str:
    """Tarayıcıda açılıp PDF olarak yazdırılabilecek şık, XSS-güvenli tek dosya Türkçe HTML güvenlik raporu."""
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    score = int(result.get("risk_puani", 0))
    level = str(result.get("risk_seviyesi", "Orta"))
    fraud_type = str(result.get("dolandiricilik_turu") or result.get("saldiri_turu") or "Belirsiz")
    flags: List[str] = list(result.get("kirmizi_bayraklar") or result.get("sosyal_muhendislik_taktikleri") or [])
    sentences: List[Dict[str, str]] = list(result.get("supheli_cumleler") or [])
    questions: List[str] = list(result.get("saticiya_sorulacak_sorular") or [])
    action = str(result.get("onerilen_aksiyon", ""))

    accent, bg, border = RISK_COLORS.get(level, RISK_COLORS["Orta"])
    highlighted_listing = render_highlighted_html(
        listing_text,
        (tech_findings or {}).get("highlighted_spans", []),
    )

    price_info = (tech_findings or {}).get("price_info") or {}
    price_block = ""
    if price_info.get("discount_pct") is not None:
        price_block = (
            f"<p><strong>Fiyat Analizi:</strong> İlan Fiyatı: {price_info['listed_price']:,.0f} TL | "
            f"Tahmini Piyasa: {price_info['market_price']:,.0f} TL | "
            f"<strong>{html.escape(str(price_info.get('label', '')))}</strong></p>"
        )

    flags_html = (
        "".join(f"<span class='chip'>{html.escape(f)}</span>" for f in flags)
        if flags
        else "<p>Belirgin kırmızı bayrak tespit edilmedi.</p>"
    )

    sentences_html = (
        "".join(
            f"<div class='quote-card'><div><strong>“{html.escape(str(s.get('cumle', '')))}”</strong></div>"
            f"<div class='muted'>{html.escape(str(s.get('neden', '')))}</div></div>"
            for s in sentences
        )
        if sentences
        else "<p>Özel bir şüpheli ifade tespit edilmedi.</p>"
    )

    questions_html = (
        "<ol>" + "".join(f"<li>{html.escape(q)}</li>" for q in questions) + "</ol>"
        if questions
        else "<p>Ek doğrulama sorusu gerekmemektedir.</p>"
    )

    tech_bullets = (tech_findings or {}).get("ozet_bulgular") or []
    tech_html = (
        "<ul>" + "".join(f"<li>{html.escape(b)}</li>" for b in tech_bullets) + "</ul>"
        if tech_bullets
        else "<p>Katman-1 teknik ön analizinde şüpheli gösterge bulunmadı.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BİLGE İlan Kalkanı — Güvenlik Analiz Raporu</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f8fafc;
      color: #0f172a;
      margin: 0;
      padding: 28px;
      line-height: 1.6;
    }}
    .container {{
      max-width: 900px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 16px;
      padding: 32px;
      box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }}
    .header {{
      background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
      color: #ffffff;
      padding: 22px 26px;
      border-radius: 12px;
      margin-bottom: 24px;
    }}
    .header h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
    .meta {{ font-size: 13px; color: #cbd5e1; }}
    .summary-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr 1.6fr;
      gap: 14px;
      margin-bottom: 20px;
    }}
    .card {{
      border: 1.5px solid {border};
      background: {bg};
      border-radius: 12px;
      padding: 14px 16px;
    }}
    .card-neutral {{
      border: 1px solid #e2e8f0;
      background: #f8fafc;
      border-radius: 12px;
      padding: 14px 16px;
    }}
    .label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #64748b;
      font-weight: 700;
    }}
    .big-score {{
      font-size: 32px;
      font-weight: 800;
      color: {accent};
      margin-top: 4px;
    }}
    .section {{ margin-top: 22px; }}
    .section h2 {{
      font-size: 16px;
      border-bottom: 2px solid #e2e8f0;
      padding-bottom: 6px;
      margin-bottom: 12px;
      color: #1e293b;
    }}
    .listing-box {{
      background: #f8fafc;
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      padding: 14px 16px;
      font-size: 14px;
      white-space: normal;
    }}
    .chip {{
      display: inline-block;
      background: #eff6ff;
      color: #1d4ed8;
      border: 1px solid #bfdbfe;
      border-radius: 999px;
      padding: 4px 12px;
      margin: 4px 6px 4px 0;
      font-size: 13px;
      font-weight: 600;
    }}
    .quote-card {{
      background: #fffbeb;
      border-left: 4px solid #f59e0b;
      border-radius: 8px;
      padding: 10px 14px;
      margin-bottom: 10px;
    }}
    .muted {{ color: #475569; font-size: 13px; margin-top: 4px; }}
    .action-box {{
      background: {bg};
      border: 1.5px solid {border};
      border-radius: 10px;
      padding: 14px 16px;
      font-weight: 600;
    }}
    .footer {{
      margin-top: 28px;
      padding-top: 12px;
      border-top: 1px solid #e2e8f0;
      font-size: 12px;
      color: #64748b;
      text-align: center;
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .container {{ box-shadow: none; border: none; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ BİLGE İlan Kalkanı — Güvenlik Analiz Raporu</h1>
      <div class="meta">Tarih: {html.escape(now_str)} · Kategori: {html.escape(category)} · Model: TÜBİTAK BİLGEM BİLGE-9B-base</div>
    </div>

    <div class="summary-grid">
      <div class="card">
        <div class="label">Risk Puanı</div>
        <div class="big-score">{score} / 100</div>
      </div>
      <div class="card">
        <div class="label">Risk Seviyesi</div>
        <div class="big-score" style="font-size:24px;">{html.escape(level)}</div>
      </div>
      <div class="card-neutral">
        <div class="label">Tespit Edilen Dolandırıcılık Türü</div>
        <div style="font-size:16px; font-weight:700; margin-top:6px;">{html.escape(fraud_type)}</div>
      </div>
    </div>

    {price_block}

    <div class="section">
      <h2>🖍️ İlan / Mesaj Metni Üzerinde İşaretli Riskler</h2>
      <div class="listing-box">{highlighted_listing}</div>
    </div>

    <div class="section">
      <h2>🚩 Tespit Edilen Kırmızı Bayraklar</h2>
      <div>{flags_html}</div>
    </div>

    <div class="section">
      <h2>🔍 Şüpheli İfadeler ve Açıklamaları</h2>
      {sentences_html}
    </div>

    <div class="section">
      <h2>🎯 Satıcıyı Test Etmek İçin Sorulacak Kritik Sorular</h2>
      {questions_html}
    </div>

    <div class="section">
      <h2>🔬 Teknik Ön Analiz Bulguları (Katman 1)</h2>
      {tech_html}
    </div>

    <div class="section">
      <h2>✅ Önerilen Aksiyon</h2>
      <div class="action-box">{html.escape(action)}</div>
    </div>

    <div class="footer">
      Bu rapor BİLGE İlan Kalkanı (TÜBİTAK BİLGEM BİLGE-9B-base hibrit analiz motoru) tarafından otomatik oluşturulmuştur.
    </div>
  </div>
</body>
</html>
"""


def generate_complaint_draft(
    listing_text: str,
    category: str,
    result: Dict[str, Any],
    tech_findings: Dict[str, Any],
) -> str:
    """Platform Güvenlik Ekibi / USOM / CİMER için kopyalamaya hazır resmi Türkçe ihbar taslağı."""
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    score = int(result.get("risk_puani", 0))
    level = str(result.get("risk_seviyesi", "Yüksek"))
    fraud_type = str(result.get("dolandiricilik_turu") or result.get("saldiri_turu") or "Sahte İlan / Kapora Şüphesi")
    tf = tech_findings or {}

    evidence_lines: List[str] = []
    if tf.get("sahte_escrow_url_listesi"):
        evidence_lines.append(
            f"- Sahte Param Güvende / Taklit Oltalama Bağlantıları: {', '.join(tf['sahte_escrow_url_listesi'])}"
        )
    elif tf.get("urls"):
        evidence_lines.append(f"- İlanda/Mesajda Geçen Bağlantılar: {', '.join(tf['urls'])}")
    if tf.get("ibanlar"):
        evidence_lines.append(f"- Paylaşılan IBAN Bilgisi: {', '.join(tf['ibanlar'])}")
    if tf.get("telefonlar"):
        evidence_lines.append(f"- Paylaşılan Telefon Numarası: {', '.join(tf['telefonlar'])}")
    price_info = tf.get("price_info") or {}
    if price_info.get("level") in ("critical", "high"):
        evidence_lines.append(f"- Fiyat Anomalisi: {price_info.get('label')}")
    if tf.get("kapora_bulgulari"):
        evidence_lines.append(f"- Kapora / Ön Ödeme Bulguları: {', '.join(tf['kapora_bulgulari'])}")
    if not evidence_lines:
        evidence_lines.append("- İlan metninde yüksek riskli sosyal mühendislik göstergeleri tespit edilmiştir.")

    snippet = (listing_text or "").strip()
    if len(snippet) > 400:
        snippet = snippet[:400] + "..."

    return (
        "İLGİLİ PLATFORM GÜVENLİK EKİBİNE / USOM / CİMER BAŞVURU TASLAĞI\n"
        "==================================================================\n"
        f"Tarih / Saat       : {now_str}\n"
        f"Kategori           : {category}\n"
        f"Şikâyet Konusu     : {fraud_type} (Risk Skoru: {score}/100 - {level})\n\n"
        "AÇIKLAMA:\n"
        "Aşağıda metni ve teknik bulguları yer alan ikinci el/emlak ilanı ve satıcı iletişimi, "
        "alıcıları mağdur etmeye yönelik sahte ilan, önden kapora talebi ve/veya sahte ödeme "
        "bağlantısı (oltalama) şüphesi taşımaktadır.\n\n"
        "TESPİT EDİLEN TEKNİK BULGULAR:\n"
        + "\n".join(evidence_lines)
        + "\n\n"
        "ŞÜPHELİ İLAN / MESAJ METNİ:\n"
        f"\"{snippet}\"\n\n"
        "TALEP:\n"
        "Söz konusu ilanın ve ilgili satıcı hesabının incelenerek erişime kapatılması, "
        "sahte ödeme/oltalama bağlantısı bulunuyorsa USOM zararlı bağlantılar listesine "
        "eklenmesi ve olası mağduriyetlerin önlenmesi hususunda gereğini arz ederim.\n\n"
        "[Not: İlan numarasını, ekran görüntülerini ve varsa satıcı profil linkini başvurunuza eklemeyi unutmayın.]"
    )
