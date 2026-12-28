"""Otomatik Test Çalıştırıcı ve Rapor Üretici.

`tests/test_cases.json` içindeki 12 gerçekçi Türkçe senaryoyu 3 katmanlı hibrit
analiz hattından geçirir, ek olarak güvenli ayrıştırıcı dayanıklılık kontrollerini
yapar, terminale özet tablo basar ve proje raporu için `tests/test_results.md`
dosyasını oluşturur.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

# Windows konsollarında Türkçe karakter sorunlarını önle
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.bilge_client import BilgeClient, run_full_analysis  # noqa: E402
from src.parser import parse_bilge_response  # noqa: E402

TEST_CASES_PATH = Path(__file__).resolve().parent / "test_cases.json"
TEST_RESULTS_MD_PATH = Path(__file__).resolve().parent / "test_results.md"

REQUIRED_SCHEMA_KEYS = {
    "risk_puani",
    "risk_seviyesi",
    "saldiri_turu",
    "sosyal_muhendislik_taktikleri",
    "supheli_cumleler",
    "onerilen_aksiyon",
}


def verify_parser_resilience() -> List[Dict[str, Any]]:
    """Katman 3 ayrıştırıcısının Markdown ve bozuk JSON dayanıklılığını test eder."""
    checks: List[Dict[str, Any]] = []

    # 1. Markdown kod bloğu içinde JSON
    md_payload = (
        "İşte analiz sonucunuz:\n"
        "```json\n"
        '{"risk_puani": 88, "risk_seviyesi": "Kritik", "saldiri_turu": "Sahte Banka", '
        '"sosyal_muhendislik_taktikleri": ["Aciliyet"], '
        '"supheli_cumleler": [{"cumle": "Hemen tıklayın", "neden": "Aciliyet baskısı"}], '
        '"onerilen_aksiyon": "Tıklamayın."}\n'
        "```\n"
    )
    parsed_md = parse_bilge_response(md_payload)
    checks.append(
        {
            "name": "Markdown ```json``` blok temizleme",
            "passed": (
                not parsed_md.get("parse_hatasi")
                and parsed_md.get("risk_puani") == 88
                and parsed_md.get("risk_seviyesi") == "Kritik"
            ),
            "detail": f"Puan={parsed_md.get('risk_puani')}, Seviye={parsed_md.get('risk_seviyesi')}",
        }
    )

    # 2. Hatalı / kırık JSON karşısında çökmeden güvenli varsayılan dönüş
    broken_payload = "Üzgünüm, geçerli bir JSON oluşturamadım: {risk_puani: bozuk"
    parsed_broken = parse_bilge_response(broken_payload)
    checks.append(
        {
            "name": "Bozuk JSON güvenli hata yönetimi",
            "passed": (
                parsed_broken.get("parse_hatasi") is True
                and REQUIRED_SCHEMA_KEYS.issubset(parsed_broken.keys())
            ),
            "detail": f"parse_hatasi={parsed_broken.get('parse_hatasi')}, Seviye={parsed_broken.get('risk_seviyesi')}",
        }
    )

    return checks


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def _escape_md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def generate_markdown_report(
    results: List[Dict[str, Any]],
    parser_checks: List[Dict[str, Any]],
    client: BilgeClient,
) -> str:
    passed_count = sum(1 for r in results if r["passed"])
    total_count = len(results)
    timestamp = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    mode_label = "Akıllı Simülasyon (MOCK_MODE=true)" if client.mock_mode else "Canlı BİLGE LLM API"

    lines = [
        "# BİLGE Oltalama ve Sosyal Mühendislik Dedektörü — Otomatik Test Sonuçları",
        "",
        f"- **Test Tarihi:** {timestamp}",
        f"- **Çalışma Modu:** {mode_label}",
        f"- **Model Adı:** `{client.model_name}`",
        f"- **Başarı Oranı:** **{passed_count} / {total_count}** (%{round((passed_count / total_count) * 100) if total_count else 0})",
        "",
        "## 12 Senaryo Test Özeti",
        "",
        "| No | Kategori | Senaryo | Risk Puanı | Risk Seviyesi | Tespit Edilen Saldırı Türü | Teknik Bulgular | Durum |",
        "| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: |",
    ]

    for r in results:
        status_badge = "✅ BAŞARILI" if r["passed"] else "❌ BAŞARISIZ"
        lines.append(
            f"| {_escape_md_cell(r['id'])} "
            f"| {_escape_md_cell(r['category'])} "
            f"| {_escape_md_cell(r['name'])} "
            f"| **{r['risk_puani']}** "
            f"| {_escape_md_cell(r['risk_seviyesi'])} "
            f"| {_escape_md_cell(r['saldiri_turu'])} "
            f"| {_escape_md_cell(r['tech_summary'])} "
            f"| {status_badge} |"
        )

    lines.extend(
        [
            "",
            "## Katman 3 Güvenli Ayrıştırıcı Dayanıklılık Kontrolleri",
            "",
            "| Kontrol | Sonuç | Detay |",
            "| :--- | :---: | :--- |",
        ]
    )
    for chk in parser_checks:
        chk_badge = "✅ BAŞARILI" if chk["passed"] else "❌ BAŞARISIZ"
        lines.append(
            f"| {_escape_md_cell(chk['name'])} | {chk_badge} | {_escape_md_cell(chk['detail'])} |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    test_cases = json.loads(TEST_CASES_PATH.read_text(encoding="utf-8"))
    client = BilgeClient()
    results: List[Dict[str, Any]] = []

    print("=" * 112)
    print(" BİLGE OLTALAMA VE SOSYAL MÜHENDİSLİK DEDEKTÖRÜ — OTOMATİK TEST PAKETİ (12 SENARYO)")
    print(f" Mod: {'MOCK_MODE (Simülasyon)' if client.mock_mode else 'LIVE_API'} | Model: {client.model_name}")
    print("=" * 112)
    header = (
        f"{'No':<4} | {'Kategori':<13} | {'Senaryo':<30} | {'Puan':>4} | "
        f"{'Seviye':<7} | {'Saldırı Türü':<28} | {'Durum'}"
    )
    print(header)
    print("-" * 112)

    for case in test_cases:
        bundle = run_full_analysis(case["message"], client=client)
        analysis = bundle["analysis"]
        pre = bundle["pre_analysis"]

        schema_ok = REQUIRED_SCHEMA_KEYS.issubset(analysis.keys())
        score = int(analysis.get("risk_puani", -1))
        blocked = bool(analysis.get("girdi_engellendi", False))
        parse_err = bool(analysis.get("parse_hatasi", False))

        score_ok = case["min_score"] <= score <= case["max_score"]
        block_ok = blocked == bool(case["expect_blocked"])
        passed = schema_ok and score_ok and block_ok and not parse_err

        # Kısa teknik bulgu özeti
        tech_parts: List[str] = []
        if blocked:
            tech_parts.append("Ön doğrulama engeli")
        else:
            if pre.get("urls"):
                tech_parts.append(f"{len(pre['urls'])} URL")
            if pre.get("shortened_urls"):
                tech_parts.append("Kısaltılmış link")
            if pre.get("ip_urls"):
                tech_parts.append("IP URL")
            if pre.get("suspicious_tld_urls"):
                tech_parts.append("Şüpheli uzantı")
            if pre.get("ibans"):
                tech_parts.append("IBAN")
            if pre.get("financial_keywords"):
                tech_parts.append("Finansal talep")
            if pre.get("urgency_keywords"):
                tech_parts.append("Aciliyet/tehdit")
            if pre.get("prompt_injection_signals"):
                tech_parts.append("Prompt Injection")
            if pre.get("is_gibberish"):
                tech_parts.append("Rastgele metin")
        tech_summary = ", ".join(tech_parts) if tech_parts else "Temiz"

        record = {
            "id": case["id"],
            "category": case["category"],
            "name": case["name"],
            "risk_puani": score,
            "risk_seviyesi": analysis.get("risk_seviyesi", ""),
            "saldiri_turu": analysis.get("saldiri_turu", ""),
            "tech_summary": tech_summary,
            "passed": passed,
        }
        results.append(record)

        status_str = "GEÇTİ" if passed else "KALDI"
        print(
            f"{record['id']:<4} | "
            f"{_truncate(record['category'], 13):<13} | "
            f"{_truncate(record['name'], 30):<30} | "
            f"{record['risk_puani']:>4} | "
            f"{_truncate(record['risk_seviyesi'], 7):<7} | "
            f"{_truncate(record['saldiri_turu'], 28):<28} | "
            f"{status_str}"
        )

    parser_checks = verify_parser_resilience()
    print("-" * 112)
    for chk in parser_checks:
        print(f" [Parser Kontrolü] {chk['name']}: {'GEÇTİ' if chk['passed'] else 'KALDI'} ({chk['detail']})")

    passed_scenarios = sum(1 for r in results if r["passed"])
    passed_parser = sum(1 for c in parser_checks if c["passed"])
    all_passed = (passed_scenarios == len(results)) and (passed_parser == len(parser_checks))

    markdown_report = generate_markdown_report(results, parser_checks, client)
    TEST_RESULTS_MD_PATH.write_text(markdown_report, encoding="utf-8")

    print("=" * 112)
    print(
        f" ÖZET: {passed_scenarios}/{len(results)} senaryo testi geçti | "
        f"{passed_parser}/{len(parser_checks)} ayrıştırıcı kontrolü geçti"
    )
    print(f" Rapor oluşturuldu: {TEST_RESULTS_MD_PATH}")
    print("=" * 112)

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
