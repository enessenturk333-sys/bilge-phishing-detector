"""BİLGE Oltalama ve Sosyal Mühendislik Dedektörü çekirdek paketi."""

from .pre_analyzer import analyze_text
from .prompts import SYSTEM_PROMPT, build_user_prompt
from .parser import validate_input, parse_bilge_response
from .bilge_client import (
    BilgeClient,
    check_api_health,
    derive_health_url,
    normalize_completions_url,
    run_full_analysis,
)

__all__ = [
    "analyze_text",
    "SYSTEM_PROMPT",
    "build_user_prompt",
    "validate_input",
    "parse_bilge_response",
    "BilgeClient",
    "normalize_completions_url",
    "derive_health_url",
    "check_api_health",
    "run_full_analysis",
]
