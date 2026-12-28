"""BİLGE Oltalama ve Sosyal Mühendislik Dedektörü çekirdek paketi."""

from .pre_analyzer import analyze_text
from .prompts import (
    SYSTEM_PROMPT,
    build_base_completion_prompt,
    build_chat_prompt,
    build_user_prompt,
    summarize_tech_findings,
)
from .parser import (
    extract_first_json_object,
    parse_bilge_response,
    validate_input,
)
from .bilge_client import (
    BilgeClient,
    analyze_message,
    chat_with_bilge,
    check_api_health,
    derive_health_url,
    is_chat_refusal,
    normalize_completions_url,
    run_full_analysis,
)
from .token_vault import (
    TokenVault,
    generate_random_pin,
    mask_token,
    verify_hf_token_online,
)

__all__ = [
    "analyze_text",
    "SYSTEM_PROMPT",
    "build_base_completion_prompt",
    "build_chat_prompt",
    "build_user_prompt",
    "summarize_tech_findings",
    "extract_first_json_object",
    "validate_input",
    "parse_bilge_response",
    "BilgeClient",
    "analyze_message",
    "chat_with_bilge",
    "is_chat_refusal",
    "normalize_completions_url",
    "derive_health_url",
    "check_api_health",
    "run_full_analysis",
    "TokenVault",
    "generate_random_pin",
    "mask_token",
    "verify_hf_token_online",
]
