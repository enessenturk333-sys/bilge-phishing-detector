"""6 Haneli PIN Destekli Şifreli Hugging Face Token Kasası (Token Vault).

Kullanıcıların uzun `hf_...` Hugging Face erişim anahtarlarını her seferinde
kopyalamak yerine 6 rakamlı bir PIN ile güvenli ve hızlı biçimde açabilmesi için
PBKDF2-HMAC-SHA256 (310.000 iterasyon, kayıt başına benzersiz 16-byte salt) +
Fernet (AES-128-CBC + HMAC-SHA256) simetrik şifreleme ve Brute-Force koruması
(5 hatalı denemede 60 saniye kilit) sağlar.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import requests
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DEFAULT_VAULT_PATH = Path(__file__).resolve().parent.parent / ".vault" / "token_vault.json"

PIN_REGEX = re.compile(r"^\d{6}$")
PBKDF2_ITERATIONS = 310_000
SALT_BYTES = 16
MIN_TOKEN_LENGTH = 20
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


def generate_random_pin() -> str:
    """Kriptografik olarak güvenli 6 haneli (000000–999999) PIN üretir."""
    return f"{secrets.randbelow(1_000_000):06d}"


def mask_token(token: str) -> str:
    """Token'ı güvenli gösterim biçimine (ör. `hf_ab...89xy`) maskeler."""
    cleaned = (token or "").strip()
    if len(cleaned) <= 10:
        return "hf_***"
    return f"{cleaned[:5]}...{cleaned[-4:]}"


def validate_pin_format(pin: Any) -> bool:
    """PIN'in tam olarak 6 rakamdan oluştuğunu doğrular."""
    return isinstance(pin, str) and bool(PIN_REGEX.match(pin.strip()))


def validate_hf_token_format(token: Any) -> bool:
    """Hugging Face token'ının `hf_` ile başladığını ve en az 20 karakter olduğunu doğrular."""
    if not isinstance(token, str):
        return False
    cleaned = token.strip()
    if len(cleaned) < MIN_TOKEN_LENGTH:
        return False
    if not cleaned.startswith("hf_"):
        return False
    if any(ch.isspace() for ch in cleaned):
        return False
    return True


def _derive_fernet_key(pin: str, salt: bytes) -> bytes:
    """6 haneli PIN ve 16-byte benzersiz salt üzerinden 310.000 iterasyonlu Fernet anahtarı türetir."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(pin.encode("utf-8")))


def verify_hf_token_online(token: str, timeout: int = 5) -> Dict[str, Any]:
    """Hugging Face token'ını çevrimiçi doğrular; internet yoksa veya zaman aşımında çökmez."""
    if not validate_hf_token_format(token):
        return {
            "ok": False,
            "username": None,
            "fullname": None,
            "offline_or_error": False,
            "detail": "Token formatı geçersiz (`hf_` ile başlamalı ve en az 20 karakter olmalıdır).",
        }

    cleaned = token.strip()

    # 1. huggingface_hub yüklüyse doğrudan HfApi().whoami(token=...) kullan
    try:
        from huggingface_hub import HfApi  # type: ignore

        try:
            api = HfApi()
            info = api.whoami(token=cleaned)
            username = info.get("name") or info.get("fullname") or "Bilinmeyen Kullanıcı"
            return {
                "ok": True,
                "username": username,
                "fullname": info.get("fullname"),
                "offline_or_error": False,
                "detail": f"Hugging Face hesabı doğrulandı: @{username}",
            }
        except Exception as exc:
            err_str = str(exc)
            if "401" in err_str or "Invalid" in err_str or "Unauthorized" in err_str:
                return {
                    "ok": False,
                    "username": None,
                    "fullname": None,
                    "offline_or_error": False,
                    "detail": "Token Hugging Face tarafından reddedildi (401 Yetkisiz / geçersiz token).",
                }
            return {
                "ok": False,
                "username": None,
                "fullname": None,
                "offline_or_error": True,
                "detail": "Hugging Face sunucusuna şu an ulaşılamadı (çevrimdışı veya zaman aşımı); yerel token korundu.",
            }
    except ImportError:
        pass

    # 2. huggingface_hub yerel ortamda yoksa standart REST whoami-v2 ucuyla güvenli doğrula
    try:
        resp = requests.get(
            "https://huggingface.co/api/whoami-v2",
            headers={"Authorization": f"Bearer {cleaned}"},
            timeout=timeout,
        )
        if resp.status_code == 200:
            info = resp.json()
            username = info.get("name") or info.get("fullname") or "Bilinmeyen Kullanıcı"
            return {
                "ok": True,
                "username": username,
                "fullname": info.get("fullname"),
                "offline_or_error": False,
                "detail": f"Hugging Face hesabı doğrulandı: @{username}",
            }
        if resp.status_code in (401, 403):
            return {
                "ok": False,
                "username": None,
                "fullname": None,
                "offline_or_error": False,
                "detail": f"Token Hugging Face tarafından reddedildi (HTTP {resp.status_code}).",
            }
        return {
            "ok": False,
            "username": None,
            "fullname": None,
            "offline_or_error": True,
            "detail": f"Hugging Face doğrulama yanıtı beklenmeyen durum kodu döndürdü (HTTP {resp.status_code}).",
        }
    except (requests.Timeout, requests.RequestException, ValueError):
        return {
            "ok": False,
            "username": None,
            "fullname": None,
            "offline_or_error": True,
            "detail": "Hugging Face çevrimiçi doğrulaması yapılamadı (internet yok veya zaman aşımı).",
        }


class TokenVault:
    """6 haneli PIN ile korunan PBKDF2-SHA256 + Fernet şifreli Hugging Face Token Kasası."""

    def __init__(self, vault_path: Optional[Union[str, Path]] = None) -> None:
        self.vault_path = Path(vault_path) if vault_path is not None else DEFAULT_VAULT_PATH

    def _empty_state(self) -> Dict[str, Any]:
        return {
            "version": 1,
            "failed_attempts": 0,
            "lockout_until": 0.0,
            "entries": [],
        }

    def _load_state(self) -> Dict[str, Any]:
        if not self.vault_path.exists():
            return self._empty_state()
        try:
            raw = self.vault_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return self._empty_state()
            return {
                "version": int(data.get("version", 1)),
                "failed_attempts": int(data.get("failed_attempts", 0)),
                "lockout_until": float(data.get("lockout_until", 0.0)),
                "entries": list(data.get("entries", [])) if isinstance(data.get("entries"), list) else [],
            }
        except (OSError, ValueError, TypeError):
            return self._empty_state()

    def _save_state(self, state: Dict[str, Any]) -> None:
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_path.write_text(
            json.dumps(state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    @staticmethod
    def _try_decrypt_entry(entry: Dict[str, Any], pin: str) -> Optional[str]:
        try:
            salt = base64.b64decode(entry["salt_b64"].encode("ascii"))
            key = _derive_fernet_key(pin, salt)
            plaintext = Fernet(key).decrypt(entry["encrypted_token"].encode("utf-8"))
            return plaintext.decode("utf-8")
        except (KeyError, ValueError, TypeError, InvalidToken):
            return None

    def _pin_collides(self, entries: List[Dict[str, Any]], pin: str) -> bool:
        return any(self._try_decrypt_entry(entry, pin) is not None for entry in entries)

    def get_lockout_remaining(self) -> int:
        """Kasa kilitliyse kalan saniye sayısını, değilse 0 döndürür."""
        state = self._load_state()
        remaining = state["lockout_until"] - time.time()
        return max(0, int(remaining + 0.999)) if remaining > 0 else 0

    def register_token(
        self,
        token: str,
        pin: Optional[str] = None,
        label: str = "Varsayılan",
    ) -> Dict[str, Any]:
        """Hugging Face token'ını 6 haneli PIN ile şifreleyip kasaya kaydeder.

        PIN boş bırakılırsa kriptografik olarak güvenli rastgele 6 haneli PIN üretir.
        """
        cleaned_token = (token or "").strip()
        if not validate_hf_token_format(cleaned_token):
            return {
                "ok": False,
                "error": (
                    "Geçersiz Hugging Face token formatı! Token 'hf_' ile başlamalı, "
                    "boşluk içermemeli ve en az 20 karakter olmalıdır."
                ),
            }

        clean_label = (label or "").strip() or "Varsayılan"
        state = self._load_state()
        entries = state["entries"]

        if pin is None or not str(pin).strip():
            chosen_pin = None
            for _ in range(25):
                candidate = generate_random_pin()
                if not self._pin_collides(entries, candidate):
                    chosen_pin = candidate
                    break
            if chosen_pin is None:
                return {
                    "ok": False,
                    "error": "Benzersiz rastgele PIN üretilemedi. Lütfen tekrar deneyin.",
                }
        else:
            chosen_pin = str(pin).strip()
            if not validate_pin_format(chosen_pin):
                return {
                    "ok": False,
                    "error": "Geçersiz PIN! PIN tam olarak 6 rakamdan oluşmalıdır (örn. 482910).",
                }
            if self._pin_collides(entries, chosen_pin):
                return {
                    "ok": False,
                    "error": (
                        "Bu 6 haneli PIN mevcut başka bir profil tarafından zaten kullanılıyor. "
                        "Lütfen farklı bir 6 haneli PIN seçin."
                    ),
                }

        salt = os.urandom(SALT_BYTES)
        fernet_key = _derive_fernet_key(chosen_pin, salt)
        encrypted_token = Fernet(fernet_key).encrypt(cleaned_token.encode("utf-8")).decode("utf-8")

        entry_id = uuid.uuid4().hex[:12]
        masked = mask_token(cleaned_token)
        created_at = datetime.now().strftime("%d.%m.%Y %H:%M")

        record = {
            "id": entry_id,
            "label": clean_label,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "encrypted_token": encrypted_token,
            "masked_token": masked,
            "created_at": created_at,
        }
        entries.append(record)
        state["entries"] = entries
        self._save_state(state)

        return {
            "ok": True,
            "id": entry_id,
            "pin": chosen_pin,
            "label": clean_label,
            "masked_token": masked,
            "created_at": created_at,
        }

    def unlock_with_pin(self, pin: str) -> Dict[str, Any]:
        """6 haneli PIN ile şifreli token'ı çözer; 5 hatalı denemede 60 sn kilitler."""
        state = self._load_state()
        now = time.time()

        # 1. Brute-force kilidi kontrolü
        if state["lockout_until"] > now:
            remaining = max(1, int(state["lockout_until"] - now + 0.999))
            return {
                "ok": False,
                "locked": True,
                "remaining_seconds": remaining,
                "failed_attempts": state["failed_attempts"],
                "error": (
                    f"Brute-force koruması aktif! Çok fazla hatalı PIN denemesi yapıldı. "
                    f"Lütfen {remaining} saniye sonra tekrar deneyin."
                ),
            }

        # Kilit süresi dolduysa sayacı sıfırla
        if state["lockout_until"] > 0 and now >= state["lockout_until"]:
            state["failed_attempts"] = 0
            state["lockout_until"] = 0.0
            self._save_state(state)

        cleaned_pin = (pin or "").strip() if isinstance(pin, str) else ""
        if not validate_pin_format(cleaned_pin):
            return {
                "ok": False,
                "locked": False,
                "remaining_seconds": 0,
                "error": "Geçersiz PIN formatı! PIN tam olarak 6 rakamdan oluşmalıdır.",
            }

        entries = state["entries"]
        if not entries:
            return {
                "ok": False,
                "locked": False,
                "remaining_seconds": 0,
                "error": "Kasada henüz kayıtlı token bulunmuyor. Önce 'İlk Kurulum' bölümünden token kaydedin.",
            }

        # 2. Kayıtlar arasında PIN ile şifre çözmeyi dene
        for entry in entries:
            decrypted = self._try_decrypt_entry(entry, cleaned_pin)
            if decrypted is not None:
                state["failed_attempts"] = 0
                state["lockout_until"] = 0.0
                self._save_state(state)
                return {
                    "ok": True,
                    "id": entry.get("id", ""),
                    "token": decrypted,
                    "label": entry.get("label", "Varsayılan"),
                    "masked_token": entry.get("masked_token", mask_token(decrypted)),
                    "created_at": entry.get("created_at", ""),
                }

        # 3. Hatalı PIN: deneme sayacını artır ve gerekirse 60 sn kilitle
        state["failed_attempts"] = int(state.get("failed_attempts", 0)) + 1
        if state["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            state["lockout_until"] = now + LOCKOUT_SECONDS
            self._save_state(state)
            return {
                "ok": False,
                "locked": True,
                "remaining_seconds": LOCKOUT_SECONDS,
                "failed_attempts": state["failed_attempts"],
                "error": (
                    f"Art arda {MAX_FAILED_ATTEMPTS} hatalı PIN denemesi! "
                    f"Kasa güvenlik nedeniyle {LOCKOUT_SECONDS} saniye boyunca kilitlendi."
                ),
            }

        remaining_tries = MAX_FAILED_ATTEMPTS - state["failed_attempts"]
        self._save_state(state)
        return {
            "ok": False,
            "locked": False,
            "remaining_seconds": 0,
            "failed_attempts": state["failed_attempts"],
            "remaining_attempts": remaining_tries,
            "error": f"Hatalı 6 haneli PIN! Kalan deneme hakkı: {remaining_tries}.",
        }

    def list_entries(self) -> List[Dict[str, str]]:
        """Yalnızca güvenli özet alanlarını döndürür; asla şifreli veya açık token döndürmez."""
        state = self._load_state()
        safe_list: List[Dict[str, str]] = []
        for entry in state["entries"]:
            safe_list.append(
                {
                    "id": str(entry.get("id", "")),
                    "label": str(entry.get("label", "Varsayılan")),
                    "masked_token": str(entry.get("masked_token", "hf_***")),
                    "created_at": str(entry.get("created_at", "")),
                }
            )
        return safe_list

    def delete_entry(self, entry_id: str) -> bool:
        """Belirtilen ID'ye sahip kaydı kasadan kalıcı olarak siler."""
        if not entry_id:
            return False
        state = self._load_state()
        original_len = len(state["entries"])
        state["entries"] = [e for e in state["entries"] if e.get("id") != entry_id]
        if len(state["entries"]) == original_len:
            return False
        self._save_state(state)
        return True

    @staticmethod
    def verify_hf_token_online(token: str, timeout: int = 5) -> Dict[str, Any]:
        return verify_hf_token_online(token, timeout=timeout)
