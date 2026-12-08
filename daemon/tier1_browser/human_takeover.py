"""
Human Takeover Detector and Pause State Manager (`daemon.tier1_browser.human_takeover`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

# Keyword sets for human takeover detection
CAPTCHA_KEYWORDS = {
    "recaptcha",
    "hcaptcha",
    "turnstile",
    "cf-turnstile",
    "verify you are human",
    "g-recaptcha",
    "captcha",
}

OTP_KEYWORDS = {
    "two-factor",
    "2fa",
    "otp",
    "verification code",
    "authenticator",
    "mã xác thực",
    "mã otp",
}

LOGIN_URL_PATTERNS = {
    "/login",
    "/signin",
    "/sign-in",
    "/log-in",
    "/auth",
    "/sso",
}

LOGIN_TEXT_PATTERNS = {
    "sign in",
    "log in",
    "đăng nhập",
    "sign-in",
    "log-in",
}


def detect_human_takeover(
    url: str, title: str, elements: List[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """Detect whether a browser tab requires human intervention (CAPTCHA, OTP_2FA, or LOGIN).
    
    NEVER includes any CAPTCHA-bypass or solving logic.
    Returns None if safe for automation, or a structured dict {"reason_code": ..., "detail": ..., "url": url}.
    """
    url_lower = (url or "").lower()
    title_lower = (title or "").lower()

    # Check text/names across all elements
    all_text_blobs = [url_lower, title_lower]
    password_input_found = False

    for el in elements:
        if not isinstance(el, dict):
            continue
        name = str(el.get("name", "")).lower()
        val = str(el.get("value", "")).lower()
        role = str(el.get("role", "")).lower()
        control_type = str(el.get("controlType", "")).lower()

        all_text_blobs.append(name)
        all_text_blobs.append(val)

        # Check for password inputs
        if control_type in ("edit", "textbox") or role in ("textbox", "searchbox", "input"):
            # Check attributes or name for password indicators
            if "password" in name or "mật khẩu" in name or "pwd" in name:
                password_input_found = True

    combined_text = " ".join(all_text_blobs)

    # 1. CAPTCHA detection
    for kw in CAPTCHA_KEYWORDS:
        if kw in combined_text:
            return {
                "reason_code": "CAPTCHA",
                "detail": f"Detected CAPTCHA indicator keyword: {kw!r}",
                "url": url,
            }

    # 2. OTP / 2FA detection
    for kw in OTP_KEYWORDS:
        if kw in combined_text:
            return {
                "reason_code": "OTP_2FA",
                "detail": f"Detected OTP/2FA indicator keyword: {kw!r}",
                "url": url,
            }

    # 3. LOGIN detection (password input or login URL/title patterns)
    if password_input_found:
        return {
            "reason_code": "LOGIN",
            "detail": "Detected password input field requiring authentication.",
            "url": url,
        }

    for pattern in LOGIN_URL_PATTERNS:
        if pattern in url_lower:
            return {
                "reason_code": "LOGIN",
                "detail": f"Detected login URL pattern: {pattern!r}",
                "url": url,
            }

    for pattern in LOGIN_TEXT_PATTERNS:
        if pattern in title_lower:
            return {
                "reason_code": "LOGIN",
                "detail": f"Detected login title pattern: {pattern!r}",
                "url": url,
            }

    return None


def set_paused_for_human(state_dir: Path, info: Dict[str, Any]) -> None:
    """Write human takeover pause info to state_dir/.cu_state/PAUSED_FOR_HUMAN."""
    pause_file = state_dir / "PAUSED_FOR_HUMAN"
    pause_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp = pause_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(info, indent=2), encoding="utf-8")
        tmp.replace(pause_file)
    except OSError:
        pass


def get_paused_for_human(state_dir: Path) -> Optional[Dict[str, Any]]:
    """Read human takeover pause info if present."""
    pause_file = state_dir / "PAUSED_FOR_HUMAN"
    if not pause_file.exists():
        return None
    try:
        raw = pause_file.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def clear_paused_for_human(state_dir: Path) -> bool:
    """Clear human takeover pause state file. Returns True if successfully cleared."""
    pause_file = state_dir / "PAUSED_FOR_HUMAN"
    if not pause_file.exists():
        return False
    try:
        pause_file.unlink()
        return True
    except OSError:
        return False
