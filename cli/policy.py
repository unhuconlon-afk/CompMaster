from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import unicodedata

from policy_profile import load_policy_profile

L3_SENSITIVE_PATTERNS = [
    r"1password",
    r"bitwarden",
    r"keepass",
    r"lastpass",
    r"dashlane",
    r"credential\s*manager",
    r"consent\.exe",
    r"password-manager",
    r"chrome://password-manager",
    r'(^|[\\/\s"\'`;,=:&|<>(\[{])\.ssh([\\/\s"\'`;,=:&|<>)\]}]|$)',
    r'(^|[\\/\s"\'`;,=:&|<>(\[{])\.env(\.|[\\/\s"\'`;,=:&|<>)\]}?#]|$)',
    r'(^|[\\/\s"\'`;,=:&|<>(\[{])\.cu_state([\\/\s"\'`;,=:&|<>)\]}]|$)',
    r"session\.key",
    r"audit_worm",
    r"worm_anchor",
    r"daemon_audit\.jsonl",
    r"KILL_SWITCH",
    r"PAUSED_FOR_HUMAN",
    r'(^|[\\/\s"\'`;,=:&|<>(\[{])\.(?:gnupg|aws|azure|kube)([\\/\s"\'`;,=:&|<>)\]}]|$)',
    r"\b(?:Login\s*Data|Local\s*State)\b",
    r"Google[\\/]Chrome[\\/]User\s*Data",
    r"Microsoft[\\/](?:Credentials|Protect|Vault)",
    r'\.(?:pem|key|pfx|p12|kdbx)([\\/\s"\'`;,=:&|<>)\]}?#]|$)',
    r"id_rsa",
    r"id_ed25519",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"\bghp_[A-Za-z0-9]{20,}\b",
    r"\bAIza[0-9A-Za-z_-]{30,}\b",
    r"-----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----",
]
_L3_RE = re.compile("|".join(L3_SENSITIVE_PATTERNS), re.IGNORECASE)

# Multilingual commit-time verbs (EN, VI, CJK) + network/exfil keywords (v2.1 patch)
L2_EN_VERBS = r"\b(send|submit|delete|remove|pay|checkout|purchase|transfer|confirm|install|uninstall|publish|erase|sign\s*out|wire)\b"
L2_VI_VERBS = r"(?<![^\W_])(gửi|x(?:óa|oá)|thanh\s*toán|chuyển\s*khoản|chuyển\s*tiền|xác\s*nhận|gỡ\s*cài\s*đặt|đăng\s*bài)(?![^\W_])"
L2_CJK_CHARS = r"(送信|削除|支払|確認|发送|删除|支付|确认|전송|삭제|결제|확인)"
L2_NET_VERBS = r"\b(upload|export|share|webhook|curl|invoke-webrequest|invoke-restmethod|ftp|scp|post)\b"

_L2_RE = re.compile(
    f"({L2_EN_VERBS})|({L2_VI_VERBS})|({L2_CJK_CHARS})|({L2_NET_VERBS})",
    re.IGNORECASE | re.UNICODE,
)

_CHECKOUT_CTX_RE = re.compile(
    r"\b(checkout|payment|billing|wire\s+transfer|thanh\s+toán|chuyển\s+khoản)\b",
    re.IGNORECASE | re.UNICODE,
)
_GENERIC_COMMIT_BTN_RE = re.compile(
    r"^(ok|okay|continue|next|proceed|tiếp\s*tục|đồng\s*ý|hoàn\s*tất)$",
    re.IGNORECASE | re.UNICODE,
)

_EXTRA_INVISIBLE_CHARS = {
    "\u00ad",
    "\ufeff",
    *(chr(c) for c in range(0x200B, 0x2010)),
    *(chr(c) for c in range(0x202A, 0x202F)),
    *(chr(c) for c in range(0x2060, 0x2070)),
}

_CONFUSABLE_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "У": "Y", "Х": "X", "Ѕ": "S", "І": "I", "Ј": "J",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "n", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
})


def normalize_for_policy(text: str) -> str:
    """Normalize Unicode with NFKC and strip invisible format/zero-width characters."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", str(text))
    return "".join(
        ch for ch in nfkc
        if unicodedata.category(ch) != "Cf" and ch not in _EXTRA_INVISIBLE_CHARS
    )


def fold_confusables(text: str) -> str:
    """Fold common Cyrillic and Greek homoglyphs to ASCII Latin while preserving Vietnamese and CJK."""
    if not text:
        return ""
    return unicodedata.normalize("NFC", text.translate(_CONFUSABLE_MAP))


def is_l3_sensitive_text(text: str) -> bool:
    if not text:
        return False
    norm = normalize_for_policy(text)
    folded = fold_confusables(norm)
    return bool(_L3_RE.search(norm) or _L3_RE.search(folded))


def is_watchdog_target(text: str) -> bool:
    if not text:
        return False
    norm = fold_confusables(normalize_for_policy(text))
    return "cuwatchdog" in norm.lower()


def is_l3_window(win: Optional[Dict[str, Any]], state_dir: Optional[Path] = None) -> bool:
    if not win:
        return False
    combined = " ".join(
        str(win.get(k, "") or "")
        for k in ("processName", "process", "title", "url", "origin", "integrityLevel")
    )
    if is_watchdog_target(combined):
        return True
    if load_policy_profile(state_dir).get("allowL3Targets"):
        return False
    if win.get("l3Redacted"):
        return True
    return is_l3_sensitive_text(combined)


def mask_l3_windows(windows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    masked: List[Dict[str, Any]] = []
    for w in windows:
        if is_l3_window(w):
            redacted = dict(w)
            redacted["title"] = "[REDACTED_L3_SENSITIVE_WINDOW]"
            redacted["processName"] = "[REDACTED_L3]"
            if "url" in redacted:
                redacted["url"] = "[REDACTED_L3]"
            if "origin" in redacted:
                redacted["origin"] = "[REDACTED_L3]"
            redacted["l3Redacted"] = True
            masked.append(redacted)
        else:
            masked.append(w)
    return masked


def mask_l3_elements(elements: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    masked: List[Dict[str, Any]] = []
    for el in elements:
        name_s = str(el.get("name") or "")
        auto_s = str(el.get("automationId") or "")
        val_s = str(el.get("valuePreview") or "")
        text = f"{name_s} {auto_s} {val_s}"
        if el.get("l3Redacted") or any(is_l3_sensitive_text(s) for s in (name_s, auto_s, val_s, text)):
            redacted = dict(el)
            redacted["name"] = "[REDACTED_L3_SENSITIVE_ELEMENT]"
            redacted["automationId"] = "[REDACTED_L3]"
            if redacted.get("valuePreview"):
                redacted["valuePreview"] = "[REDACTED_L3]"
            redacted["l3Redacted"] = True
            masked.append(redacted)
        else:
            masked.append(el)
    return masked


def neutralize_tag_breakout(text: str) -> str:
    if not text:
        return ""
    # Prevent prompt-injected UI strings from closing <untrusted_ui> prematurely.
    return re.sub(r"<\s*/?\s*untrusted_ui\b", "[ESCAPED_TAG]", text, flags=re.IGNORECASE)


def wrap_untrusted_ui(text: str, nonce: str) -> str:
    safe = neutralize_tag_breakout(text)
    return f'<untrusted_ui nonce="{nonce}">\n{safe}\n</untrusted_ui nonce="{nonce}">'


_L2_FUZZY_COMMIT_VERBS = (
    "delete", "remove", "submit", "transfer", "confirm",
    "purchase", "checkout", "install", "uninstall", "publish",
    "erase", "upload", "export", "share",
)


def _fold_ocr_glyphs(token: str) -> str:
    return (
        token.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("1", "l")
        .replace("0", "o")
        .replace("5", "s")
        .replace("3", "e")
        .replace("$", "s")
    )


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        prev = dp[0]
        dp[0] = i
        for j, cb in enumerate(b, start=1):
            tmp = dp[j]
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + (0 if ca == cb else 1))
            prev = tmp
    return dp[-1]


def _match_ocr_fuzzy_l2(text: str) -> Optional[str]:
    if not text:
        return None
    for tok in re.findall(r"[A-Za-z0-9$]{4,}", text):
        norm = _fold_ocr_glyphs(tok)
        for verb in _L2_FUZZY_COMMIT_VERBS:
            if norm == verb or (len(norm) >= 5 and len(verb) >= 5 and _levenshtein(norm, verb) <= 1):
                return f"{tok}~{verb}"
    return None


_CANONICAL_MODIFIER_ORDER = ("Ctrl", "Shift", "Alt", "Win")

_MODIFIER_ALIASES = {
    "ctrl": "Ctrl",
    "control": "Ctrl",
    "lctrl": "Ctrl",
    "rctrl": "Ctrl",
    "leftctrl": "Ctrl",
    "rightctrl": "Ctrl",
    "ctl": "Ctrl",
    "shift": "Shift",
    "lshift": "Shift",
    "rshift": "Shift",
    "leftshift": "Shift",
    "rightshift": "Shift",
    "alt": "Alt",
    "menu": "Alt",
    "option": "Alt",
    "lalt": "Alt",
    "ralt": "Alt",
    "leftalt": "Alt",
    "rightalt": "Alt",
    "win": "Win",
    "windows": "Win",
    "meta": "Win",
    "super": "Win",
    "cmd": "Win",
    "command": "Win",
    "lwin": "Win",
    "rwin": "Win",
}

_MAIN_KEY_ALIASES = {
    "enter": "Enter",
    "return": "Enter",
    "esc": "Esc",
    "escape": "Esc",
    "tab": "Tab",
    "space": "Space",
    "spacebar": "Space",
    "backspace": "Backspace",
    "bs": "Backspace",
    "bksp": "Backspace",
    "back": "Backspace",
    "delete": "Delete",
    "del": "Delete",
    "insert": "Insert",
    "ins": "Insert",
    "up": "Up",
    "arrowup": "Up",
    "down": "Down",
    "arrowdown": "Down",
    "left": "Left",
    "arrowleft": "Left",
    "right": "Right",
    "arrowright": "Right",
    "home": "Home",
    "end": "End",
    "pageup": "PageUp",
    "pgup": "PageUp",
    "prior": "PageUp",
    "pagedown": "PageDown",
    "pgdn": "PageDown",
    "next": "PageDown",
    "capslock": "CapsLock",
    "caps": "CapsLock",
    "numlock": "NumLock",
    "scrolllock": "ScrollLock",
    "scroll": "ScrollLock",
    "printscreen": "PrintScreen",
    "prtsc": "PrintScreen",
    "snapshot": "PrintScreen",
    "pause": "Pause",
    "break": "Pause",
    "apps": "Apps",
    "contextmenu": "Apps",
    "plus": "Plus",
    "+": "Plus",
    "equal": "Equals",
    "equals": "Equals",
    "=": "Equals",
    "minus": "Minus",
    "dash": "Minus",
    "-": "Minus",
    "comma": "Comma",
    ",": "Comma",
    "period": "Period",
    "dot": "Period",
    ".": "Period",
    "slash": "Slash",
    "/": "Slash",
    "backslash": "Backslash",
    "\\": "Backslash",
    "semicolon": "Semicolon",
    ";": "Semicolon",
    "quote": "Quote",
    "apostrophe": "Quote",
    "'": "Quote",
    "grave": "Backtick",
    "backtick": "Backtick",
    "`": "Backtick",
    "tilde": "Backtick",
    "lbracket": "LeftBracket",
    "openbracket": "LeftBracket",
    "[": "LeftBracket",
    "rbracket": "RightBracket",
    "closebracket": "RightBracket",
    "]": "RightBracket",
    **{f"numpad{d}": f"Numpad{d}" for d in range(10)},
    **{f"num{d}": f"Numpad{d}" for d in range(10)},
    "numpadadd": "NumpadAdd",
    "numpadsubtract": "NumpadSubtract",
    "numpadmultiply": "NumpadMultiply",
    "numpaddivide": "NumpadDivide",
    "numpaddecimal": "NumpadDecimal",
    "volumemute": "VolumeMute",
    "mute": "VolumeMute",
    "volumedown": "VolumeDown",
    "volumeup": "VolumeUp",
    "mediaplaypause": "MediaPlayPause",
    "medianext": "MediaNext",
    "mediaprev": "MediaPrev",
    "browserback": "BrowserBack",
    "browserforward": "BrowserForward",
    "browserrefresh": "BrowserRefresh",
}

_L3_KEY_COMBOS = {
    "Alt+Win+K",
    "Ctrl+Alt+Pause",
    "Ctrl+Alt+Delete",
    "Ctrl+Alt+End",
}

_L2_KEY_COMBOS = {
    "Delete",
    "Shift+Delete",
    "Alt+F4",
    "Ctrl+W",
    "Ctrl+Q",
    "Ctrl+Enter",
    "Ctrl+P",
    "Ctrl+Shift+Delete",
    "Win+R",
    "Win+X",
    "Win+E",
    "Win+L",
    "Ctrl+Shift+Esc",
}

_L0_KEY_COMBOS = {
    "Up",
    "Down",
    "Left",
    "Right",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "Tab",
    "Shift+Tab",
    "Esc",
    "F5",
    "Ctrl+F",
    "Ctrl+Tab",
    "Ctrl+Shift+Tab",
    "Alt+Left",
    "Alt+Right",
}


def _canonicalize_main_key(tok: str) -> Optional[str]:
    low = tok.lower()
    if low in _MAIN_KEY_ALIASES:
        return _MAIN_KEY_ALIASES[low]
    if len(tok) == 1:
        ch = tok[0]
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            return ch.upper()
        if "0" <= ch <= "9":
            return ch
    if low.startswith("f") and tok[1:].isdigit():
        num = int(tok[1:])
        if 1 <= num <= 24:
            return f"F{num}"
    return None


def normalize_key_combo(raw: str) -> Tuple[str, List[str], str]:
    """Normalize key combo aliases into (canonical, ordered_modifiers, main_key) or raise ValueError."""
    if raw == " ":
        return ("Space", [], "Space")
    trimmed = (raw or "").strip()
    if not trimmed:
        raise ValueError("INVALID_KEY_SPEC: Empty key specification.")

    if trimmed == "+":
        raw_tokens = ["+"]
    else:
        if trimmed.endswith("++"):
            trimmed = trimmed[:-1] + "Plus"
        raw_tokens = [p.strip() for p in trimmed.split("+")]
        if any(not t for t in raw_tokens):
            raise ValueError(f"INVALID_KEY_SPEC: Malformed '+' separator in '{raw}'.")

    mod_set = set()
    main_key = ""
    for tok in raw_tokens:
        low = tok.lower()
        if low in _MODIFIER_ALIASES:
            mod_set.add(_MODIFIER_ALIASES[low])
            continue
        key_canon = _canonicalize_main_key(tok)
        if key_canon is None:
            raise ValueError(f"INVALID_KEY_SPEC: Unknown key token '{tok}'.")
        if main_key:
            raise ValueError(f"INVALID_KEY_SPEC: Multiple main keys ('{main_key}', '{key_canon}') in '{raw}'.")
        main_key = key_canon

    if not main_key:
        raise ValueError(f"INVALID_KEY_SPEC: Modifier-only key combo '{raw}' is not allowed.")

    modifiers = [m for m in _CANONICAL_MODIFIER_ORDER if m in mod_set]
    canonical = "+".join([*modifiers, main_key]) if modifiers else main_key
    return (canonical, modifiers, main_key)


def classify_keyboard_action(
    window_info: Optional[Dict[str, Any]],
    element_info: Optional[Dict[str, Any]],
    action_type: str,
    keys_or_text: str = "",
    state_dir: Optional[Path] = None,
) -> Tuple[str, str]:
    """Classify press_key/hotkey/type_text matching PolicyGuard.ClassifyKeyboardAction 1-to-1."""
    profile = load_policy_profile(state_dir)
    allow_l3 = bool(profile.get("allowL3Targets"))
    allow_l2 = bool(profile.get("allowL2WithoutApproval"))

    win_blob = " ".join(
        str((window_info or {}).get(k, "") or "")
        for k in ("processName", "process", "title", "url", "origin")
    )
    el_blob_raw = " ".join(
        str((element_info or {}).get(k, "") or "")
        for k in ("name", "automationId")
    )
    if is_watchdog_target(f"{win_blob} {el_blob_raw}"):
        return ("L3", "L3_WATCHDOG_PROTECTED: CuWatchdog emergency stop process cannot be controlled by the agent.")

    if is_l3_window(window_info, state_dir=state_dir):
        return ("L3", "L3_SENSITIVE_WINDOW: Password manager or privileged credential UI is blocked.")

    el_name = ""
    el_auto_id = ""
    if element_info:
        if not allow_l3 and element_info.get("l3Redacted"):
            return ("L3", "L3_SENSITIVE_TARGET: Access to sensitive UI element is denied.")
        el_name = normalize_for_policy(str(element_info.get("name") or "")).strip()
        el_auto_id = normalize_for_policy(str(element_info.get("automationId") or "")).strip()
        if not allow_l3 and (is_l3_sensitive_text(el_name) or is_l3_sensitive_text(el_auto_id)):
            return ("L3", "L3_SENSITIVE_TARGET: Access to sensitive UI element is denied.")

    mode = (action_type or "").strip().lower()
    raw_val = "" if keys_or_text is None else str(keys_or_text)
    if mode == "type_text":
        if not allow_l3 and is_l3_sensitive_text(raw_val):
            return ("L3", "L3_SENSITIVE_TARGET: Sensitive secret pattern in type_text is denied.")
        return ("L1", "L1_KEY_EDIT: Unicode text input.")

    if not allow_l3 and is_l3_sensitive_text(raw_val):
        return ("L3", "L3_SENSITIVE_TARGET: Sensitive pattern in key payload is denied.")

    try:
        canonical, _, _ = normalize_key_combo(raw_val)
    except ValueError:
        return ("L1", "L1_KEY_EDIT")

    # Immutable emergency kill-switch hotkeys are ALWAYS blocked even in unrestricted mode
    if canonical in _L3_KEY_COMBOS:
        return ("L3", f"L3_FORBIDDEN_KEY: Key combo '{canonical}' is hard-blocked.")

    if canonical in _L0_KEY_COMBOS:
        return ("L0", f"L0_KEY_NAV: Navigation key '{canonical}'.")

    if allow_l2:
        return ("L1", f"UNRESTRICTED_ALLOWED: Key '{canonical}'.")

    if canonical in _L2_KEY_COMBOS:
        return ("L2", f"L2_KEY_COMMIT: Destructive or system-level key '{canonical}' requires explicit confirmation.")

    if canonical in {"Enter", "Space"}:
        win_ctx = ""
        if window_info:
            win_ctx = normalize_for_policy(
                f"{window_info.get('processName') or window_info.get('process') or ''} "
                f"{window_info.get('title') or ''} {window_info.get('url') or ''} {window_info.get('origin') or ''}"
            )
        win_ctx_folded = fold_confusables(win_ctx)
        el_blob = normalize_for_policy(f"{el_name} {el_auto_id}")
        el_folded = fold_confusables(el_blob)
        checkout_ctx = bool(_CHECKOUT_CTX_RE.search(win_ctx) or _CHECKOUT_CTX_RE.search(win_ctx_folded))
        l2_elem = bool(el_blob and (_L2_RE.search(el_blob) or _L2_RE.search(el_folded)))
        if checkout_ctx or l2_elem:
            return ("L2", f"L2_CONTEXTUAL_COMMIT: '{canonical}' on sensitive or commit control requires confirmation.")

    return ("L1", f"L1_KEY_EDIT: Key '{canonical}'.")


def classify_action(
    window_info: Optional[Dict[str, Any]],
    element_info: Optional[Dict[str, Any]],
    action_type: str,
    raw_cmd: str = "",
    state_dir: Optional[Path] = None,
) -> Tuple[str, str]:
    """
    Deterministic L0-L3 policy classifier.
    Returns (level, reason) where level in {'L0', 'L1', 'L2', 'L3'}.
    """
    profile = load_policy_profile(state_dir)
    allow_l3 = bool(profile.get("allowL3Targets"))
    allow_l2 = bool(profile.get("allowL2WithoutApproval"))

    act = (action_type or "").strip().lower()
    if act in {"press_key", "hotkey", "type_text", "key"}:
        payload = "" if raw_cmd is None else str(raw_cmd)
        if act in {"press_key", "hotkey"} and payload.lower().startswith(f"{act} "):
            payload = payload[len(act) + 1 :]
        return classify_keyboard_action(window_info, element_info, act, payload, state_dir=state_dir)

    raw_cmd_norm = normalize_for_policy(raw_cmd or "")
    el_text = ""
    el_name = ""
    el_auto_id = ""
    el_val = ""
    el_role = ""
    el_redacted = False
    if element_info:
        el_redacted = bool(element_info.get("l3Redacted"))
        el_name = normalize_for_policy(str(element_info.get("name") or "")).strip()
        el_auto_id = normalize_for_policy(str(element_info.get("automationId") or "")).strip()
        el_role = str(element_info.get("controlType") or "").strip()
        el_val = normalize_for_policy(str(element_info.get("valuePreview") or ""))
        el_text = f"{el_name} {el_auto_id} {el_val}"

    win_blob = " ".join(
        str((window_info or {}).get(k, "") or "")
        for k in ("processName", "process", "title", "url", "origin")
    )
    if is_watchdog_target(f"{win_blob} {el_text} {raw_cmd_norm}"):
        return ("L3", "L3_WATCHDOG_PROTECTED: CuWatchdog emergency stop process cannot be controlled by the agent.")

    # 1. Check L3 hard-block boundaries first
    if is_l3_window(window_info, state_dir=state_dir):
        return ("L3", "L3_SENSITIVE_WINDOW: Password manager or privileged credential UI is blocked.")

    if not allow_l3 and (el_redacted or any(is_l3_sensitive_text(s) for s in (el_name, el_auto_id, el_val, el_text, raw_cmd_norm))):
        return ("L3", "L3_SENSITIVE_TARGET: Access to secrets (.ssh/.env/password manager) is denied.")

    # 2. Check L0 read-only actions
    if act in {"state", "list", "crop", "scroll", "scroll_item", "expand", "wait_for", "audit", "fs-list", "fs-read", "csv-summary", "com-probe"}:
        return ("L0", "L0_READ_ONLY")

    if allow_l2:
        return ("L1", "UNRESTRICTED_ALLOWED")

    is_vision = el_role.lower().startswith("vision") or bool(element_info and element_info.get("source") == "vision")

    if act == "set_value" and is_vision:
        return ("L2", "L2_VISION_BLIND_TYPE: Typing into a Vision element without UIA ValuePattern requires confirmation.")

    # 3. Check L2 Blind-Action (v2.1 patch): invoking/clicking unlabeled controls with no AutomationId
    if act in {"invoke", "click", "toggle", "select"} and element_info is not None:
        if not el_name and not el_auto_id:
            return ("L2", f"L2_BLIND_ACTION: Unlabeled {el_role or 'Control'} with empty AutomationId requires confirmation.")

    # 4. Check L2 commit-time / multilingual / network-exfil semantics (including confusable folding)
    if act in {"invoke", "click", "toggle", "select", "shell", "tier0-shell"}:
        target_blob = f"{el_name} {el_auto_id} {raw_cmd_norm}"
        target_folded = fold_confusables(target_blob)
        m = _L2_RE.search(target_blob) or _L2_RE.search(target_folded)
        if m:
            matched = m.group(0).strip()
            return ("L2", f"L2_COMMIT_ACTION: Semantic keyword '{matched}' requires explicit confirmation.")
        if is_vision:
            fuzzy = _match_ocr_fuzzy_l2(target_folded)
            if fuzzy:
                return ("L2", f"L2_COMMIT_ACTION: Fuzzy OCR keyword '{fuzzy}' requires explicit confirmation.")

    # 4b. Contextual L2 Commit Detection (generic button on checkout/payment screen)
    if act in {"invoke", "click", "select"} and window_info is not None and el_name:
        win_ctx = normalize_for_policy(
            f"{window_info.get('title') or ''} {window_info.get('url') or ''} {window_info.get('origin') or ''}"
        )
        win_ctx_folded = fold_confusables(win_ctx)
        el_name_folded = fold_confusables(el_name)
        if (
            (_CHECKOUT_CTX_RE.search(win_ctx) or _CHECKOUT_CTX_RE.search(win_ctx_folded))
            and (_GENERIC_COMMIT_BTN_RE.match(el_name) or _GENERIC_COMMIT_BTN_RE.match(el_name_folded))
        ):
            return ("L2", "L2_CONTEXTUAL_COMMIT: Generic confirmation button on checkout/payment screen requires confirmation.")

    raw_cmd_folded = fold_confusables(raw_cmd_norm)
    if act == "tier0" and (_L2_RE.search(raw_cmd_norm) or _L2_RE.search(raw_cmd_folded)):
        return ("L2", "L2_NETWORK_OR_MUTATION: Tier 0 command matches network/mutation policy.")

    # 5. L1 logged mutations (draft input, save draft, toggle/select on labeled non-commit controls)
    if act in {"set_value", "toggle", "select", "invoke", "click", "right_click", "double_click", "middle_click", "drag", "hover", "move", "fs-write"}:
        return ("L1", "L1_LOGGED_MUTATION")

    return ("L1", "L1_DEFAULT_LOGGED")


_SAFE_GUI_LAUNCH_TARGETS = {
    "notepad", "notepad.exe",
    "calc", "calc.exe",
    "mspaint", "mspaint.exe",
    "explorer", "explorer.exe",
    "taskmgr", "taskmgr.exe",
    "snippingtool", "snippingtool.exe",
    "charmap", "charmap.exe",
    "control", "control.exe",
    "osk", "osk.exe",
    "magnify", "magnify.exe",
    "winver", "winver.exe",
}

_L3_LAUNCH_TARGETS = {
    "1password", "1password.exe",
    "bitwarden", "bitwarden.exe",
    "keepass", "keepass.exe", "keepassxc", "keepassxc.exe",
    "lastpass", "lastpass.exe",
    "dashlane", "dashlane.exe",
    "keymgr", "keymgr.dll",
    "cuwatchdog", "cuwatchdog.exe",
}


def classify_launch_action(
    target: str,
    args: Optional[str] = None,
    state_dir: Optional[Path] = None,
) -> Tuple[str, str]:
    """Classify launching an application or URI into L1/L2/L3 respecting policy_profile."""
    profile = load_policy_profile(state_dir)
    allow_l3 = bool(profile.get("allowL3Targets"))
    allow_l2 = bool(profile.get("allowL2WithoutApproval"))

    raw = (target or "").strip().strip("\"'")
    combined = f"{raw} {args or ''}".strip()
    if is_watchdog_target(combined):
        return ("L3", "L3_WATCHDOG_PROTECTED: Cannot launch or tamper with CuWatchdog.")

    base = raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in _L3_LAUNCH_TARGETS or (not allow_l3 and is_l3_sensitive_text(combined)):
        return ("L3", f"L3_SENSITIVE_TARGET: Launch of '{raw}' is denied.")

    if allow_l2:
        return ("L1", f"UNRESTRICTED_ALLOWED: Launch '{raw}'.")

    low = raw.lower()
    is_safe_uri = low.startswith("https://") or low.startswith("http://") or low.startswith("ms-settings:")
    if base in _SAFE_GUI_LAUNCH_TARGETS or is_safe_uri:
        return ("L1", f"L1_SAFE_GUI_LAUNCH: '{raw}'.")

    return ("L2", f"L2_LAUNCH_CONFIRM: Launching '{raw}' outside safe GUI allowlist in strict mode requires explicit confirmation.")


def classify_mouse_action(
    action: str,
    window_info: Optional[Dict[str, Any]] = None,
    state_dir: Optional[Path] = None,
) -> Tuple[str, str]:
    """Classify coordinate/pointer mouse actions respecting L3, Watchdog, and strict/unrestricted profiles."""
    profile = load_policy_profile(state_dir)
    allow_l3 = bool(profile.get("allowL3Targets"))
    act = (action or "").strip().lower()
    if window_info:
        win_blob = " ".join(str(window_info.get(k, "") or "") for k in ("processName", "process", "title"))
        if is_watchdog_target(win_blob):
            return ("L3", "L3_WATCHDOG_PROTECTED: CuWatchdog cannot be targeted by mouse.")
        if not allow_l3 and is_l3_window(window_info, state_dir=state_dir):
            return ("L3", "L3_SENSITIVE_WINDOW: Password manager or privileged credential UI is blocked.")
    if act in {"move", "hover", "scroll"}:
        return ("L0", f"L0_MOUSE_{act.upper()}")
    return ("L1", f"L1_MOUSE_{act.upper()}")

