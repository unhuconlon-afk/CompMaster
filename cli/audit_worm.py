import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

GENESIS_HASH = "0" * 64
CRED_TYPE_GENERIC = 1
CRED_PERSIST_SESSION = 1
CRED_PERSIST_LOCAL_MACHINE = 2


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class WindowsCredManagerBackend:
    """Anchors WORM head hash in Windows Credential Manager via CredWriteW/CredReadW."""

    def __init__(self, target_name: str):
        self.target_name = target_name

    def write_anchor(self, payload_json: str) -> Tuple[bool, str]:
        try:
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
            advapi32.CredWriteW.restype = wintypes.BOOL

            blob = payload_json.encode("utf-8")
            arr = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)

            for persist in (CRED_PERSIST_LOCAL_MACHINE, CRED_PERSIST_SESSION):
                cred = _CREDENTIALW()
                cred.Flags = 0
                cred.Type = CRED_TYPE_GENERIC
                cred.TargetName = self.target_name
                cred.Comment = "Local-First Computer Use WORM Audit Head Hash Anchor"
                cred.CredentialBlobSize = len(blob)
                cred.CredentialBlob = arr
                cred.Persist = persist
                cred.UserName = os.environ.get("USERNAME", "cu_agent")

                if advapi32.CredWriteW(ctypes.byref(cred), 0):
                    return True, f"CREDMAN_OK(persist={persist})"

            err = ctypes.get_last_error()
            return False, f"UNAVAILABLE_IN_SANDBOX(winerr={err})"
        except Exception as exc:
            return False, f"UNAVAILABLE_IN_SANDBOX({exc})"

    def read_anchor(self) -> Tuple[Optional[Dict[str, Any]], str]:
        try:
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
            advapi32.CredReadW.restype = wintypes.BOOL
            advapi32.CredFree.argtypes = [ctypes.c_void_p]

            pcred = ctypes.POINTER(_CREDENTIALW)()
            if not advapi32.CredReadW(self.target_name, CRED_TYPE_GENERIC, 0, ctypes.byref(pcred)):
                err = ctypes.get_last_error()
                return None, f"CREDMAN_MISSING(winerr={err})"
            try:
                cred = pcred.contents
                raw = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize).decode("utf-8")
                return json.loads(raw), "CREDMAN_OK"
            finally:
                advapi32.CredFree(pcred)
        except Exception as exc:
            return None, f"CREDMAN_ERR({exc})"


class WormAuditLog:
    def __init__(self, state_dir: Path, cred_backend: Optional[Any] = None):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "audit_worm.sqlite"
        self.fallback_anchor_path = self.state_dir / "worm_anchor.sha256"

        ws_digest = hashlib.sha256(str(self.state_dir.resolve()).encode("utf-8")).hexdigest()[:8]
        self.target_name = f"LocalComputerUse:WormHeadHash:{ws_digest}"
        self.cred_backend = cred_backend or WindowsCredManagerBackend(self.target_name)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA trusted_schema = OFF;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        level TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        target TEXT NOT NULL,
                        action TEXT NOT NULL,
                        status TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        details_json TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_update
                    BEFORE UPDATE ON audit_log
                    BEGIN
                        SELECT RAISE(ABORT, 'WORM_IMMUTABLE_VIOLATION');
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
                    BEFORE DELETE ON audit_log
                    BEGIN
                        SELECT RAISE(ABORT, 'WORM_IMMUTABLE_VIOLATION');
                    END;
                    """
                )
                conn.commit()

    @staticmethod
    def _compute_entry_hash(
        prev_hash: str,
        ts: float,
        level: str,
        actor: str,
        target: str,
        action: str,
        status: str,
        details_json: str,
    ) -> str:
        payload = json.dumps(
            {
                "prev_hash": prev_hash,
                "ts": round(ts, 6),
                "level": level,
                "actor": actor,
                "target": target,
                "action": action,
                "status": status,
                "details_json": details_json,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(
        self,
        level: str,
        actor: str,
        target: str,
        action: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ts = round(time.time(), 6)
        details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)

        with contextlib.closing(self._connect()) as conn:
            with conn:
                row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
                prev_hash = row[0] if row else GENESIS_HASH
                entry_hash = self._compute_entry_hash(prev_hash, ts, level, actor, target, action, status, details_json)
                cur = conn.execute(
                    """
                    INSERT INTO audit_log (ts, level, actor, target, action, status, prev_hash, entry_hash, details_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, level, actor, target, action, status, prev_hash, entry_hash, details_json),
                )
                entry_id = cur.lastrowid
                total = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                conn.commit()

        anchor_payload = json.dumps({"head_hash": entry_hash, "entry_count": total}, sort_keys=True)
        cred_ok, cred_status = self.cred_backend.write_anchor(anchor_payload)
        self.fallback_anchor_path.write_text(anchor_payload, encoding="utf-8")

        return {
            "id": entry_id,
            "entry_hash": entry_hash,
            "entry_count": total,
            "cred_anchor_ok": cred_ok,
            "cred_anchor_status": cred_status,
        }

    def list_recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, ts, level, actor, target, action, status, prev_hash, entry_hash, details_json "
                "FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "ts": r[1],
                "level": r[2],
                "actor": r[3],
                "target": r[4],
                "action": r[5],
                "status": r[6],
                "prev_hash": r[7],
                "entry_hash": r[8],
                "details": json.loads(r[9]),
            }
            for r in rows
        ]

    def verify_chain(self) -> Dict[str, Any]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, ts, level, actor, target, action, status, prev_hash, entry_hash, details_json "
                "FROM audit_log ORDER BY id ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH
        for row_id, ts, level, actor, target, action, status, prev_hash, entry_hash, details_json in rows:
            if prev_hash != expected_prev:
                return {"ok": False, "error": f"BROKEN_PREV_HASH at id={row_id}", "entries": len(rows)}
            recomputed = self._compute_entry_hash(prev_hash, ts, level, actor, target, action, status, details_json)
            if recomputed != entry_hash:
                return {"ok": False, "error": f"TAMPERED_ENTRY_HASH at id={row_id}", "entries": len(rows)}
            expected_prev = entry_hash
            head_hash = entry_hash

        # Verify against external Windows Credential Manager anchor (v2.1 patch against DB swap/truncation)
        anchor_data, anchor_status = self.cred_backend.read_anchor()
        if anchor_data is not None:
            if anchor_data.get("head_hash") != head_hash or anchor_data.get("entry_count") != len(rows):
                return {
                    "ok": False,
                    "error": "WORM_HEAD_HASH_MISMATCH_WITH_CRED_ANCHOR",
                    "db_head": head_hash,
                    "db_count": len(rows),
                    "anchor": anchor_data,
                }
        elif self.fallback_anchor_path.exists():
            fb = json.loads(self.fallback_anchor_path.read_text(encoding="utf-8"))
            if fb.get("head_hash") != head_hash or fb.get("entry_count") != len(rows):
                return {
                    "ok": False,
                    "error": "WORM_HEAD_HASH_MISMATCH_WITH_FILE_ANCHOR",
                    "db_head": head_hash,
                    "db_count": len(rows),
                    "anchor": fb,
                }

        return {
            "ok": True,
            "entries": len(rows),
            "head_hash": head_hash,
            "cred_anchor_status": anchor_status,
        }
