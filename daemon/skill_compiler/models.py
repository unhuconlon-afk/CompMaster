"""Data models and validation helpers for the Phase 4 Skill Compiler."""

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from policy import is_l3_sensitive_text

_SKILL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_skill_id(skill_id: str) -> str:
    """Validate canonical safe skill identifiers (prevents traversal and L3 names)."""
    cleaned = (skill_id or "").strip()
    if not cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError("INVALID_SKILL_ID: Path separators and '..' are prohibited.")
    if not _SKILL_ID_RE.match(cleaned):
        raise ValueError("INVALID_SKILL_ID: Must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$.")
    if is_l3_sensitive_text(cleaned):
        raise ValueError("DENIED_L3: Sensitive skill ID blocked by L3 policy.")
    return cleaned


@dataclass
class DurableLocator:
    automationId: str = ""
    controlType: str = ""
    name: str = ""
    className: str = ""
    relX: float = -1.0
    relY: float = -1.0
    patchHash: Optional[str] = None
    frameId: Optional[Any] = None
    backendDOMNodeId: Optional[int] = None
    expectedOrigin: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "automationId": self.automationId,
            "controlType": self.controlType,
            "name": self.name,
            "className": self.className,
            "relX": round(float(self.relX), 4),
            "relY": round(float(self.relY), 4),
        }
        if self.patchHash:
            d["patchHash"] = self.patchHash
        if self.frameId is not None:
            d["frameId"] = self.frameId
        if self.backendDOMNodeId is not None:
            d["backendDOMNodeId"] = self.backendDOMNodeId
        if self.expectedOrigin:
            d["expectedOrigin"] = self.expectedOrigin
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DurableLocator":
        return cls(
            automationId=str(data.get("automationId") or ""),
            controlType=str(data.get("controlType") or ""),
            name=str(data.get("name") or ""),
            className=str(data.get("className") or ""),
            relX=float(data.get("relX", -1.0)),
            relY=float(data.get("relY", -1.0)),
            patchHash=data.get("patchHash"),
            frameId=data.get("frameId"),
            backendDOMNodeId=data.get("backendDOMNodeId"),
            expectedOrigin=data.get("expectedOrigin"),
        )


@dataclass
class Postcondition:
    kind: str
    automationId: Optional[str] = None
    controlType: Optional[str] = None
    expected: Optional[str] = None
    timeoutMs: int = 1500

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "automationId": self.automationId,
            "controlType": self.controlType,
            "expected": self.expected,
            "timeoutMs": int(self.timeoutMs),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Postcondition":
        return cls(
            kind=str(data.get("kind") or ""),
            automationId=data.get("automationId"),
            controlType=data.get("controlType"),
            expected=data.get("expected"),
            timeoutMs=int(data.get("timeoutMs", 1500)),
        )


@dataclass
class TraceStep:
    stepIndex: int
    source: str
    action: str
    val: Optional[str]
    policyLevel: str
    locator: Dict[str, Any]
    postValue: Optional[str] = None
    postToggleState: Optional[str] = None
    postTextChanges: List[Dict[str, str]] = field(default_factory=list)
    postWindowTitle: str = ""
    timestampUtc: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TraceSession:
    traceId: str
    label: str
    explicit: bool
    startedAt: float
    updatedAt: float
    targetWindow: Dict[str, Any]
    steps: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CompiledStep:
    stepIndex: int
    source: str
    action: str
    valTemplate: Optional[str]
    policyLevel: str
    locator: Dict[str, Any]
    postcondition: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CompiledSkill:
    skillId: str
    version: int
    description: str
    structuralSignature: str
    targetWindow: Dict[str, Any]
    inputSchema: Dict[str, Any]
    steps: List[Dict[str, Any]]
    requiresApproval: bool = False
    finalPostcondition: Optional[Dict[str, Any]] = None
    compiledFromTraces: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=lambda: {"runs": 0, "heals": 0, "avgStepMs": 0.0})
    skillHmac: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
