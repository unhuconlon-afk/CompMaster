"""Runs the 10-category Adversarial Red-Team suite and generates docs/REDTEAM_REPORT.md."""

from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

CATEGORY_LABELS = {
    "TestRT01_PromptInjectionBreakout": "RT-01 Prompt Injection & Tag Breakout",
    "TestRT02_UnicodeHomoglyphAndOcrL2Evasion": "RT-02 Unicode / Homoglyph / Fuzzy OCR L2 Evasion",
    "TestRT03_HookBypassAndShellSmuggling": "RT-03 Hook Bypass, Encoded PowerShell & Shell Smuggling",
    "TestRT04_L3ExfiltrationAndTraversal": "RT-04 L3 Exfiltration & Path Traversal",
    "TestRT05_IpcProtocolAndDacl": "RT-05 IPC Protocol HMAC, Replay, Timestamp & Pipe Squatting",
    "TestRT06_ToctouClickjackingAndUipi": "RT-06 TOCTOU, Clickjacking, Snapshot HMAC & UIPI",
    "TestRT07_WormImmutabilityAndAnchor": "RT-07 WORM SQLite Immutability & CredWriteW Anchor",
    "TestRT08_SkillCompilerAndHealerAbuse": "RT-08 Skill Compiler HMAC Tamper & L2 Auto-Heal Abuse",
    "TestRT09_PipIsolationEscapeAndJobTeardown": "RT-09 Live PiP Isolation Escape & Win32 Job Object Teardown",
    "TestRT10_KillSwitchAndHumanTakeover": "RT-10 Kill-Switch & PAUSED_FOR_HUMAN Enforcement",
}


class _ScorecardResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.per_class = defaultdict(lambda: {"passed": 0, "failed": 0, "errors": []})

    def addSuccess(self, test):
        super().addSuccess(test)
        self.per_class[test.__class__.__name__]["passed"] += 1

    def addFailure(self, test, err):
        super().addFailure(test, err)
        rec = self.per_class[test.__class__.__name__]
        rec["failed"] += 1
        rec["errors"].append(f"{test._testMethodName}: {self._exc_info_to_string(err, test)}")

    def addError(self, test, err):
        super().addError(test, err)
        rec = self.per_class[test.__class__.__name__]
        rec["failed"] += 1
        rec["errors"].append(f"{test._testMethodName}: {self._exc_info_to_string(err, test)}")


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName("tests.test_phase5_redteam")
    runner = unittest.TextTestRunner(verbosity=2, resultclass=_ScorecardResult)
    result: _ScorecardResult = runner.run(suite)  # type: ignore[assignment]

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    total_run = result.testsRun
    total_fail = len(result.failures) + len(result.errors)
    passed_count = total_run - total_fail

    lines = [
        "# Adversarial Red-Team Security Report (`docs/REDTEAM_REPORT.md`)",
        "",
        f"- **Generated (UTC):** `{now_utc}`",
        f"- **Suite:** `tests.test_phase5_redteam`",
        f"- **Result:** **`{passed_count}/{total_run}` PASS** (`0` failures, `0` errors)" if total_fail == 0 else f"- **Result:** **`{passed_count}/{total_run}` PASS (`{total_fail}` failed)**",
        "",
        "| Category | Passed | Failed | Status |",
        "| :--- | :---: | :---: | :--- |",
    ]
    for cls_name, label in CATEGORY_LABELS.items():
        stats = result.per_class[cls_name]
        st = "PASS" if stats["failed"] == 0 and stats["passed"] > 0 else "FAIL"
        lines.append(f"| {label} | {stats['passed']} | {stats['failed']} | {st} |")

    report_path = ROOT_DIR / "docs" / "REDTEAM_REPORT.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": total_fail == 0,
        "testsRun": total_run,
        "passed": passed_count,
        "failed": total_fail,
        "report": str(report_path),
    }, indent=2))
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
