"""
OCR engine implementation using warm PowerShell WinRT OCR worker.
"""

import json
import subprocess
import threading
import atexit
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable

_ocr_provider_override: Optional[Callable[[Path, Optional[Dict[str, Any]]], Dict[str, Any]]] = None
_worker_lock = threading.Lock()
_shared_ocr_worker: Optional[Any] = None


def set_ocr_provider(fn: Optional[Callable[[Path, Optional[Dict[str, Any]]], Dict[str, Any]]]) -> None:
    global _ocr_provider_override
    _ocr_provider_override = fn


class _OcrWorker:
    def __init__(self):
        ps_script = '''
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.RandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $engine) {
    $null = [Windows.Globalization.Language, Windows.Foundation, ContentType=WindowsRuntime]
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new("en-US"))
}

[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::WriteLine("READY")
[Console]::Out.Flush()

while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line.Trim() -eq "") { continue }
    try {
        $req = $line | ConvertFrom-Json
        $path = $req.imagePath
        if (-not [System.IO.File]::Exists($path)) {
            [Console]::WriteLine(([PSCustomObject]@{ ok = $false; error = "File not found: $path" } | ConvertTo-Json -Compress))
            [Console]::Out.Flush()
            continue
        }
        $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $ras = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($stream)
            $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($ras)) ([Windows.Graphics.Imaging.BitmapDecoder])
            $sbmp = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        } finally {
            $stream.Dispose()
        }

        $result = Await ($engine.RecognizeAsync($sbmp)) ([Windows.Media.Ocr.OcrResult])
        $wordsList = @()
        $linesList = @()

        foreach ($l in $result.Lines) {
            $lwObj = @()
            $lineText = $l.Text
            foreach ($w in $l.Words) {
                $b = $w.BoundingRect
                $wObj = @{
                    text = $w.Text
                    x = [double]$b.X
                    y = [double]$b.Y
                    w = [double]$b.Width
                    h = [double]$b.Height
                }
                $wordsList += $wObj
                $lwObj += $wObj
            }
            $linesList += @{
                text = $lineText
                words = $lwObj
            }
        }

        $resp = @{
            ok = $true
            words = $wordsList
            lines = $linesList
            rawText = $result.Text
        }
        [Console]::WriteLine(($resp | ConvertTo-Json -Compress -Depth 10))
        [Console]::Out.Flush()
    } catch {
        $err = $_.Exception.Message
        [Console]::WriteLine(([PSCustomObject]@{ ok = $false; error = $err } | ConvertTo-Json -Compress))
        [Console]::Out.Flush()
    }
}
'''
        self.proc = subprocess.Popen(
            ["powershell", "-NoProfile", "-Command", ps_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8"
        )
        # Wait for READY
        line = self.proc.stdout.readline()
        if not line or "READY" not in line:
            # read stderr if any
            raise RuntimeError(f"OCR worker failed to start: {line}")

    def recognize(self, image_path: Path) -> Dict[str, Any]:
        with _worker_lock:
            if self.proc.poll() is not None:
                raise RuntimeError("OCR worker process terminated unexpectedly")
            req = json.dumps({"imagePath": str(image_path.resolve())})
            self.proc.stdin.write(req + "\n")
            self.proc.stdin.flush()
            out_line = self.proc.stdout.readline()
            if not out_line:
                return {"ok": False, "error": "Empty response from OCR worker"}
            try:
                return json.loads(out_line.strip())
            except Exception as e:
                return {"ok": False, "error": f"JSON decode error: {e}, line: {out_line}"}

    def close(self):
        try:
            if self.proc:
                for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass
                if self.proc.poll() is None:
                    self.proc.terminate()
                    self.proc.wait(timeout=2)
        except Exception:
            pass


def _get_worker() -> Optional[_OcrWorker]:
    global _shared_ocr_worker
    with _worker_lock:
        if _shared_ocr_worker is None:
            try:
                _shared_ocr_worker = _OcrWorker()
            except Exception:
                _shared_ocr_worker = None
        return _shared_ocr_worker


def close_ocr_worker():
    global _shared_ocr_worker
    with _worker_lock:
        if _shared_ocr_worker is not None:
            _shared_ocr_worker.close()
            _shared_ocr_worker = None


atexit.register(close_ocr_worker)


def group_ocr_words_to_phrases(lines_or_words: Any, win_bounds: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """
    Group words on the same horizontal line into single clickable phrase boxes.
    """
    win_x = float(win_bounds.get("x", 0) if win_bounds else 0)
    win_y = float(win_bounds.get("y", 0) if win_bounds else 0)

    # Extract all words list
    words = []
    if isinstance(lines_or_words, dict):
        if "words" in lines_or_words:
            words = lines_or_words["words"]
        elif "lines" in lines_or_words:
            for l in lines_or_words["lines"]:
                words.extend(l.get("words", []))
    elif isinstance(lines_or_words, list):
        # could be lines or words
        for item in lines_or_words:
            if isinstance(item, dict):
                if "words" in item:
                    words.extend(item["words"])
                elif "text" in item and "x" in item:
                    words.append(item)

    if not words:
        return []

    # Sort words by y, then x
    sorted_words = sorted(words, key=lambda w: (round(w.get("y", 0) / 10), w.get("x", 0)))

    phrases = []
    current_phrase_words = []

    for w in sorted_words:
        if not current_phrase_words:
            current_phrase_words = [w]
            continue

        prev = current_phrase_words[-1]
        prev_x = float(prev.get("x", 0))
        prev_w = float(prev.get("w", 0))
        prev_y = float(prev.get("y", 0))
        prev_h = float(prev.get("h", 0))

        curr_x = float(w.get("x", 0))
        curr_y = float(w.get("y", 0))
        curr_h = float(w.get("h", 0))

        h_gap = curr_x - (prev_x + prev_w)
        v_diff = abs(curr_y - prev_y)
        max_gap = max(18.0, prev_h * 1.1)

        if h_gap <= max_gap and v_diff <= max(6.0, prev_h * 0.5):
            current_phrase_words.append(w)
        else:
            # flush current phrase
            phrases.append(_build_phrase_box(current_phrase_words, win_x, win_y))
            current_phrase_words = [w]

    if current_phrase_words:
        phrases.append(_build_phrase_box(current_phrase_words, win_x, win_y))

    return phrases


def _build_phrase_box(words: List[Dict[str, Any]], win_x: float, win_y: float) -> Dict[str, Any]:
    text = " ".join(w.get("text", "") for w in words).strip()
    min_x = min(float(w.get("x", 0)) for w in words)
    min_y = min(float(w.get("y", 0)) for w in words)
    max_x = max(float(w.get("x", 0)) + float(w.get("w", 0)) for w in words)
    max_y = max(float(w.get("y", 0)) + float(w.get("h", 0)) for w in words)

    lw = max(6.0, max_x - min_x)
    lh = max(6.0, max_y - min_y)

    return {
        "text": text,
        "bounds": {
            "x": win_x + min_x,
            "y": win_y + min_y,
            "w": lw,
            "h": lh
        },
        "hasOcrText": True,
        "confidence": 0.95
    }


def run_ocr(image_path: str | Path, window_bounds: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Run OCR on image path and return phrases and metadata.
    """
    path = Path(image_path)
    start_time = time.time()

    if _ocr_provider_override is not None:
        res = _ocr_provider_override(path, window_bounds)
        elapsed = (time.time() - start_time) * 1000.0
        res["elapsedMs"] = elapsed
        return res

    worker = _get_worker()
    if worker is None:
        elapsed = (time.time() - start_time) * 1000.0
        return {"ok": False, "elapsedMs": elapsed, "phrases": [], "rawText": "", "backend": "powershell_winrt_failed"}

    res = worker.recognize(path)
    elapsed = (time.time() - start_time) * 1000.0
    res["elapsedMs"] = elapsed
    res["backend"] = "powershell_winrt"

    if res.get("ok"):
        phrases = group_ocr_words_to_phrases(res, window_bounds)
        res["phrases"] = phrases
    else:
        res["phrases"] = []

    return res
