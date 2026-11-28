"""Screenshot & Image text extraction for Satark (Windows WinRT OCR + Linux Tesseract fallback)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

OCR_PS_SCRIPT = r"""
param([string]$ImagePath)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime] | Out-Null

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

$fs = [System.IO.File]::OpenRead($ImagePath)
try {
    $stream = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($fs)
    $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
    if ($null -eq $engine) {
        $lang = New-Object Windows.Globalization.Language("en-US")
        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
    }
    $result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    Write-Output $result.Text
} finally {
    $fs.Dispose()
}
"""


def extract_text_from_image_bytes(image_bytes: bytes, suffix: str = ".png") -> str:
    """Extract text from uploaded image bytes cleanly on Windows or Linux cloud containers."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        img_path = tmp_path / "scan_target.png"

        # Normalize any image format (JPG, WEBP, PNG) into clean RGB PNG via Pillow
        raw_path = tmp_path / f"raw{suffix}"
        raw_path.write_bytes(image_bytes)
        with Image.open(raw_path) as im:
            im.convert("RGB").save(img_path, format="PNG")

        if sys.platform.startswith("win") and shutil.which("powershell.exe"):
            script_path = tmp_path / "run_ocr.ps1"
            script_path.write_text(OCR_PS_SCRIPT, encoding="utf-8")
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script_path),
                    "-ImagePath",
                    str(img_path),
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            return (proc.stdout or "").strip() if proc.returncode == 0 else ""

        # Cloud Linux / Docker fallback using tesseract-ocr when available
        tesseract_bin = shutil.which("tesseract")
        if tesseract_bin:
            proc = subprocess.run(
                [tesseract_bin, str(img_path), "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            return (proc.stdout or "").strip() if proc.returncode == 0 else ""

        return ""
