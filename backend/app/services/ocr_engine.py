import csv
import io
import os
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from PIL import Image, ImageOps, UnidentifiedImageError

from app.config import settings

MAX_SCREENSHOT_BYTES = 5_000_000
MAX_IMAGE_PIXELS = 20_000_000
MAX_OCR_DIMENSION = 1920
TESSERACT_EXECUTABLE = "/usr/bin/tesseract"
OCR_STARTUP_CHECK_TIMEOUT_SECONDS = 3

OcrAvailabilityState = Literal["available", "unavailable", "error"]


class ScreenImageError(ValueError):
    """A screenshot was malformed or exceeded safe processing limits."""


class OcrUnavailableError(RuntimeError):
    """The local Tesseract engine is not installed or available."""


class OcrProcessingError(RuntimeError):
    """Tesseract could not process a screenshot."""


@dataclass(frozen=True)
class OcrAvailability:
    status: OcrAvailabilityState
    detail: str


@dataclass
class PreparedScreenshot:
    image: Image.Image
    width: int
    height: int
    fingerprint: int

    def close(self) -> None:
        self.image.close()


def prepare_screenshot(image_bytes: bytes) -> PreparedScreenshot:
    if not image_bytes or len(image_bytes) > MAX_SCREENSHOT_BYTES:
        raise ScreenImageError("Screenshot is empty or exceeds the size limit.")
    try:
        with Image.open(io.BytesIO(image_bytes)) as source:
            if source.format not in {"JPEG", "PNG", "WEBP"}:
                raise ScreenImageError("Screenshot must be a JPEG, PNG, or WebP image.")
            width, height = source.size
            if width < 1 or height < 1 or width * height > MAX_IMAGE_PIXELS:
                raise ScreenImageError("Screenshot dimensions exceed the safe processing limit.")
            source.load()
            image = ImageOps.exif_transpose(source).convert("RGB")
    except ScreenImageError:
        raise
    except (OSError, UnidentifiedImageError, Image.DecompressionBombError) as error:
        raise ScreenImageError("Screenshot could not be decoded.") from error

    image.thumbnail(
        (MAX_OCR_DIMENSION, MAX_OCR_DIMENSION),
        Image.Resampling.LANCZOS,
    )
    grayscale = ImageOps.grayscale(image).resize((64, 64), Image.Resampling.BILINEAR)
    pixels = grayscale.tobytes()
    grayscale.close()
    average = sum(pixels) / len(pixels)
    average_hash = int.from_bytes(
        bytes(
            sum((1 << (7 - index % 8)) for index in range(start, min(start + 8, len(pixels)))
                if pixels[index] >= average)
            for start in range(0, len(pixels), 8)
        ),
        "big",
    )
    fingerprint = (int(average // 4) << len(pixels)) | average_hash
    return PreparedScreenshot(
        image=image,
        width=width,
        height=height,
        fingerprint=fingerprint,
    )


def fingerprint_distance(left: int, right: int) -> int:
    return (left ^ right).bit_count()


class LocalOcrEngine:
    def __init__(self, executable: str = TESSERACT_EXECUTABLE) -> None:
        self.executable = executable
        self._process_lock = threading.Lock()
        self._availability_lock = threading.Lock()
        self._process: subprocess.Popen[bytes] | None = None
        self._availability: OcrAvailability | None = None

    def check_availability(self, *, refresh: bool = False) -> OcrAvailability:
        with self._availability_lock:
            if self._availability is not None and not refresh:
                return self._availability

            executable = Path(self.executable)
            if not executable.is_file() or not os.access(executable, os.X_OK):
                self._availability = OcrAvailability(
                    "unavailable",
                    f"Tesseract is missing or not executable at {self.executable}.",
                )
                return self._availability

            try:
                result = subprocess.run(
                    [self.executable, "--list-langs"],
                    capture_output=True,
                    text=True,
                    timeout=OCR_STARTUP_CHECK_TIMEOUT_SECONDS,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                self._availability = OcrAvailability(
                    "error",
                    "Tesseract did not respond to its startup check within 3 seconds.",
                )
            except OSError as error:
                detail = error.strerror or type(error).__name__
                self._availability = OcrAvailability(
                    "error",
                    f"Tesseract could not be started: {detail}.",
                )
            else:
                if result.returncode != 0:
                    self._availability = OcrAvailability(
                        "error",
                        f"Tesseract failed its startup check (exit status {result.returncode}).",
                    )
                else:
                    languages = {
                        line.strip()
                        for line in result.stdout.splitlines()
                        if line.strip()
                    }
                    if "eng" not in languages:
                        self._availability = OcrAvailability(
                            "error",
                            "Tesseract is installed, but English language data (eng) is missing.",
                        )
                    else:
                        self._availability = OcrAvailability(
                            "available",
                            f"Local OCR is ready using {self.executable}.",
                        )
            return self._availability

    @property
    def available(self) -> bool:
        return self.check_availability().status == "available"

    @property
    def availability(self) -> OcrAvailability:
        return self.check_availability()

    def extract_text(self, image: Image.Image) -> str:
        availability = self.check_availability()
        if availability.status != "available":
            raise OcrUnavailableError(availability.detail)

        encoded_image = io.BytesIO()
        image.save(encoded_image, format="PNG")
        try:
            with self._process_lock:
                process = subprocess.Popen(
                    [self.executable, "stdin", "stdout", "--psm", "6", "tsv"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
                self._process = process
        except OSError as error:
            detail = error.strerror or type(error).__name__
            with self._availability_lock:
                self._availability = OcrAvailability(
                    "error",
                    f"Tesseract could not be started: {detail}.",
                )
            raise OcrUnavailableError(
                self._availability.detail
            ) from error
        try:
            output, _ = process.communicate(
                input=encoded_image.getvalue(),
                timeout=settings.screen_ocr_timeout_seconds,
            )
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.communicate()
            raise OcrProcessingError("Local OCR timed out; observation can continue.") from error
        except OSError as error:
            process.kill()
            process.communicate()
            raise OcrProcessingError("Local OCR could not process this screenshot.") from error
        finally:
            with self._process_lock:
                if self._process is process:
                    self._process = None

        if process.returncode != 0:
            raise OcrProcessingError("Local OCR could not process this screenshot.")
        return _text_from_tsv(output)

    def cancel(self) -> None:
        with self._process_lock:
            process = self._process
            if process is not None and process.poll() is None:
                process.kill()


def _text_from_tsv(output: bytes) -> str:
    try:
        rows = csv.DictReader(io.StringIO(output.decode("utf-8", errors="replace")), delimiter="\t")
        lines: dict[tuple[str, str, str, str], list[str]] = {}
        for row in rows:
            text = (row.get("text") or "").strip()
            if not text:
                continue
            try:
                confidence = float(row.get("conf") or "-1")
            except ValueError:
                continue
            if confidence < 20:
                continue
            key = tuple(
                row.get(column, "")
                for column in ("page_num", "block_num", "par_num", "line_num")
            )
            lines.setdefault(key, []).append(text)
    except (csv.Error, UnicodeError) as error:
        raise OcrProcessingError("Local OCR returned an invalid result.") from error

    text = "\n".join(" ".join(words) for words in lines.values())
    return text[:8000]


local_ocr_engine = LocalOcrEngine()
