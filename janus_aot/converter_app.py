"""Clean-room Apache-2.0 One-Click Universal Driver Converter Web UI for JANUS-AOT.

Zero external web dependencies: pure Python stdlib ``http.server`` paired with
a self-contained single-file HTML/CSS/JS engineering console.

Usage:
  python3 -m janus_aot.converter_app --host 127.0.0.1 --port 8765
"""
from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import asdict, is_dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
import threading
from typing import Any
from urllib.parse import urlsplit
import webbrowser
import zipfile

MAX_UPLOAD_BYTES: int = 32 * 1024 * 1024  # 32 MiB decoded upload cap
MAX_JSON_BODY_BYTES: int = 46 * 1024 * 1024  # Accommodates 32 MiB base64 + JSON framing
PREVIEW_MAX_LINES: int = 160
STREAM_CHUNK_BYTES: int = 65536

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")
_ALLOWED_OPT_LEVELS = frozenset({"-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"})
_FORBIDDEN_PATH_KEYS = frozenset(
    {"path", "file_path", "source_path", "driver_path", "out_dir", "output_dir", "work_dir"}
)


def _get_converter_module() -> Any:
    """Import ``.universal_converter`` lazily so this module loads standalone."""
    from . import universal_converter  # type: ignore[import-not-found]

    return universal_converter


def _sanitize_filename(name: Any, default: str = "driver.bin") -> str:
    """Reduce a client-provided filename to a safe single-segment ASCII name."""
    if not isinstance(name, str) or not name.strip():
        return default
    raw = name.replace("\\", "/").split("/")[-1].strip()
    raw = raw.lstrip(".")
    cleaned = _SAFE_FILENAME_CHAR_RE.sub("_", raw)
    cleaned = re.sub(r"_+", "_", cleaned).strip("._")
    if not cleaned:
        return default
    return cleaned[:128]


def _json_safe(value: Any) -> Any:
    """Recursively convert dataclasses, Paths, and sets into JSON-serializable values."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _json_safe(value.to_dict())
    if hasattr(value, "__dict__"):
        return _json_safe(vars(value))
    return str(value)


def _receipt_to_dict(receipt: Any) -> dict[str, Any]:
    """Normalize a ConversionReceipt instance or mapping into a JSON-safe dict."""
    if isinstance(receipt, dict):
        return _json_safe(dict(receipt))
    if is_dataclass(receipt) and not isinstance(receipt, type):
        return _json_safe(asdict(receipt))
    if hasattr(receipt, "to_dict") and callable(receipt.to_dict):
        return _json_safe(receipt.to_dict())
    return _json_safe(vars(receipt))


def _zip_directory(source_dir: Path, zip_path: Path) -> Path:
    """Deterministically zip a bundle directory (.dext / .kext) preserving permissions."""
    root = source_dir.resolve()
    base_name = root.name
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        entries = sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix())
        for entry in entries:
            if entry.is_symlink():
                target = entry.resolve()
                if not target.is_relative_to(root):
                    continue
            rel = entry.relative_to(root).as_posix()
            arcname = f"{base_name}/{rel}"
            st = entry.stat()
            if entry.is_dir():
                info = zipfile.ZipInfo(arcname + "/")
                info.external_attr = (st.st_mode & 0xFFFF) << 16
                zf.writestr(info, b"")
            elif entry.is_file():
                info = zipfile.ZipInfo(arcname)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (st.st_mode & 0xFFFF) << 16
                zf.writestr(info, entry.read_bytes())
    return zip_path


def _read_lifted_c_preview(path_str: Any, max_lines: int = PREVIEW_MAX_LINES) -> tuple[str, int, bool]:
    """Read the first ``max_lines`` of a lifted C file if present on disk."""
    if not isinstance(path_str, str) or not path_str:
        return "", 0, False
    c_path = Path(path_str)
    if not c_path.is_file():
        return "", 0, False
    text = c_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    truncated = total > max_lines
    preview = "\n".join(lines[:max_lines])
    return preview, total, truncated


def _extract_hardening_diff_preview(path_str: Any, max_lines: int = 80) -> str:
    """Extract injected `--harden` guard lines in unified `+` diff form for UI display."""
    if not isinstance(path_str, str) or not path_str:
        return ""
    c_path = Path(path_str)
    if not c_path.is_file():
        return ""
    text = c_path.read_text(encoding="utf-8", errors="replace")
    if "JANUS_HARDEN_APPLIED_V1" not in text:
        return ""
    diff_lines: list[str] = [
        "--- unhardened_lifted.c",
        "+++ hardened_lifted.c (--harden)",
    ]
    markers = (
        "JANUS_HARDEN_APPLIED_V1",
        "janus_harden_cfi_targets",
        "janus_harden_check_canary(",
        "janus_harden_cfi_valid(",
        "janus_harden_check_mmio(",
        "janus_harden_step_budget(",
        "g_janus_harden.last_error",
    )
    for idx, line in enumerate(text.splitlines(), 1):
        if any(m in line for m in markers):
            diff_lines.append(f"+ L{idx:04d}: {line.strip()}")
            if len(diff_lines) >= max_lines:
                diff_lines.append("+ ... (truncated)")
                break
    return "\n".join(diff_lines)


def _guess_content_type(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".zip"):
        return "application/zip"
    if lower.endswith(".json"):
        return "application/json; charset=utf-8"
    if lower.endswith((".c", ".h", ".txt", ".log")):
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def render_converter_html() -> str:
    """Return the self-contained single-file JANUS-AOT Driver Converter HTML page."""
    return _CONVERTER_HTML


class _DownloadEntry:
    __slots__ = ("path", "filename", "content_type")

    def __init__(self, path: Path, filename: str, content_type: str) -> None:
        self.path = path
        self.filename = filename
        self.content_type = content_type


class ConverterHTTPServer(ThreadingHTTPServer):
    """Loopback HTTP server for the JANUS-AOT One-Click Universal Driver Converter."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        work_dir: Path,
        owns_work_dir: bool = False,
        converter_module: Any = None,
        quiet: bool = False,
    ) -> None:
        self.work_dir: Path = work_dir.resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._owns_work_dir: bool = owns_work_dir
        self._converter_module: Any = converter_module
        self.quiet: bool = quiet
        self._lock = threading.Lock()
        self._downloads: dict[str, _DownloadEntry] = {}
        super().__init__(server_address, ConverterRequestHandler)

    def get_converter(self) -> Any:
        if self._converter_module is not None:
            return self._converter_module
        return _get_converter_module()

    def create_job_dir(self) -> Path:
        job_dir = self.work_dir / f"job_{secrets.token_hex(8)}"
        job_dir.mkdir(parents=True, exist_ok=True)
        return job_dir

    def register_download(self, file_path: Path, filename: str | None = None) -> tuple[str, str]:
        """Register a file strictly inside ``work_dir`` under a random token."""
        resolved = file_path.resolve()
        if not resolved.is_relative_to(self.work_dir):
            raise ValueError("Download artifact must reside inside server work_dir")
        if not resolved.is_file():
            raise FileNotFoundError(f"Download artifact not found: {resolved.name}")
        safe_name = _sanitize_filename(filename or resolved.name, default="artifact.bin")
        ctype = _guess_content_type(safe_name)
        token = secrets.token_urlsafe(16)
        with self._lock:
            while token in self._downloads:
                token = secrets.token_urlsafe(16)
            self._downloads[token] = _DownloadEntry(resolved, safe_name, ctype)
        return token, safe_name

    def resolve_download(self, token: str) -> _DownloadEntry | None:
        """Strictly look up a registered download token with zero path traversal."""
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            return None
        with self._lock:
            entry = self._downloads.get(token)
        if entry is None:
            return None
        resolved = entry.path.resolve()
        if not resolved.is_relative_to(self.work_dir) or not resolved.is_file():
            return None
        return entry

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            if self._owns_work_dir and self.work_dir.exists():
                shutil.rmtree(self.work_dir, ignore_errors=True)


class ConverterRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving the converter UI and JSON/binary APIs."""

    server: ConverterHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_security_headers(self, *, is_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            self.send_header("Cache-Control", "no-cache")
        else:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(_json_safe(payload), ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(is_html=False)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self._send_security_headers(is_html=True)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (HTTPStatus.BAD_REQUEST, "Missing Content-Length header")
        try:
            length = int(raw_len)
        except ValueError:
            return None, (HTTPStatus.BAD_REQUEST, "Invalid Content-Length header")
        if length < 0:
            return None, (HTTPStatus.BAD_REQUEST, "Negative Content-Length header")
        if length > MAX_JSON_BODY_BYTES:
            return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body exceeds 32 MiB upload limit")
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, (HTTPStatus.BAD_REQUEST, f"Invalid JSON payload: {exc}")
        if not isinstance(parsed, dict):
            return None, (HTTPStatus.BAD_REQUEST, "JSON request body must be an object")
        forbidden = _FORBIDDEN_PATH_KEYS.intersection(parsed.keys())
        if forbidden:
            return None, (
                HTTPStatus.BAD_REQUEST,
                "Filesystem path parameters are not accepted; provide builtin key or base64 upload",
            )
        return parsed, None

    def _resolve_source(
        self,
        payload: dict[str, Any],
        conv: Any,
    ) -> tuple[Any, str, tuple[int, str] | None]:
        """Resolve either a validated builtin driver or bounded uploaded base64 bytes."""
        has_builtin = "builtin" in payload and payload["builtin"] is not None
        has_upload = "data_b64" in payload and payload["data_b64"] is not None
        if has_builtin and has_upload:
            return None, "", (HTTPStatus.BAD_REQUEST, "Specify either 'builtin' or 'data_b64', not both")
        if not has_builtin and not has_upload:
            return None, "", (HTTPStatus.BAD_REQUEST, "Specify either 'builtin' or 'data_b64'")

        if has_builtin:
            key = payload["builtin"]
            if not isinstance(key, str) or not key.strip():
                return None, "", (HTTPStatus.BAD_REQUEST, "Field 'builtin' must be a non-empty string")
            valid_keys = {str(item["key"]) for item in conv.list_builtin_drivers() if "key" in item}
            if key not in valid_keys:
                return None, "", (HTTPStatus.BAD_REQUEST, f"Unknown builtin driver key: {key}")
            loaded = conv.load_builtin_driver(key)
            name = getattr(loaded, "name", None) or key
            return loaded, str(name), None

        data_b64 = payload["data_b64"]
        if not isinstance(data_b64, str) or not data_b64.strip():
            return None, "", (HTTPStatus.BAD_REQUEST, "Field 'data_b64' must be a non-empty base64 string")
        compact = "".join(data_b64.split())
        if (len(compact) * 3) // 4 > MAX_UPLOAD_BYTES + 4:
            return None, "", (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Uploaded driver exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB limit",
            )
        try:
            raw_bytes = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            return None, "", (HTTPStatus.BAD_REQUEST, "Invalid base64 encoding in 'data_b64'")
        if len(raw_bytes) == 0:
            return None, "", (HTTPStatus.BAD_REQUEST, "Uploaded driver payload is empty")
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            return None, "", (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Uploaded driver exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB limit",
            )
        safe_name = _sanitize_filename(payload.get("filename"), default="uploaded_driver.bin")
        return raw_bytes, safe_name, None

    def do_GET(self) -> None:
        raw_path = urlsplit(self.path).path
        if raw_path in ("/", "/index.html"):
            self._send_html(HTTPStatus.OK, render_converter_html())
            return
        if raw_path == "/api/catalog":
            self._handle_catalog()
            return
        if raw_path.startswith("/api/download/"):
            self._handle_download(raw_path)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        raw_path = urlsplit(self.path).path
        if raw_path == "/api/inspect":
            self._handle_inspect()
            return
        if raw_path == "/api/inspect_raw_flash":
            self._handle_inspect_raw_flash()
            return
        if raw_path == "/api/convert":
            self._handle_convert()
            return
        if raw_path == "/api/test_run":
            self._handle_test_run()
            return
        if raw_path == "/api/convert_batch":
            self._handle_convert_batch()
            return
        if raw_path == "/api/proxy_service":
            self._handle_proxy_service()
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _handle_catalog(self) -> None:
        try:
            conv = self.server.get_converter()
            targets = list(conv.list_supported_targets())
            builtins = list(conv.list_builtin_drivers())
            android_versions = list(getattr(conv, "ANDROID_VERSION_IDS", ()))
            self._send_json(
                HTTPStatus.OK,
                {
                    "targets": targets,
                    "builtins": builtins,
                    "android_versions": android_versions,
                    "rosetta_free": True,
                },
            )
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_inspect(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None

        slice_arch = payload.get("slice_arch")
        if slice_arch is not None:
            if not isinstance(slice_arch, str) or not _IDENT_RE.fullmatch(slice_arch):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'slice_arch' identifier"})
                return

        try:
            conv = self.server.get_converter()
            source, name, src_err = self._resolve_source(payload, conv)
            if src_err is not None:
                self._send_json(src_err[0], {"error": src_err[1]})
                return
            if isinstance(source, bytes) and name.lower().endswith(".h"):
                with tempfile.TemporaryDirectory(dir=self.server.work_dir, prefix="inspect_") as tmp:
                    tmp_path = Path(tmp) / name
                    tmp_path.write_bytes(source)
                    info = conv.inspect_driver_source(tmp_path, name=name, slice_arch=slice_arch)
            else:
                info = conv.inspect_driver_source(source, name=name, slice_arch=slice_arch)
            self._send_json(HTTPStatus.OK, info)
        except (ValueError, KeyError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_inspect_raw_flash(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None
        data_b64 = payload.get("data_b64")
        if not isinstance(data_b64, str) or not data_b64.strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'data_b64' is required for raw-flash discovery"})
            return
        hint_arch = payload.get("hint_arch")
        if hint_arch is not None and (not isinstance(hint_arch, str) or not _IDENT_RE.fullmatch(hint_arch)):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'hint_arch' value"})
            return
        hint_base_raw = payload.get("hint_base")
        hint_base: int | None = None
        if hint_base_raw is not None and hint_base_raw != "":
            try:
                hint_base = int(str(hint_base_raw), 0)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'hint_base' integer"})
                return
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid base64 payload"})
            return
        if len(raw) > MAX_UPLOAD_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Upload exceeds 32 MiB limit"})
            return
        try:
            from .universal_hardening_and_raw_flash import discover_raw_flash
            disc = discover_raw_flash(raw, hint_arch=hint_arch, hint_base=hint_base)
            self._send_json(HTTPStatus.OK, _json_safe(disc))
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_convert(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None

        target = payload.get("target")
        if not isinstance(target, str) or not target.strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'target' is required"})
            return

        framework = payload.get("framework", "auto")
        if not isinstance(framework, str) or not _IDENT_RE.fullmatch(framework):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'framework' value"})
            return

        strict = payload.get("strict", True)
        if not isinstance(strict, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'strict' must be a boolean"})
            return

        harden = payload.get("harden", False)
        if not isinstance(harden, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'harden' must be a boolean"})
            return

        opt_level = payload.get("opt_level", "-O2")
        if not isinstance(opt_level, str) or opt_level not in _ALLOWED_OPT_LEVELS:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'opt_level' value"})
            return

        android_version = payload.get("android_version")
        if android_version is not None:
            if not isinstance(android_version, str) or not re.fullmatch(r"[0-9A-Za-z._-]{1,16}", android_version):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'android_version' value"})
                return

        try:
            conv = self.server.get_converter()
            valid_targets = {str(t["id"]) for t in conv.list_supported_targets() if "id" in t}
            if target not in valid_targets:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported target: {target}"})
                return

            source, name, src_err = self._resolve_source(payload, conv)
            if src_err is not None:
                self._send_json(src_err[0], {"error": src_err[1]})
                return

            job_dir = self.server.create_job_dir()
            convert_source = source
            if isinstance(source, bytes) and name.lower().endswith(".h"):
                in_path = job_dir / f"input_{name}"
                in_path.write_bytes(source)
                convert_source = in_path
            receipt = conv.convert_driver(
                convert_source,
                target=target,
                framework=framework,
                out_dir=job_dir,
                name=name,
                strict=strict,
                opt_level=opt_level,
                android_version=android_version,
                harden=harden,
            )
            receipt_dict = _receipt_to_dict(receipt)

            lifted_preview, lifted_total, lifted_truncated = _read_lifted_c_preview(
                receipt_dict.get("lifted_c_path"),
                max_lines=PREVIEW_MAX_LINES,
            )

            download_url: str | None = None
            download_filename: str | None = None
            output_is_zipped_bundle = False

            artifact_candidate: Path | None = None
            raw_bundle = receipt_dict.get("bundle_path")
            raw_output = receipt_dict.get("output_path")
            if isinstance(raw_bundle, str) and raw_bundle and Path(raw_bundle).exists():
                artifact_candidate = Path(raw_bundle)
            elif isinstance(raw_output, str) and raw_output and Path(raw_output).exists():
                artifact_candidate = Path(raw_output)

            if artifact_candidate is not None:
                if artifact_candidate.is_dir():
                    zip_name = _sanitize_filename(f"{artifact_candidate.name}.zip", default="bundle.zip")
                    zip_dest = job_dir / zip_name
                    _zip_directory(artifact_candidate, zip_dest)
                    token, download_filename = self.server.register_download(zip_dest, filename=zip_name)
                    download_url = f"/api/download/{token}"
                    output_is_zipped_bundle = True
                elif artifact_candidate.is_file():
                    token, download_filename = self.server.register_download(artifact_candidate)
                    download_url = f"/api/download/{token}"

            receipt_file: Path | None = None
            raw_receipt_path = receipt_dict.get("receipt_path")
            if isinstance(raw_receipt_path, str) and raw_receipt_path and Path(raw_receipt_path).is_file():
                cand = Path(raw_receipt_path).resolve()
                if cand.is_relative_to(self.server.work_dir):
                    receipt_file = cand
            if receipt_file is None:
                stem = _sanitize_filename(
                    f"{receipt_dict.get('source_name') or name}_{target}_receipt.json",
                    default="receipt.json",
                )
                if not stem.endswith(".json"):
                    stem = f"{stem}.json"
                receipt_file = job_dir / stem
                receipt_file.write_text(
                    json.dumps(receipt_dict, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            receipt_token, receipt_filename = self.server.register_download(receipt_file)
            receipt_download_url = f"/api/download/{receipt_token}"

            # Generate target-ready install package (.zip: DKMS / INF / FreeBSD Makefile / WASM runner)
            install_pkg_url: str | None = None
            install_pkg_filename: str | None = None
            install_pkg_kind: str | None = None
            lifted_c_file = receipt_dict.get("lifted_c_path")
            if isinstance(lifted_c_file, str) and lifted_c_file and Path(lifted_c_file).is_file():
                try:
                    from .lift_x86 import LiftResult
                    from .wasm_and_packaging import generate_install_package

                    c_text = Path(lifted_c_file).read_text(encoding="utf-8", errors="replace")
                    pfx_guess = Path(lifted_c_file).stem.removesuffix("_lifted") or "janus_drv"
                    mini_lift = LiftResult(
                        c_source=c_text,
                        prefix=pfx_guess,
                        driver_name=str(receipt_dict.get("source_name") or name),
                        input_sha256=str(receipt_dict.get("source_sha256") or ""),
                        arch=str(receipt_dict.get("source_arch") or "x86_32"),
                        entry_va=0,
                        block_count=int(receipt_dict.get("blocks_lifted") or 0),
                        insn_count=int(receipt_dict.get("insns_lifted") or 0),
                        discovered_vas=[],
                        import_names=[],
                        vmm_services=[],
                        unsupported=[],
                    )
                    pkg_audit = generate_install_package(
                        mini_lift,
                        target=target,
                        framework=str(receipt_dict.get("framework") or framework),
                        artifact_path=artifact_candidate if (artifact_candidate and artifact_candidate.is_file()) else None,
                        out_dir=job_dir / "install_pkg",
                        receipt_dict=receipt_dict,
                    )
                    if pkg_audit.valid and Path(pkg_audit.zip_path).is_file():
                        pkg_tok, install_pkg_filename = self.server.register_download(Path(pkg_audit.zip_path))
                        install_pkg_url = f"/api/download/{pkg_tok}"
                        install_pkg_kind = pkg_audit.package_kind
                except Exception:
                    pass

            response_payload = dict(receipt_dict)
            harden_diff_preview = (
                _extract_hardening_diff_preview(receipt_dict.get("lifted_c_path"))
                if receipt_dict.get("hardened")
                else ""
            )
            response_payload.update(
                {
                    "lifted_c_preview": lifted_preview,
                    "lifted_c_total_lines": lifted_total,
                    "lifted_c_truncated": lifted_truncated,
                    "hardening_diff_preview": harden_diff_preview,
                    "download_url": download_url,
                    "download_filename": download_filename,
                    "receipt_download_url": receipt_download_url,
                    "receipt_filename": receipt_filename,
                    "output_is_zipped_bundle": output_is_zipped_bundle,
                    "install_package_url": install_pkg_url,
                    "install_package_filename": install_pkg_filename,
                    "install_package_kind": install_pkg_kind,
                }
            )
            self._send_json(HTTPStatus.OK, response_payload)
        except (ValueError, KeyError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_test_run(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None
        strict = payload.get("strict", True)
        if not isinstance(strict, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'strict' must be a boolean"})
            return

        harden = payload.get("harden", False)
        if not isinstance(harden, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'harden' must be a boolean"})
            return
        try:
            conv = self.server.get_converter()
            source, name, src_err = self._resolve_source(payload, conv)
            if src_err is not None:
                self._send_json(src_err[0], {"error": src_err[1]})
                return
            job_dir = self.server.create_job_dir()
            if isinstance(source, bytes) and name.lower().endswith(".h"):
                in_path = job_dir / f"input_{name}"
                in_path.write_bytes(source)
                drv = conv._resolve_source_driver(in_path, name=name)
            else:
                drv = conv._resolve_source_driver(source, name=name)
            try:
                lifted = conv.lift_any_driver(drv, strict=strict)
            except Exception:
                if strict and drv.fmt == "LE":
                    lifted = conv.lift_any_driver(drv, strict=False)
                else:
                    raise
            if harden and lifted.arch != "plc_iec61131":
                from .universal_hardening_and_raw_flash import harden_lifted_c
                lifted = harden_lifted_c(lifted).lift
            from .wasm_and_packaging import run_live_driver_sandbox

            res = run_live_driver_sandbox(lifted, out_dir=job_dir / "sandbox")
            res["source_name"] = drv.name
            res["source_format"] = drv.fmt
            res["source_arch"] = drv.arch
            res["blocks_lifted"] = lifted.block_count
            res["insns_lifted"] = lifted.insn_count
            self._send_json(HTTPStatus.OK, res)
        except (ValueError, KeyError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_convert_batch(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None

        targets = payload.get("targets")
        if not isinstance(targets, list) or not (1 <= len(targets) <= 16):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'targets' must be a list of 1 to 16 target IDs"})
            return
        framework = payload.get("framework", "auto")
        if not isinstance(framework, str) or not _IDENT_RE.fullmatch(framework):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 'framework' value"})
            return
        strict = payload.get("strict", True)
        if not isinstance(strict, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'strict' must be a boolean"})
            return

        harden = payload.get("harden", False)
        if not isinstance(harden, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'harden' must be a boolean"})
            return

        try:
            conv = self.server.get_converter()
            valid_targets = {str(t["id"]) for t in conv.list_supported_targets() if "id" in t}
            dedup_targets: list[str] = []
            for t in targets:
                if not isinstance(t, str) or t not in valid_targets:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported target in batch: {t!r}"})
                    return
                if t not in dedup_targets:
                    dedup_targets.append(t)

            source, name, src_err = self._resolve_source(payload, conv)
            if src_err is not None:
                self._send_json(src_err[0], {"error": src_err[1]})
                return

            job_dir = self.server.create_job_dir()
            convert_source = source
            if isinstance(source, bytes) and name.lower().endswith(".h"):
                in_path = job_dir / f"input_{name}"
                in_path.write_bytes(source)
                convert_source = in_path

            bundle_root = job_dir / _sanitize_filename(f"{name}_batch_export", default="janus_batch")
            bundle_root.mkdir(parents=True, exist_ok=True)
            results: list[dict[str, Any]] = []
            all_valid = True
            for tgt in dedup_targets:
                tgt_dir = bundle_root / tgt
                rec = conv.convert_driver(
                    convert_source,
                    target=tgt,
                    framework=framework,
                    out_dir=tgt_dir,
                    name=name,
                    strict=strict,
                    harden=harden,
                )
                rd = _receipt_to_dict(rec)
                if not rd.get("valid"):
                    all_valid = False
                results.append(
                    {
                        "target": tgt,
                        "valid": bool(rd.get("valid")),
                        "wx_clean": bool(rd.get("wx_clean")),
                        "output_size_bytes": int(rd.get("output_size_bytes") or 0),
                        "output_sha256": str(rd.get("output_sha256") or ""),
                        "errors": list(rd.get("errors") or []),
                    }
                )
            manifest = {
                "source_name": name,
                "targets_requested": dedup_targets,
                "all_valid": all_valid,
                "rosetta_free": True,
                "results": results,
            }
            (bundle_root / "batch_manifest.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            zip_name = _sanitize_filename(f"{name}_batch_{len(dedup_targets)}targets.zip", default="batch.zip")
            zip_dest = job_dir / zip_name
            _zip_directory(bundle_root, zip_dest)
            tok, dl_name = self.server.register_download(zip_dest, filename=zip_name)
            self._send_json(
                HTTPStatus.OK,
                {
                    **manifest,
                    "download_url": f"/api/download/{tok}",
                    "download_filename": dl_name,
                    "zip_size_bytes": zip_dest.stat().st_size,
                },
            )
        except (ValueError, KeyError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_proxy_service(self) -> None:
        payload, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        assert payload is not None
        proto = str(payload.get("protocol", "scada_modbus")).strip()
        target_os = str(payload.get("os", "macos")).strip().lower()
        listen_addr = str(payload.get("listen", "127.0.0.1:9443")).strip() or "127.0.0.1:9443"
        upstream_addr = str(payload.get("upstream", "127.0.0.1:9444")).strip() or "127.0.0.1:9444"
        try:
            from .stock_linux_ko_and_io_bridges import (
                generate_launchd_plist,
                generate_systemd_unit,
            )

            if target_os in ("macos", "launchd", "darwin"):
                unit_text = generate_launchd_plist(
                    protocol=proto,
                    listen_addr=listen_addr,
                    upstream_addr=upstream_addr,
                )
                fname = f"org.janus-aot.proxy.{proto.replace('_', '-')}.plist"
                service_kind = "launchd"
            elif target_os in ("linux", "systemd"):
                unit_text = generate_systemd_unit(
                    protocol=proto,
                    listen_addr=listen_addr,
                    upstream_addr=upstream_addr,
                )
                fname = f"janus-aot-proxy-{proto.replace('_', '-')}.service"
                service_kind = "systemd"
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported OS {target_os!r}; choose 'macos' or 'linux'"})
                return
            job_dir = self.server.create_job_dir()
            out_path = job_dir / fname
            out_path.write_text(unit_text, encoding="utf-8")
            tok, safe_name = self.server.register_download(out_path, filename=fname)
            self._send_json(
                HTTPStatus.OK,
                {
                    "protocol": proto,
                    "os": target_os,
                    "service_kind": service_kind,
                    "filename": safe_name,
                    "content": unit_text,
                    "download_url": f"/api/download/{tok}",
                },
            )
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def _handle_download(self, raw_path: str) -> None:
        prefix = "/api/download/"
        token = raw_path[len(prefix) :]
        # Reject any raw percent-encoding, slashes, or traversal sequences before lookup.
        if "%" in raw_path or ".." in raw_path or "/" in token or "\\" in token:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Invalid download token"})
            return
        entry = self.server.resolve_download(token)
        if entry is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Download token not found"})
            return

        size = entry.path.stat().st_size
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(is_html=False)
        self.send_header("Content-Type", entry.content_type)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", f'attachment; filename="{entry.filename}"')
        self.end_headers()
        with entry.path.open("rb") as fh:
            while True:
                chunk = fh.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                self.wfile.write(chunk)


def create_converter_server(
    host: str = "127.0.0.1",
    port: int = 0,
    work_dir: str | Path | None = None,
    *,
    converter_module: Any = None,
    quiet: bool | None = None,
) -> ConverterHTTPServer:
    """Create and bind a ``ConverterHTTPServer`` (defaults to loopback ``127.0.0.1``)."""
    owns_work_dir = work_dir is None
    if work_dir is None:
        resolved_dir = Path(tempfile.mkdtemp(prefix="janus_converter_"))
    else:
        resolved_dir = Path(work_dir)
        resolved_dir.mkdir(parents=True, exist_ok=True)
    effective_quiet = (port == 0) if quiet is None else quiet
    return ConverterHTTPServer(
        (host, port),
        work_dir=resolved_dir,
        owns_work_dir=owns_work_dir,
        converter_module=converter_module,
        quiet=effective_quiet,
    )


def serve_converter_ui(
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
    work_dir: str | Path | None = None,
) -> None:
    """Run the JANUS-AOT Driver Converter Web UI until interrupted."""
    server = create_converter_server(host=host, port=port, work_dir=work_dir, quiet=False)
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}/"
    print(f"JANUS-AOT Universal Driver Converter listening on {url}", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="JANUS-AOT Universal Driver Converter Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="TCP port (default: 8765)")
    parser.add_argument("--work-dir", default=None, help="Directory for per-job build artifacts")
    parser.add_argument(
        "--open-browser",
        action="store_true",
        default=False,
        help="Open the UI in the default browser after startup",
    )
    args = parser.parse_args(argv)
    serve_converter_ui(
        host=args.host,
        port=args.port,
        open_browser=args.open_browser,
        work_dir=args.work_dir,
    )
    return 0


_CONVERTER_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>JANUS-AOT // Universal Driver Converter</title>
  <style>
    :root {
      --bg: #0b0f14;
      --surface: #111720;
      --surface-2: #161f2b;
      --surface-3: #1c2736;
      --border: #243244;
      --border-strong: #354962;
      --ink: #e6edf5;
      --ink-muted: #93a4b8;
      --ink-dim: #66788e;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.12);
      --accent-border: rgba(56, 189, 248, 0.45);
      --ok: #34d399;
      --ok-soft: rgba(52, 211, 153, 0.12);
      --ok-border: rgba(52, 211, 153, 0.42);
      --warn: #fbbf24;
      --warn-soft: rgba(251, 191, 36, 0.12);
      --warn-border: rgba(251, 191, 36, 0.42);
      --err: #f87171;
      --err-soft: rgba(248, 113, 113, 0.12);
      --err-border: rgba(248, 113, 113, 0.45);
      --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --radius: 8px;
    }

    * { box-sizing: border-box; }

    ::selection {
      background: rgba(56, 189, 248, 0.28);
      color: var(--ink);
    }

    :focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.45;
      caret-color: var(--accent);
      scrollbar-color: var(--border-strong) var(--surface);
      scrollbar-width: thin;
      -webkit-font-smoothing: antialiased;
    }

    ::-webkit-scrollbar {
      width: 8px;
      height: 8px;
    }

    ::-webkit-scrollbar-track {
      background: var(--surface);
    }

    ::-webkit-scrollbar-thumb {
      background: var(--border-strong);
      border-radius: 4px;
    }

    .kv-val,
    .pill {
      font-variant-numeric: tabular-nums;
    }

    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 12px 20px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 20;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }

    .brand-mark {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: linear-gradient(135deg, #16324f, #0c1f33);
      border: 1px solid var(--accent-border);
      display: grid;
      place-items: center;
      color: var(--accent);
      font-family: var(--mono);
      font-weight: 700;
      font-size: 12px;
      letter-spacing: 0.04em;
      flex-shrink: 0;
    }

    .brand-title {
      font-family: var(--mono);
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: var(--ink);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .brand-sep {
      color: var(--ink-dim);
      margin: 0 6px;
    }

    .topbar-meta {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.03em;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--ink-muted);
    }

    .pill.ok {
      border-color: var(--ok-border);
      background: var(--ok-soft);
      color: var(--ok);
    }

    .pill.warn {
      border-color: var(--warn-border);
      background: var(--warn-soft);
      color: var(--warn);
    }

    .pill.err {
      border-color: var(--err-border);
      background: var(--err-soft);
      color: var(--err);
    }

    .pill.accent {
      border-color: var(--accent-border);
      background: var(--accent-soft);
      color: var(--accent);
    }

    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: currentColor;
    }

    .studio {
      max-width: 1480px;
      margin: 0 auto;
      padding: 18px 20px 32px;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1.05fr);
      gap: 18px;
      align-items: start;
    }

    @media (max-width: 980px) {
      .studio {
        grid-template-columns: minmax(0, 1fr);
      }
    }

    .col {
      display: flex;
      flex-direction: column;
      gap: 16px;
      min-width: 0;
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow: hidden;
    }

    .panel-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 11px 15px;
      background: var(--surface-2);
      border-bottom: 1px solid var(--border);
    }

    .panel-title {
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink);
    }

    .panel-body {
      padding: 15px;
    }

    .dropzone {
      border: 1px dashed var(--border-strong);
      border-radius: 7px;
      padding: 16px;
      background: rgba(22, 31, 43, 0.55);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      cursor: pointer;
      transition: border-color 120ms ease, background-color 120ms ease;
    }

    .dropzone:hover,
    .dropzone.dragover {
      border-color: var(--accent);
      background: var(--accent-soft);
    }

    .dropzone-main {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }

    .dropzone-icon {
      width: 34px;
      height: 34px;
      border-radius: 6px;
      background: var(--surface-3);
      border: 1px solid var(--border);
      display: grid;
      place-items: center;
      color: var(--accent);
      flex-shrink: 0;
    }

    .dropzone-text {
      min-width: 0;
    }

    .dropzone-label {
      font-weight: 600;
      color: var(--ink);
      font-size: 13px;
    }

    .dropzone-exts {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--ink-dim);
      margin-top: 2px;
      word-break: break-word;
    }

    .btn-ghost {
      background: var(--surface-3);
      color: var(--ink);
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 6px 11px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .btn-ghost:hover {
      border-color: var(--accent);
      color: var(--accent);
    }

    .btn-ghost:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }

    .filter-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin: 14px 0 10px;
    }

    .filter-input {
      width: 100%;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 7px 10px;
      color: var(--ink);
      font-family: var(--mono);
      font-size: 12px;
      outline: none;
    }

    .filter-input:focus {
      border-color: var(--accent);
    }

    .builtin-groups {
      display: flex;
      flex-direction: column;
      gap: 12px;
      max-height: 410px;
      overflow-y: auto;
      padding-right: 4px;
    }

    .group-label {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--ink-muted);
      margin: 0 0 6px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .driver-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 7px;
    }

    .driver-card,
    .target-card {
      text-align: left;
      width: 100%;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      cursor: pointer;
      color: var(--ink);
      display: flex;
      flex-direction: column;
      gap: 4px;
      transition: border-color 100ms ease, background-color 100ms ease;
    }

    .driver-card:hover,
    .target-card:hover {
      border-color: var(--border-strong);
      background: var(--surface-3);
    }

    .driver-card.selected,
    .target-card.selected {
      border-color: var(--accent);
      background: var(--accent-soft);
    }

    .card-name {
      font-size: 12.5px;
      font-weight: 600;
      color: var(--ink);
      line-height: 1.25;
    }

    .card-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--ink-muted);
    }

    .tag {
      background: rgba(11, 15, 20, 0.65);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 1px 5px;
      color: var(--ink-muted);
    }

    .driver-card.selected .tag,
    .target-card.selected .tag {
      border-color: var(--accent-border);
      color: var(--ink);
    }

    .kv-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 8px;
    }

    @media (max-width: 640px) {
      .kv-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    .kv {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      min-width: 0;
    }

    .kv-wide {
      grid-column: 1 / -1;
    }

    .kv-label {
      font-family: var(--mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--ink-dim);
      margin-bottom: 3px;
    }

    .kv-val {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--ink);
      word-break: break-all;
    }

    .seg-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .seg-btn {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 10px;
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      color: var(--ink-muted);
      cursor: pointer;
    }

    .seg-btn:hover {
      border-color: var(--border-strong);
      color: var(--ink);
    }

    .seg-btn.active {
      border-color: var(--accent);
      background: var(--accent-soft);
      color: var(--accent);
    }

    .target-groups {
      display: flex;
      flex-direction: column;
      gap: 12px;
      margin-top: 12px;
      max-height: 330px;
      overflow-y: auto;
      padding-right: 4px;
    }

    .target-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
      gap: 7px;
    }

    .target-note {
      margin-top: 10px;
      padding: 8px 10px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-left: 3px solid var(--accent);
      border-radius: 5px;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--ink-muted);
    }

    .controls-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
    }

    .control-block {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .control-label {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--ink-muted);
    }

    .check-label {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      font-family: var(--mono);
      font-size: 12px;
      color: var(--ink-muted);
      cursor: pointer;
      user-select: none;
    }

    .action-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
    }

    .btn-primary {
      background: linear-gradient(180deg, #38bdf8, #0ea5e9);
      color: #06131f;
      border: 1px solid #7dd3fc;
      border-radius: 7px;
      padding: 10px 20px;
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.03em;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      transition: filter 100ms ease, transform 80ms ease;
    }

    .btn-primary:hover:not(:disabled) {
      filter: brightness(1.08);
    }

    .btn-primary:active:not(:disabled) {
      transform: translateY(1px);
    }

    .btn-primary:disabled {
      opacity: 0.45;
      cursor: not-allowed;
      filter: grayscale(0.4);
    }

    .status-line {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--ink-muted);
      flex: 1;
      min-width: 180px;
    }

    .status-line.ok { color: var(--ok); }
    .status-line.err { color: var(--err); }
    .status-line.busy { color: var(--accent); }

    .badge-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }

    .evidence-box {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid var(--warn-border);
      background: var(--warn-soft);
      color: #fde68a;
      font-size: 12.5px;
      line-height: 1.45;
    }

    .evidence-title {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--warn);
      margin-bottom: 4px;
    }

    .error-box {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid var(--err-border);
      background: var(--err-soft);
      color: #fecaca;
      font-family: var(--mono);
      font-size: 12px;
    }

    .download-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 14px;
    }

    .btn-download {
      background: var(--ok-soft);
      color: var(--ok);
      border: 1px solid var(--ok-border);
      border-radius: 6px;
      padding: 8px 14px;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 7px;
    }

    .btn-download:hover {
      background: rgba(52, 211, 153, 0.2);
    }

    details.c-preview {
      margin-top: 14px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--bg);
      overflow: hidden;
    }

    details.c-preview summary {
      padding: 9px 12px;
      cursor: pointer;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 600;
      color: var(--ink);
      background: var(--surface-2);
      display: flex;
      align-items: center;
      justify-content: space-between;
      list-style: none;
    }

    details.c-preview summary::-webkit-details-marker {
      display: none;
    }

    .code-wrap {
      margin: 0;
      padding: 12px;
      max-height: 420px;
      overflow: auto;
      font-family: var(--mono);
      font-size: 11.5px;
      line-height: 1.5;
      color: #c9d7e6;
      white-space: pre;
      tab-size: 4;
    }

    .hidden {
      display: none !important;
    }

    .empty-note {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--ink-dim);
      padding: 6px 0;
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <div class="brand-mark">JA</div>
      <div class="brand-title">JANUS-AOT<span class="brand-sep">//</span>Universal Driver Converter</div>
    </div>
    <div class="topbar-meta">
      <span id="rosetta-pill" class="pill ok"><span class="dot"></span>ROSETTA-FREE</span>
      <span id="catalog-pill" class="pill">LOADING CATALOG...</span>
    </div>
  </header>

  <main class="studio">
    <section class="col">
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Source Driver</div>
          <button id="clear-upload-btn" type="button" class="btn-ghost hidden">Clear Upload</button>
        </div>
        <div class="panel-body">
          <input
            id="file-input"
            type="file"
            class="hidden"
            accept=".sys,.drv,.vxd,.pdr,.ko,.so,.o,.pef,.bin,.rom,.prg,.ecoff,.aout,.com,.device,.xcoff,.add,.wasm,.h,.dylib,.kext,.dext,.gb,.tap,.ffa,.prc,.nlm,.vst,.vst3,.clap,.component,.dll,.exe,.out,.ldd,.som,.sav,.tsk,.goff,.cld,.mod,.elf,.1750a,.hcd,.sfi,.fw,.appex,.il,.itb,.efi,.avr,.pic18,.hex,.srec,.s19,.s28,.s37"
          >
          <div id="dropzone" class="dropzone" role="button" tabindex="0" aria-label="Drop driver binary or click to browse">
            <div class="dropzone-main">
              <div class="dropzone-icon" aria-hidden="true">
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                  <path d="M8 2v8M4.5 5.5L8 2l3.5 3.5M2.5 11.5v1.5a1 1 0 001 1h9a1 1 0 001-1v-1.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
              </div>
              <div class="dropzone-text">
                <div id="dropzone-label" class="dropzone-label">Drop driver binary or click to select</div>
                <div id="dropzone-sub" class="dropzone-exts">.sys .drv .dll .ko .so .gb .rom .tap .ffa .prc .nlm .vst .vst3 .clap .exe .out .som .sav .tsk .goff .cld .mod .hcd .sfi .fw .aout .com .h Mach-O (max 32 MiB)</div>
              </div>
            </div>
            <span class="btn-ghost">Browse</span>
          </div>

          <div class="filter-row">
            <input id="builtin-filter" class="filter-input" type="search" placeholder="Filter built-in drivers by OS, era, arch, or format...">
          </div>

          <div id="builtin-groups" class="builtin-groups">
            <div class="empty-note">Loading built-in drivers...</div>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Source Inspection</div>
          <span id="inspect-status" class="pill">IDLE</span>
        </div>
        <div class="panel-body">
          <div id="inspect-empty" class="empty-note">Select a built-in driver or drop a binary to inspect format, ISA, entry VA, and symbols.</div>
          <div id="inspect-grid" class="kv-grid hidden">
            <div class="kv">
              <div class="kv-label">Format</div>
              <div id="insp-fmt" class="kv-val"></div>
            </div>
            <div class="kv">
              <div class="kv-label">Source ISA</div>
              <div id="insp-arch" class="kv-val"></div>
            </div>
            <div class="kv">
              <div class="kv-label">Entry VA</div>
              <div id="insp-entry" class="kv-val"></div>
            </div>
            <div class="kv">
              <div class="kv-label">Device Class</div>
              <div id="insp-fw" class="kv-val"></div>
            </div>
            <div class="kv">
              <div class="kv-label">Imports / Exports</div>
              <div id="insp-syms" class="kv-val"></div>
            </div>
            <div class="kv">
              <div class="kv-label">Sections / Size</div>
              <div id="insp-size" class="kv-val"></div>
            </div>
            <div class="kv kv-wide">
              <div class="kv-label">Source SHA-256</div>
              <div id="insp-sha" class="kv-val"></div>
            </div>
          </div>
          <div id="inspect-error" class="error-box hidden"></div>
          <div style="margin-top: 10px; display: flex; gap: 8px; align-items: center;">
            <button id="raw-flash-btn" type="button" class="btn-ghost" disabled>Raw-Flash Auto-Discover (.hex/.srec/.bin)</button>
          </div>
          <div id="raw-flash-area" class="hidden" style="margin-top: 10px;">
            <div class="kv-grid">
              <div class="kv">
                <div class="kv-label">Flash Container / Arch</div>
                <div id="rf-arch" class="kv-val"></div>
              </div>
              <div class="kv">
                <div class="kv-label">Base / Entry / Confidence</div>
                <div id="rf-meta" class="kv-val"></div>
              </div>
              <div class="kv kv-wide">
                <div class="kv-label">Discovery Evidence</div>
                <div id="rf-evidence" class="kv-val"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="col">
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Target &amp; Framework</div>
          <div id="family-tabs" class="seg-bar" role="tablist" aria-label="Target OS family">
            <button type="button" class="seg-btn active" data-family="all">All</button>
            <button type="button" class="seg-btn" data-family="windows">Windows</button>
            <button type="button" class="seg-btn" data-family="macos">macOS</button>
            <button type="button" class="seg-btn" data-family="linux">Linux</button>
            <button type="button" class="seg-btn" data-family="android">Android</button>
            <button type="button" class="seg-btn" data-family="audio">Audio VST</button>
            <button type="button" class="seg-btn" data-family="embedded">RTOS / Emb</button>
            <button type="button" class="seg-btn" data-family="unix">Unix / Retro</button>
          </div>
        </div>
        <div class="panel-body">
          <div id="target-groups" class="target-groups">
            <div class="empty-note">Loading target catalog...</div>
          </div>
          <div id="target-note" class="target-note hidden"></div>

          <div class="controls-row">
            <div class="control-block">
              <span class="control-label">Framework Shim</span>
              <div id="framework-bar" class="seg-bar" role="radiogroup" aria-label="Target driver framework">
                <button type="button" class="seg-btn active" data-fw="auto">Auto</button>
                <button type="button" class="seg-btn" data-fw="network">Network</button>
                <button type="button" class="seg-btn" data-fw="scsi">SCSI / Storage</button>
                <button type="button" class="seg-btn" data-fw="video">Video</button>
                <button type="button" class="seg-btn" data-fw="pci">PCI</button>
                <button type="button" class="seg-btn" data-fw="freestanding">Freestanding</button>
              </div>
            </div>
            <label class="check-label">
              <input id="strict-toggle" type="checkbox" checked>
              Strict lifting
            </label>
            <label class="check-label">
              <input id="harden-toggle" type="checkbox">
              Auto-Harden (--harden)
            </label>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Convert &amp; Output</div>
          <span id="convert-badge" class="pill">READY</span>
        </div>
        <div class="panel-body">
          <div class="action-bar">
            <button id="convert-btn" type="button" class="btn-primary" disabled>Convert Driver</button>
            <button id="test-run-btn" type="button" class="btn-ghost" disabled>Test Run Live (WASM)</button>
            <button id="batch-modern-btn" type="button" class="btn-ghost" disabled>Batch: Modern 4-OS (.zip)</button>
            <div id="status-line" class="status-line">Select a source driver and target architecture.</div>
          </div>

          <div id="convert-error" class="error-box hidden"></div>

          <div id="sandbox-area" class="hidden" style="margin-top: 14px;">
            <div id="sandbox-badges" class="badge-strip"></div>
            <div class="kv-grid">
              <div class="kv">
                <div class="kv-label">Sandbox Engine</div>
                <div id="sb-engine" class="kv-val"></div>
              </div>
              <div class="kv">
                <div class="kv-label">Guest Ret / I/O Ops</div>
                <div id="sb-io" class="kv-val"></div>
              </div>
              <div class="kv kv-wide">
                <div class="kv-label">Captured Frame / Sentinel</div>
                <div id="sb-frame" class="kv-val"></div>
              </div>
            </div>
            <details id="sbs-details" class="c-preview hidden">
              <summary>
                <span id="sbs-title">Side-by-Side Original Disassembly vs Lifted C</span>
                <span class="pill">EXPAND / COLLAPSE</span>
              </summary>
              <pre class="code-wrap"><code id="sbs-code"></code></pre>
            </details>
          </div>

          <div id="results-area" class="hidden" style="margin-top: 14px;">
            <div id="result-badges" class="badge-strip"></div>

            <div class="kv-grid">
              <div class="kv">
                <div class="kv-label">Pipeline</div>
                <div id="res-pipeline" class="kv-val"></div>
              </div>
              <div class="kv">
                <div class="kv-label">Lifted IR</div>
                <div id="res-lifted" class="kv-val"></div>
              </div>
              <div class="kv">
                <div class="kv-label">Output Size</div>
                <div id="res-size" class="kv-val"></div>
              </div>
              <div class="kv kv-wide">
                <div class="kv-label">Source -> Target SHA-256</div>
                <div id="res-hashes" class="kv-val"></div>
              </div>
            </div>

            <div id="res-evidence" class="evidence-box hidden">
              <div class="evidence-title">Signing &amp; Entitlement Note</div>
              <div id="res-evidence-text"></div>
            </div>

            <div id="res-errors" class="error-box hidden"></div>

            <div class="download-row">
              <a id="download-output-btn" class="btn-download hidden" href="#" download>Download Output</a>
              <a id="download-install-btn" class="btn-download hidden" href="#" download>Download Install Package</a>
              <a id="download-receipt-btn" class="btn-ghost hidden" href="#" download>Download Receipt JSON</a>
            </div>

            <details id="harden-diff-details" class="c-preview hidden">
              <summary>
                <span id="harden-diff-title">--harden Injected Guard Diff</span>
                <span class="pill">EXPAND / COLLAPSE</span>
              </summary>
              <pre class="code-wrap"><code id="harden-diff-code"></code></pre>
            </details>

            <details id="c-preview-details" class="c-preview hidden">
              <summary>
                <span id="c-preview-title">Lifted C Preview</span>
                <span class="pill">EXPAND / COLLAPSE</span>
              </summary>
              <pre class="code-wrap"><code id="c-preview-code"></code></pre>
            </details>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Host Interposer &amp; Service Export</div>
          <span id="proxy-svc-badge" class="pill accent">5 PROTOCOLS</span>
        </div>
        <div class="panel-body">
          <div class="controls-row" style="margin-top: 0;">
            <label class="control-block" style="flex: 1;">
              <span class="control-label">Protocol Filter</span>
              <select id="proxy-proto-select" class="filter-input">
                <option value="scada_modbus">SCADA / Modbus (TCP/PTY)</option>
                <option value="bt_hci">Bluetooth HCI / KNOB / BlueFrag</option>
                <option value="dicom_hl7_medical">Medical DICOM / HL7</option>
                <option value="usb_hid">USB HID / USB-IP BadUSB</option>
                <option value="printer_ps_pcl">Printer PostScript / PCL</option>
              </select>
            </label>
            <label class="control-block" style="flex: 1;">
              <span class="control-label">Service Target</span>
              <select id="proxy-os-select" class="filter-input">
                <option value="macos">macOS launchd (.plist)</option>
                <option value="linux">Linux systemd (.service)</option>
              </select>
            </label>
          </div>
          <div class="action-bar" style="margin-top: 10px;">
            <button id="proxy-svc-btn" type="button" class="btn-ghost">Generate Hardened Service</button>
            <a id="proxy-svc-download" class="btn-download hidden" href="#" download>Download Service Unit</a>
          </div>
          <details id="proxy-svc-details" class="c-preview hidden" style="margin-top: 10px;">
            <summary>
              <span id="proxy-svc-title">Service Definition</span>
              <span class="pill">EXPAND / COLLAPSE</span>
            </summary>
            <pre class="code-wrap"><code id="proxy-svc-code"></code></pre>
          </details>
        </div>
      </div>
    </section>
  </main>

  <script>
    (function () {
      "use strict";

      const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
      const API_CATALOG = "/api/catalog";
      const API_INSPECT = "/api/inspect";
      const API_INSPECT_RAW_FLASH = "/api/inspect_raw_flash";
      const API_CONVERT = "/api/convert";
      const API_TEST_RUN = "/api/test_run";
      const API_CONVERT_BATCH = "/api/convert_batch";
      const API_PROXY_SERVICE = "/api/proxy_service";
      const API_DOWNLOAD_PREFIX = "/api/download/";

      const state = {
        targets: [],
        builtins: [],
        selectedBuiltin: null,
        uploadedFile: null,
        selectedTarget: null,
        selectedFamily: "all",
        selectedFramework: "auto",
        inspectData: null,
        busy: false,
      };

      const el = {
        rosettaPill: document.getElementById("rosetta-pill"),
        catalogPill: document.getElementById("catalog-pill"),
        fileInput: document.getElementById("file-input"),
        dropzone: document.getElementById("dropzone"),
        dropzoneLabel: document.getElementById("dropzone-label"),
        dropzoneSub: document.getElementById("dropzone-sub"),
        clearUploadBtn: document.getElementById("clear-upload-btn"),
        builtinFilter: document.getElementById("builtin-filter"),
        builtinGroups: document.getElementById("builtin-groups"),
        inspectStatus: document.getElementById("inspect-status"),
        inspectEmpty: document.getElementById("inspect-empty"),
        inspectGrid: document.getElementById("inspect-grid"),
        inspectError: document.getElementById("inspect-error"),
        inspFmt: document.getElementById("insp-fmt"),
        inspArch: document.getElementById("insp-arch"),
        inspEntry: document.getElementById("insp-entry"),
        inspFw: document.getElementById("insp-fw"),
        inspSyms: document.getElementById("insp-syms"),
        inspSize: document.getElementById("insp-size"),
        inspSha: document.getElementById("insp-sha"),
        rawFlashBtn: document.getElementById("raw-flash-btn"),
        rawFlashArea: document.getElementById("raw-flash-area"),
        rfArch: document.getElementById("rf-arch"),
        rfMeta: document.getElementById("rf-meta"),
        rfEvidence: document.getElementById("rf-evidence"),
        hardenDiffDetails: document.getElementById("harden-diff-details"),
        hardenDiffTitle: document.getElementById("harden-diff-title"),
        hardenDiffCode: document.getElementById("harden-diff-code"),
        familyTabs: document.getElementById("family-tabs"),
        targetGroups: document.getElementById("target-groups"),
        targetNote: document.getElementById("target-note"),
        frameworkBar: document.getElementById("framework-bar"),
        strictToggle: document.getElementById("strict-toggle"),
        hardenToggle: document.getElementById("harden-toggle"),
        convertBtn: document.getElementById("convert-btn"),
        testRunBtn: document.getElementById("test-run-btn"),
        batchModernBtn: document.getElementById("batch-modern-btn"),
        convertBadge: document.getElementById("convert-badge"),
        statusLine: document.getElementById("status-line"),
        convertError: document.getElementById("convert-error"),
        sandboxArea: document.getElementById("sandbox-area"),
        sandboxBadges: document.getElementById("sandbox-badges"),
        sbEngine: document.getElementById("sb-engine"),
        sbIo: document.getElementById("sb-io"),
        sbFrame: document.getElementById("sb-frame"),
        sbsDetails: document.getElementById("sbs-details"),
        sbsTitle: document.getElementById("sbs-title"),
        sbsCode: document.getElementById("sbs-code"),
        resultsArea: document.getElementById("results-area"),
        resultBadges: document.getElementById("result-badges"),
        resPipeline: document.getElementById("res-pipeline"),
        resLifted: document.getElementById("res-lifted"),
        resSize: document.getElementById("res-size"),
        resHashes: document.getElementById("res-hashes"),
        resEvidence: document.getElementById("res-evidence"),
        resEvidenceText: document.getElementById("res-evidence-text"),
        resErrors: document.getElementById("res-errors"),
        downloadOutputBtn: document.getElementById("download-output-btn"),
        downloadInstallBtn: document.getElementById("download-install-btn"),
        downloadReceiptBtn: document.getElementById("download-receipt-btn"),
        cPreviewDetails: document.getElementById("c-preview-details"),
        cPreviewTitle: document.getElementById("c-preview-title"),
        cPreviewCode: document.getElementById("c-preview-code"),
        proxyProtoSelect: document.getElementById("proxy-proto-select"),
        proxyOsSelect: document.getElementById("proxy-os-select"),
        proxySvcBtn: document.getElementById("proxy-svc-btn"),
        proxySvcBadge: document.getElementById("proxy-svc-badge"),
        proxySvcDownload: document.getElementById("proxy-svc-download"),
        proxySvcDetails: document.getElementById("proxy-svc-details"),
        proxySvcTitle: document.getElementById("proxy-svc-title"),
        proxySvcCode: document.getElementById("proxy-svc-code"),
      };

      function esc(val) {
        return String(val == null ? "" : val)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function fmtBytes(n) {
        const num = Number(n);
        if (!Number.isFinite(num) || num < 0) return "0 B";
        if (num < 1024) return num + " B";
        if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KiB (" + num + " B)";
        return (num / (1024 * 1024)).toFixed(2) + " MiB (" + num + " B)";
      }

      function fmtEntryVa(va) {
        if (va == null || va === "") return "n/a";
        if (typeof va === "number") return "0x" + va.toString(16);
        return String(va);
      }

      function symCount(v) {
        if (Array.isArray(v)) return v.length;
        if (typeof v === "number") return v;
        return 0;
      }

      function classifyBuiltinGroup(item) {
        const famStr = String(item.family || "").toLowerCase();
        if (famStr === "macos" || famStr === "mac") return "Classic Mac & macOS";
        if (famStr === "windows" || famStr === "win") return "Windows";
        if (famStr === "linux") return "Linux";
        if (famStr === "android") return "Android";
        if (famStr === "audio") return "Audio DSP (VST/AU/CLAP)";
        if (famStr === "embedded") return "Industrial / RTOS / Embedded";
        if (famStr === "unix" || famStr === "bsd" || famStr === "solaris" || famStr === "dec") {
          return "Unix / BSD / Solaris / DEC / GEM";
        }
        const osStr = String(item.os || item.label || "").toLowerCase();
        const fmtStr = String(item.format || "").toLowerCase();
        if (
          osStr.includes("mac") ||
          osStr.includes("darwin") ||
          osStr.includes("system 7") ||
          osStr.includes("os 9") ||
          osStr.includes("os x") ||
          fmtStr.includes("pef") ||
          fmtStr.includes("mach") ||
          fmtStr.includes("drvr") ||
          fmtStr.includes("kext")
        ) {
          return "Classic Mac & macOS";
        }
        if (
          osStr.includes("win") ||
          osStr.includes("nt") ||
          osStr.includes("dos") ||
          osStr.includes("xp") ||
          fmtStr === "le" ||
          fmtStr === "lx" ||
          fmtStr.includes("pe") ||
          fmtStr.includes("vxd") ||
          fmtStr.includes("pdr") ||
          fmtStr.includes("ne")
        ) {
          return "Windows";
        }
        if (osStr.includes("linux") || fmtStr.includes("elf") || fmtStr.includes("ko")) {
          return "Linux";
        }
        return "Other";
      }

      function updateActionState() {
        const hasSource = Boolean(state.selectedBuiltin || state.uploadedFile);
        const hasTarget = Boolean(state.selectedTarget);
        el.convertBtn.disabled = state.busy || !hasSource || !hasTarget;
        el.testRunBtn.disabled = state.busy || !hasSource;
        el.batchModernBtn.disabled = state.busy || !hasSource;
        if (el.rawFlashBtn) el.rawFlashBtn.disabled = state.busy || !state.uploadedFile;
        if (!state.busy) {
          if (!hasSource && !hasTarget) {
            setStatus("Select a source driver and target architecture.", "");
          } else if (!hasSource) {
            setStatus("Select a source driver or drop a binary.", "");
          } else if (!hasTarget) {
            setStatus("Select a target platform to convert.", "");
          }
        }
      }

      function setStatus(msg, tone) {
        el.statusLine.textContent = msg;
        el.statusLine.className = "status-line" + (tone ? " " + tone : "");
      }

      function renderBuiltins() {
        const q = (el.builtinFilter.value || "").trim().toLowerCase();
        const groupOrder = ["Classic Mac & macOS", "Windows", "Linux", "Android", "Audio DSP (VST/AU/CLAP)", "Industrial / RTOS / Embedded", "Unix / BSD / Solaris / DEC / GEM", "Other"];
        const buckets = new Map(groupOrder.map((g) => [g, []]));

        for (const item of state.builtins) {
          const haystack = [
            item.key,
            item.label,
            item.family,
            item.era,
            item.os,
            item.arch,
            item.format,
            item.framework,
            item.notes,
          ]
            .join(" ")
            .toLowerCase();
          if (q && !haystack.includes(q)) continue;
          const group = classifyBuiltinGroup(item);
          buckets.get(group).push(item);
        }

        const parts = [];
        for (const group of groupOrder) {
          const items = buckets.get(group);
          if (!items.length) continue;
          const cards = items
            .map((item) => {
              const selected = !state.uploadedFile && state.selectedBuiltin === item.key;
              return (
                '<button type="button" class="driver-card' +
                (selected ? " selected" : "") +
                '" data-builtin="' +
                esc(item.key) +
                '">' +
                '<div class="card-name">' +
                esc(item.label || item.key) +
                "</div>" +
                '<div class="card-meta">' +
                (item.os ? '<span class="tag">' + esc(item.os) + "</span>" : "") +
                (item.era ? '<span class="tag">' + esc(item.era) + "</span>" : "") +
                (item.arch ? '<span class="tag">' + esc(item.arch) + "</span>" : "") +
                (item.format ? '<span class="tag">' + esc(item.format) + "</span>" : "") +
                "</div>" +
                "</button>"
              );
            })
            .join("");
          parts.push(
            "<div>" +
              '<div class="group-label"><span>' +
              esc(group) +
              "</span><span>" +
              items.length +
              "</span></div>" +
              '<div class="driver-grid">' +
              cards +
              "</div>" +
              "</div>"
          );
        }

        el.builtinGroups.innerHTML = parts.length
          ? parts.join("")
          : '<div class="empty-note">No built-in drivers match the current filter.</div>';
      }

      function renderTargets() {
        const familyMeta = [
          { id: "windows", label: "Windows" },
          { id: "macos", label: "macOS" },
          { id: "linux", label: "Linux" },
          { id: "android", label: "Android 1.0-16+ (Legacy, Treble HIDL, GKI .ko & HAL .so)" },
          { id: "audio", label: "Audio DSP Plugins (VST2, VST3, AudioUnit & CLAP)" },
          { id: "embedded", label: "Industrial RTOS, Enterprise, Handheld & Embedded MCU" },
          { id: "unix", label: "Unix / VAX / Micros / Game Boy / Retro / WASM" },
        ];
        const parts = [];
        let selectedObj = null;

        for (const fam of familyMeta) {
          if (state.selectedFamily !== "all" && state.selectedFamily !== fam.id) continue;
          const items = state.targets.filter((t) => String(t.family || "").toLowerCase() === fam.id);
          if (!items.length) continue;
          const cards = items
            .map((t) => {
              const isSel = state.selectedTarget === t.id;
              if (isSel) selectedObj = t;
              return (
                '<button type="button" class="target-card' +
                (isSel ? " selected" : "") +
                '" data-target="' +
                esc(t.id) +
                '">' +
                '<div class="card-name">' +
                esc(t.label || t.id) +
                "</div>" +
                '<div class="card-meta">' +
                (t.arch ? '<span class="tag">' + esc(t.arch) + "</span>" : "") +
                (t.format ? '<span class="tag">' + esc(t.format) + "</span>" : "") +
                (t.era ? '<span class="tag">' + esc(t.era) + "</span>" : "") +
                "</div>" +
                "</button>"
              );
            })
            .join("");
          parts.push(
            "<div>" +
              '<div class="group-label"><span>' +
              esc(fam.label) +
              "</span><span>" +
              items.length +
              "</span></div>" +
              '<div class="target-grid">' +
              cards +
              "</div>" +
              "</div>"
          );
        }

        el.targetGroups.innerHTML = parts.length
          ? parts.join("")
          : '<div class="empty-note">No targets available for this family.</div>';

        if (!selectedObj && state.selectedTarget) {
          selectedObj = state.targets.find((t) => t.id === state.selectedTarget) || null;
        }
        if (selectedObj && selectedObj.notes) {
          el.targetNote.textContent = selectedObj.label + ": " + selectedObj.notes;
          el.targetNote.classList.remove("hidden");
        } else {
          el.targetNote.classList.add("hidden");
        }
      }

      async function runInspect() {
        const body = state.uploadedFile
          ? { filename: state.uploadedFile.filename, data_b64: state.uploadedFile.data_b64 }
          : state.selectedBuiltin
            ? { builtin: state.selectedBuiltin }
            : null;
        if (!body) return;

        el.inspectStatus.textContent = "INSPECTING...";
        el.inspectStatus.className = "pill accent";
        el.inspectError.classList.add("hidden");

        try {
          const resp = await fetch(API_INSPECT, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.error || "Inspect failed (" + resp.status + ")");
          }
          state.inspectData = data;
          el.inspFmt.textContent = data.fmt || "unknown";
          el.inspArch.textContent = data.arch || "unknown";
          el.inspEntry.textContent = fmtEntryVa(data.entry_va);
          el.inspFw.textContent = data.detected_framework || "auto";
          el.inspSyms.textContent =
            symCount(data.imports) + " imports / " + symCount(data.exports) + " exports";
          el.inspSize.textContent =
            (data.section_count != null ? data.section_count + " sec / " : "") +
            fmtBytes(data.raw_size);
          el.inspSha.textContent = data.sha256 || "n/a";
          el.inspectEmpty.classList.add("hidden");
          el.inspectGrid.classList.remove("hidden");
          el.inspectStatus.textContent = "INSPECTED";
          el.inspectStatus.className = "pill ok";
        } catch (err) {
          state.inspectData = null;
          el.inspectGrid.classList.add("hidden");
          el.inspectEmpty.classList.add("hidden");
          el.inspectError.textContent = String(err.message || err);
          el.inspectError.classList.remove("hidden");
          el.inspectStatus.textContent = "ERROR";
          el.inspectStatus.className = "pill err";
        }
      }

      function readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
          if (file.size > MAX_UPLOAD_BYTES) {
            reject(new Error("File exceeds 32 MiB upload limit."));
            return;
          }
          const reader = new FileReader();
          reader.onerror = () => reject(new Error("Failed to read file."));
          reader.onload = () => {
            const bytes = new Uint8Array(reader.result);
            const chunks = [];
            const step = 0x8000;
            for (let i = 0; i < bytes.length; i += step) {
              chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + step)));
            }
            resolve(btoa(chunks.join("")));
          };
          reader.readAsArrayBuffer(file);
        });
      }

      async function handleFileSelection(file) {
        if (!file) return;
        try {
          const data_b64 = await readFileAsBase64(file);
          state.uploadedFile = { filename: file.name, size: file.size, data_b64 };
          state.selectedBuiltin = null;
          el.dropzoneLabel.textContent = file.name;
          el.dropzoneSub.textContent = "Uploaded binary: " + fmtBytes(file.size);
          el.clearUploadBtn.classList.remove("hidden");
          renderBuiltins();
          updateActionState();
          await runInspect();
        } catch (err) {
          el.inspectError.textContent = String(err.message || err);
          el.inspectError.classList.remove("hidden");
          el.inspectStatus.textContent = "ERROR";
          el.inspectStatus.className = "pill err";
        }
      }

      function clearUpload() {
        state.uploadedFile = null;
        el.fileInput.value = "";
        el.dropzoneLabel.textContent = "Drop driver binary or click to select";
        el.dropzoneSub.textContent = ".sys .drv .dll .ko .so .gb .rom .tap .ffa .prc .nlm .vst .vst3 .clap .exe .out .som .sav .tsk .goff .cld .mod .hcd .sfi .fw .aout .com .h Mach-O (max 32 MiB)";
        el.clearUploadBtn.classList.add("hidden");
        if (el.rawFlashArea) el.rawFlashArea.classList.add("hidden");
        el.inspectGrid.classList.add("hidden");
        el.inspectEmpty.classList.remove("hidden");
        el.inspectStatus.textContent = "IDLE";
        el.inspectStatus.className = "pill";
        renderBuiltins();
        updateActionState();
      }

      function renderResult(data) {
        el.resultsArea.classList.remove("hidden");

        const badges = [];
        const addBadge = (text, cls) => {
          badges.push('<span class="pill ' + cls + '"><span class="dot"></span>' + esc(text) + "</span>");
        };
        addBadge(data.wx_clean ? "W^X CLEAN" : "W^X FAILED", data.wx_clean ? "ok" : "err");
        addBadge(data.rosetta_free ? "ROSETTA-FREE" : "ROSETTA USED", data.rosetta_free ? "ok" : "warn");
        const unsup = Number(data.unsupported_count || 0);
        addBadge(
          unsup === 0 ? "ZERO UNSUPPORTED" : unsup + " UNSUPPORTED",
          unsup === 0 ? "ok" : "warn"
        );
        addBadge(data.valid ? "AUDIT VALID" : "AUDIT FAILED", data.valid ? "ok" : "err");
        el.resultBadges.innerHTML = badges.join("");

        el.resPipeline.textContent =
          (data.source_format || "?") +
          " (" +
          (data.source_arch || "?") +
          ") -> " +
          (data.target || "?") +
          " [" +
          (data.framework || "auto") +
          "]";
        el.resLifted.textContent =
          (data.blocks_lifted != null ? data.blocks_lifted : 0) +
          " blocks / " +
          (data.insns_lifted != null ? data.insns_lifted : 0) +
          " insns";
        el.resSize.textContent = fmtBytes(data.output_size_bytes);
        el.resHashes.textContent =
          "SRC " + (data.source_sha256 || "n/a") + "\nOUT " + (data.output_sha256 || "n/a");
        el.resHashes.style.whiteSpace = "pre-wrap";

        if (data.evidence_note) {
          el.resEvidenceText.textContent = data.evidence_note;
          el.resEvidence.classList.remove("hidden");
        } else {
          el.resEvidence.classList.add("hidden");
        }

        if (Array.isArray(data.errors) && data.errors.length > 0) {
          el.resErrors.textContent = data.errors.join("\n");
          el.resErrors.classList.remove("hidden");
        } else {
          el.resErrors.classList.add("hidden");
        }

        if (data.download_url && String(data.download_url).startsWith(API_DOWNLOAD_PREFIX)) {
          el.downloadOutputBtn.href = data.download_url;
          el.downloadOutputBtn.download = data.download_filename || "driver_output";
          el.downloadOutputBtn.textContent = data.output_is_zipped_bundle
            ? "Download Bundle (.zip)"
            : "Download Output (" + (data.download_filename || "binary") + ")";
          el.downloadOutputBtn.classList.remove("hidden");
        } else {
          el.downloadOutputBtn.classList.add("hidden");
        }

        if (
          data.install_package_url &&
          String(data.install_package_url).startsWith(API_DOWNLOAD_PREFIX)
        ) {
          el.downloadInstallBtn.href = data.install_package_url;
          el.downloadInstallBtn.download = data.install_package_filename || "install_package.zip";
          el.downloadInstallBtn.textContent =
            "Download Install Package (" + (data.install_package_kind || "zip") + ")";
          el.downloadInstallBtn.classList.remove("hidden");
        } else {
          el.downloadInstallBtn.classList.add("hidden");
        }

        if (
          data.receipt_download_url &&
          String(data.receipt_download_url).startsWith(API_DOWNLOAD_PREFIX)
        ) {
          el.downloadReceiptBtn.href = data.receipt_download_url;
          el.downloadReceiptBtn.download = data.receipt_filename || "receipt.json";
          el.downloadReceiptBtn.classList.remove("hidden");
        } else {
          el.downloadReceiptBtn.classList.add("hidden");
        }

        if (data.hardened && data.hardening_diff_preview && el.hardenDiffDetails) {
          const g = Array.isArray(data.hardening_guards) ? data.hardening_guards.join(", ") : "";
          el.hardenDiffTitle.textContent =
            "--harden Guard Diff (" + (data.hardening_cfi_targets || 0) + " CFI targets | " + g + ")";
          el.hardenDiffCode.textContent = data.hardening_diff_preview;
          el.hardenDiffDetails.classList.remove("hidden");
        } else if (el.hardenDiffDetails) {
          el.hardenDiffDetails.classList.add("hidden");
        }

        if (data.lifted_c_preview) {
          const total = data.lifted_c_total_lines || 0;
          const shown = Math.min(total || 160, 160);
          el.cPreviewTitle.textContent = data.lifted_c_truncated
            ? "Lifted C Preview (first " + shown + " of " + total + " lines)"
            : "Lifted C Preview (" + total + " lines)";
          el.cPreviewCode.textContent = data.lifted_c_preview;
          el.cPreviewDetails.classList.remove("hidden");
        } else {
          el.cPreviewDetails.classList.add("hidden");
        }
      }

      async function runConvert() {
        if (state.busy || !state.selectedTarget) return;
        const payload = {
          target: state.selectedTarget,
          framework: state.selectedFramework,
          strict: Boolean(el.strictToggle.checked),
          harden: Boolean(el.hardenToggle && el.hardenToggle.checked),
        };
        if (state.uploadedFile) {
          payload.filename = state.uploadedFile.filename;
          payload.data_b64 = state.uploadedFile.data_b64;
        } else if (state.selectedBuiltin) {
          payload.builtin = state.selectedBuiltin;
        } else {
          return;
        }

        state.busy = true;
        updateActionState();
        el.convertError.classList.add("hidden");
        el.convertBadge.textContent = "BUILDING...";
        el.convertBadge.className = "pill accent";
        const t0 = performance.now();
        setStatus("Lifting source driver and compiling native target...", "busy");

        try {
          const resp = await fetch(API_CONVERT, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.error || "Conversion failed (" + resp.status + ")");
          }
          const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
          renderResult(data);
          el.convertBadge.textContent = data.valid ? "COMPLETE" : "CHECK ERRORS";
          el.convertBadge.className = data.valid ? "pill ok" : "pill warn";
          setStatus("Conversion finished in " + elapsed + "s.", data.valid ? "ok" : "err");
        } catch (err) {
          el.convertError.textContent = String(err.message || err);
          el.convertError.classList.remove("hidden");
          el.convertBadge.textContent = "ERROR";
          el.convertBadge.className = "pill err";
          setStatus("Conversion failed.", "err");
        } finally {
          state.busy = false;
          updateActionState();
        }
      }

      async function loadCatalog() {
        try {
          const resp = await fetch(API_CATALOG);
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.error || "Catalog unavailable");
          }
          state.targets = Array.isArray(data.targets) ? data.targets : [];
          state.builtins = Array.isArray(data.builtins) ? data.builtins : [];
          el.catalogPill.textContent =
            state.builtins.length + " DRIVERS / " + state.targets.length + " TARGETS";
          el.catalogPill.className = "pill accent";
          if (data.rosetta_free === false) {
            el.rosettaPill.textContent = "ROSETTA ENABLED";
            el.rosettaPill.className = "pill warn";
          }
          if (state.targets.length > 0 && !state.selectedTarget) {
            state.selectedTarget = state.targets[0].id;
          }
          renderBuiltins();
          renderTargets();
          updateActionState();
          if (state.builtins.length > 0 && !state.selectedBuiltin && !state.uploadedFile) {
            state.selectedBuiltin = state.builtins[0].key;
            renderBuiltins();
            updateActionState();
            await runInspect();
          }
        } catch (err) {
          el.catalogPill.textContent = "CATALOG ERROR";
          el.catalogPill.className = "pill err";
          el.builtinGroups.innerHTML = '<div class="error-box">' + esc(err.message || err) + "</div>";
          el.targetGroups.innerHTML = "";
        }
      }

      el.dropzone.addEventListener("click", () => el.fileInput.click());
      el.dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          el.fileInput.click();
        }
      });
      el.dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        el.dropzone.classList.add("dragover");
      });
      el.dropzone.addEventListener("dragleave", () => {
        el.dropzone.classList.remove("dragover");
      });
      el.dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        el.dropzone.classList.remove("dragover");
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file) handleFileSelection(file);
      });
      el.fileInput.addEventListener("change", () => {
        const file = el.fileInput.files && el.fileInput.files[0];
        if (file) handleFileSelection(file);
      });
      el.clearUploadBtn.addEventListener("click", clearUpload);
      if (el.rawFlashBtn) {
        el.rawFlashBtn.addEventListener("click", async () => {
          if (!state.uploadedFile) return;
          try {
            const resp = await fetch(API_INSPECT_RAW_FLASH, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                filename: state.uploadedFile.filename,
                data_b64: state.uploadedFile.data_b64,
              }),
            });
            const data = await resp.json();
            if (!resp.ok) throw new Error(data.error || "Raw-flash discovery failed");
            el.rfArch.textContent = data.container + " / " + data.detected_arch + " (" + data.endianness + ")";
            el.rfMeta.textContent =
              "base=0x" + Number(data.base_address || 0).toString(16) +
              " entry=0x" + Number(data.entry_point || 0).toString(16) +
              " conf=" + Number(data.confidence || 0).toFixed(2);
            el.rfEvidence.textContent = (data.evidence || []).join(" | ") || (data.warnings || []).join(" | ");
            el.rawFlashArea.classList.remove("hidden");
          } catch (err) {
            el.inspectError.textContent = String(err.message || err);
            el.inspectError.classList.remove("hidden");
          }
        });
      }
      el.builtinFilter.addEventListener("input", renderBuiltins);

      el.builtinGroups.addEventListener("click", async (e) => {
        const btn = e.target.closest("[data-builtin]");
        if (!btn) return;
        state.uploadedFile = null;
        el.clearUploadBtn.classList.add("hidden");
        el.dropzoneLabel.textContent = "Drop driver binary or click to select";
        el.dropzoneSub.textContent = ".sys .drv .dll .ko .so .gb .rom .tap .ffa .prc .nlm .vst .vst3 .clap .exe .out .som .sav .tsk .goff .cld .mod .hcd .sfi .fw .aout .com .h Mach-O (max 32 MiB)";
        state.selectedBuiltin = btn.getAttribute("data-builtin");
        renderBuiltins();
        updateActionState();
        await runInspect();
      });

      el.familyTabs.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-family]");
        if (!btn) return;
        state.selectedFamily = btn.getAttribute("data-family");
        for (const tab of el.familyTabs.querySelectorAll("[data-family]")) {
          tab.classList.toggle("active", tab === btn);
        }
        renderTargets();
      });

      el.targetGroups.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-target]");
        if (!btn) return;
        state.selectedTarget = btn.getAttribute("data-target");
        renderTargets();
        updateActionState();
      });

      el.frameworkBar.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-fw]");
        if (!btn) return;
        state.selectedFramework = btn.getAttribute("data-fw");
        for (const item of el.frameworkBar.querySelectorAll("[data-fw]")) {
          item.classList.toggle("active", item === btn);
        }
      });

      async function runTestSandbox() {
        if (state.busy) return;
        const payload = { strict: Boolean(el.strictToggle.checked) };
        if (state.uploadedFile) {
          payload.filename = state.uploadedFile.filename;
          payload.data_b64 = state.uploadedFile.data_b64;
        } else if (state.selectedBuiltin) {
          payload.builtin = state.selectedBuiltin;
        } else {
          return;
        }
        state.busy = true;
        updateActionState();
        el.convertError.classList.add("hidden");
        el.convertBadge.textContent = "SANDBOX...";
        el.convertBadge.className = "pill accent";
        setStatus("Compiling lifted driver to wasm32 and executing live in Node sandbox...", "busy");
        try {
          const resp = await fetch(API_TEST_RUN, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (!resp.ok) throw new Error(data.error || "Test run failed (" + resp.status + ")");
          el.sandboxArea.classList.remove("hidden");
          const sbBadges = [];
          const addB = (t, c) => sbBadges.push('<span class="pill ' + c + '"><span class="dot"></span>' + esc(t) + "</span>");
          addB(data.passed ? "SANDBOX PASS" : "SANDBOX CHECK", data.passed ? "ok" : "warn");
          addB((data.fault_count || 0) + " FAULTS", (data.fault_count || 0) === 0 ? "ok" : "err");
          addB((data.trap_count || 0) + " TRAPS", (data.trap_count || 0) === 0 ? "ok" : "warn");
          if (data.detected_sentinel) addB("SENTINEL: " + data.detected_sentinel, "ok");
          el.sandboxBadges.innerHTML = sbBadges.join("");
          el.sbEngine.textContent = (data.sandbox_engine || "wasm32") + " (" + fmtBytes(data.wasm_size_bytes || 0) + ")";
          el.sbIo.textContent =
            "ret=" + data.guest_ret + " | tx=" + (data.tx_len || 0) + " B | mmio=" + (data.mmio_ops || 0) + " | port=" + (data.port_ops || 0);
          el.sbFrame.textContent = data.tx_len > 0
            ? (data.detected_sentinel ? "[" + data.detected_sentinel + "] " : "") + (data.tx_ascii || data.tx_hex || "")
            : "No Ethernet TX frame emitted during probe.";
          if (Array.isArray(data.side_by_side) && data.side_by_side.length > 0) {
            el.sbsTitle.textContent = "Side-by-Side Original Disassembly vs Lifted C (" + data.side_by_side.length + " rows)";
            el.sbsCode.textContent = data.side_by_side
              .map((r) => String(r.addr || "").padEnd(14) + " | " + String(r.disasm || "").padEnd(36) + " | " + String(r.c_code || ""))
              .join("\n");
            el.sbsDetails.classList.remove("hidden");
          } else {
            el.sbsDetails.classList.add("hidden");
          }
          el.convertBadge.textContent = data.passed ? "SANDBOX OK" : "SANDBOX WARN";
          el.convertBadge.className = data.passed ? "pill ok" : "pill warn";
          setStatus("Live WebAssembly sandbox execution complete.", data.passed ? "ok" : "err");
        } catch (err) {
          el.convertError.textContent = String(err.message || err);
          el.convertError.classList.remove("hidden");
          el.convertBadge.textContent = "ERROR";
          el.convertBadge.className = "pill err";
          setStatus("Live sandbox test failed.", "err");
        } finally {
          state.busy = false;
          updateActionState();
        }
      }

      async function runBatchModern() {
        if (state.busy) return;
        const payload = {
          targets: ["win_arm64", "macos_arm64", "linux_arm64", "freebsd_arm64"],
          framework: state.selectedFramework,
          strict: Boolean(el.strictToggle.checked),
          harden: Boolean(el.hardenToggle && el.hardenToggle.checked),
        };
        if (state.uploadedFile) {
          payload.filename = state.uploadedFile.filename;
          payload.data_b64 = state.uploadedFile.data_b64;
        } else if (state.selectedBuiltin) {
          payload.builtin = state.selectedBuiltin;
        } else {
          return;
        }
        state.busy = true;
        updateActionState();
        el.convertError.classList.add("hidden");
        el.convertBadge.textContent = "BATCH...";
        el.convertBadge.className = "pill accent";
        setStatus("Batch converting across Windows ARM64, macOS ARM64, Linux ARM64, and FreeBSD ARM64...", "busy");
        try {
          const resp = await fetch(API_CONVERT_BATCH, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (!resp.ok) throw new Error(data.error || "Batch conversion failed (" + resp.status + ")");
          el.resultsArea.classList.remove("hidden");
          el.downloadOutputBtn.href = data.download_url;
          el.downloadOutputBtn.download = data.download_filename || "batch.zip";
          el.downloadOutputBtn.textContent = "Download Batch Archive (" + (data.download_filename || "zip") + ")";
          el.downloadOutputBtn.classList.remove("hidden");
          el.convertBadge.textContent = data.all_valid ? "BATCH OK" : "BATCH WARN";
          el.convertBadge.className = data.all_valid ? "pill ok" : "pill warn";
          setStatus("Batch converted " + data.results.length + " targets (" + fmtBytes(data.zip_size_bytes || 0) + ").", data.all_valid ? "ok" : "err");
        } catch (err) {
          el.convertError.textContent = String(err.message || err);
          el.convertError.classList.remove("hidden");
          el.convertBadge.textContent = "ERROR";
          el.convertBadge.className = "pill err";
          setStatus("Batch export failed.", "err");
        } finally {
          state.busy = false;
          updateActionState();
        }
      }

      async function generateProxyService() {
        el.proxySvcBadge.textContent = "GENERATING...";
        el.proxySvcBadge.className = "pill accent";
        try {
          const resp = await fetch(API_PROXY_SERVICE, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              protocol: el.proxyProtoSelect.value,
              os: el.proxyOsSelect.value,
            }),
          });
          const data = await resp.json();
          if (!resp.ok) throw new Error(data.error || "Service export failed");
          el.proxySvcTitle.textContent = data.filename + " (" + data.service_kind + ")";
          el.proxySvcCode.textContent = data.content || "";
          el.proxySvcDetails.classList.remove("hidden");
          el.proxySvcDetails.open = true;
          el.proxySvcDownload.href = data.download_url;
          el.proxySvcDownload.download = data.filename;
          el.proxySvcDownload.textContent = "Download " + data.filename;
          el.proxySvcDownload.classList.remove("hidden");
          el.proxySvcBadge.textContent = "READY";
          el.proxySvcBadge.className = "pill ok";
        } catch (err) {
          el.proxySvcBadge.textContent = "ERROR";
          el.proxySvcBadge.className = "pill err";
        }
      }

      el.convertBtn.addEventListener("click", runConvert);
      el.testRunBtn.addEventListener("click", runTestSandbox);
      el.batchModernBtn.addEventListener("click", runBatchModern);
      if (el.proxySvcBtn) el.proxySvcBtn.addEventListener("click", generateProxyService);

      loadCatalog();
    })();
  </script>
</body>
</html>
"""


__all__ = [
    "ConverterHTTPServer",
    "ConverterRequestHandler",
    "MAX_UPLOAD_BYTES",
    "PREVIEW_MAX_LINES",
    "create_converter_server",
    "main",
    "render_converter_html",
    "serve_converter_ui",
]


if __name__ == "__main__":
    raise SystemExit(main())
