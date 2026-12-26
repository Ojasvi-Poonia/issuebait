"""Bounded HTTP request body reader supporting Content-Length and chunked transfer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from email.message import Message


class ReadableStream(Protocol):
    """Minimal binary stream interface compatible with http.server rfile."""

    def read(self, size: int = -1, /) -> bytes: ...
    def readline(self, size: int = -1, /) -> bytes: ...

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB


class HttpBodyError(ValueError):
    """Raised when an HTTP request body is malformed or exceeds size limits."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _read_chunked(rfile: ReadableStream, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = rfile.readline(4096)
        if not size_line:
            raise HttpBodyError(400, "Unexpected EOF while reading chunk size")
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise HttpBodyError(400, f"Malformed chunk size: {size_token!r}") from exc
        if chunk_size < 0:
            raise HttpBodyError(400, "Negative chunk size")
        if chunk_size == 0:
            # Consume optional trailer headers up to blank line
            while True:
                trailer = rfile.readline(4096)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        total += chunk_size
        if total > max_bytes:
            raise HttpBodyError(413, f"Request body exceeds limit of {max_bytes} bytes")
        data = rfile.read(chunk_size)
        if len(data) != chunk_size:
            raise HttpBodyError(400, "Truncated chunk payload")
        chunks.append(data)
        crlf = rfile.readline(8)
        if crlf not in (b"\r\n", b"\n"):
            raise HttpBodyError(400, "Missing CRLF after chunk payload")
    return b"".join(chunks)


def read_http_body(
    rfile: ReadableStream,
    headers: Message,
    *,
    max_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> bytes:
    """Read an HTTP request body safely, supporting Transfer-Encoding: chunked."""
    te = (headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in te:
        return _read_chunked(rfile, max_bytes)

    raw_cl = headers.get("Content-Length")
    if raw_cl is None or not raw_cl.strip():
        return b""
    try:
        length = int(raw_cl.strip())
    except ValueError as exc:
        raise HttpBodyError(400, f"Invalid Content-Length: {raw_cl!r}") from exc
    if length < 0:
        raise HttpBodyError(400, "Negative Content-Length")
    if length > max_bytes:
        raise HttpBodyError(413, f"Request body exceeds limit of {max_bytes} bytes")
    if length == 0:
        return b""
    return rfile.read(length)
