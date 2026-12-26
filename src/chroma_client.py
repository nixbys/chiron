"""
chroma_client.py

Singleton ChromaDB HTTP client.
Connects to a ChromaDB instance running as a standalone service.
"""

import json
import os
import socket
import logging
import sys
import types

logger = logging.getLogger(__name__)

_client = None

# A short connect probe so an unreachable ChromaDB fails fast instead of
# blocking on the OS connection timeout (~30-60s, WinError 10060 on Windows),
# which otherwise stalls app startup. Tunable via CHROMADB_CONNECT_TIMEOUT.
_CONNECT_TIMEOUT = float(os.getenv("CHROMADB_CONNECT_TIMEOUT", "2.0"))


def _port_open(host: str, port: int, timeout: float = None) -> bool:
    """Return True if a TCP connection to host:port succeeds within timeout."""
    try:
        with socket.create_connection((host, port), timeout=timeout or _CONNECT_TIMEOUT):
            return True
    except OSError:
        return False


def _json_default(value):
    """Encode numpy arrays and scalars, which orjson handles natively."""
    if hasattr(value, "tolist"):
        return value.tolist()
    raise TypeError(f"{type(value).__name__} is not JSON serializable")


def _json_dumps(value, default=None, option=None) -> bytes:
    return json.dumps(
        value,
        default=default or _json_default,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _import_chromadb():
    """Import chromadb with the standard json module in place of orjson.

    chromadb-client sends document text, which can come from untrusted pages,
    through orjson. Every current orjson release has an unfixed heap overflow
    there (GHSA-x24x-6cph-g679), so the image does not install it. The stand-in
    is only registered during the import, so nothing else in the process sees it.
    """
    stand_in = types.ModuleType("orjson")
    stand_in.OPT_SERIALIZE_NUMPY = 0
    stand_in.JSONDecodeError = json.JSONDecodeError
    stand_in.dumps = _json_dumps
    stand_in.loads = json.loads

    original = sys.modules.get("orjson")
    sys.modules["orjson"] = stand_in
    try:
        import chromadb
        from chromadb.api import async_fastapi, base_http_client, fastapi
    finally:
        if original is None:
            del sys.modules["orjson"]
        else:
            sys.modules["orjson"] = original

    # Set it directly too: if chromadb was imported earlier, its modules hold
    # the real orjson.
    async_fastapi.orjson = stand_in
    fastapi.orjson = stand_in
    base_http_client.json = stand_in
    return chromadb


def get_chroma_client():
    """Get or create the singleton ChromaDB HTTP client.

    Raises RuntimeError with a clear install hint if the `chromadb` package
    is not installed — it's an optional dependency (RAG + memory vectors).
    """
    global _client
    if _client is not None:
        return _client

    try:
        chromadb = _import_chromadb()
    except ImportError as e:
        raise RuntimeError(
            "ChromaDB integration is not installed. Install the optional "
            "dependency with: pip install chromadb-client"
        ) from e

    host = os.getenv("CHROMADB_HOST", "localhost")
    port = int(os.getenv("CHROMADB_PORT", "8100"))

    if not _port_open(host, port):
        raise RuntimeError(
            f"ChromaDB is not reachable at {host}:{port}. Start the ChromaDB "
            f"service (e.g. `docker compose up chromadb`) or set CHROMADB_HOST / "
            f"CHROMADB_PORT to point at a running instance."
        )

    client = chromadb.HttpClient(host=host, port=port)

    # Health check before caching — if the port is open but the service isn't
    # healthy yet (e.g. still starting), don't poison the singleton with a dead
    # client; leave _client unset so the next call retries.
    client.heartbeat()
    _client = client
    logger.info(f"ChromaDB connected: {host}:{port}")
    return _client


def reset_client():
    """Reset the singleton (e.g. after config change)."""
    global _client
    _client = None
