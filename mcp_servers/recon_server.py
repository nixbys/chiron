"""
recon_server.py

MCP server for network reconnaissance tools (nmap, masscan).
All scans are executed inside the odysseus-toolchain sidecar container.
The caller is responsible for obtaining written authorization before targeting any host.
"""

import asyncio
import re
import sys
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcp_servers.common import (
    SCOPE_ARG_PROPERTIES,
    check_scope_from_args,
    exec_in_toolchain,
    mcp_error,
    validate_ip,
)

server = Server("recon")

# Only options that can't add a target, read or write a file, or load a script.
# nmap treats any other word as a target, which would skip the scope check.
_NMAP_OPTIONS = frozenset({
    "-sV", "-sC", "-sS", "-sT", "-sU", "-sn", "-Pn", "-n", "-F", "-O", "-A", "-v",
    "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
    "--open", "--reason", "--version-light", "--version-all",
})
_NMAP_VALUE_OPTIONS = {
    "-p": re.compile(r"[TUS:0-9,\-]+"),
    "--top-ports": re.compile(r"[0-9]+"),
}
_NMAP_PORTS_RE = re.compile(r"-p[TUS:0-9,\-]+")


def _parse_nmap_flags(flags: str) -> tuple[list[str], str | None]:
    """Split flags into arguments; the second item is an mcp_error string or None."""
    words = flags.split()
    i = 0
    while i < len(words):
        word = words[i]
        if word in _NMAP_VALUE_OPTIONS:
            i += 1
            if i == len(words) or not _NMAP_VALUE_OPTIONS[word].fullmatch(words[i]):
                return [], mcp_error("invalid_flags", f"{word} needs a valid value")
        elif word not in _NMAP_OPTIONS and not _NMAP_PORTS_RE.fullmatch(word):
            return [], mcp_error("invalid_flags", f"{word!r} is not an allowed nmap flag")
        i += 1
    return words, None

TOOLS = [
    Tool(
        name="nmap_scan",
        description=(
            "Run an nmap scan against an authorized target. "
            "Returns raw nmap output. Requires explicit authorization."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "IP address, hostname, or CIDR range (authorized targets only)",
                },
                "flags": {
                    "type": "string",
                    "description": (
                        "nmap flags (default: -sV -T4 --open). Allowed: "
                        + " ".join(sorted(_NMAP_OPTIONS)) + " -p PORTS --top-ports N"
                    ),
                    "default": "-sV -T4 --open",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Max seconds to wait for scan completion",
                    "default": 300,
                },
                **SCOPE_ARG_PROPERTIES,
            },
            "required": ["target"],
        },
    ),
    Tool(
        name="masscan_scan",
        description=(
            "High-speed TCP port scan with masscan against an authorized target. "
            "Requires NET_RAW capability (runs inside toolchain container)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP or CIDR (authorized only)"},
                "ports": {
                    "type": "string",
                    "description": "Port range, e.g. '1-65535' or '80,443,8080'",
                    "default": "1-1000",
                },
                "rate": {"type": "integer", "description": "Packets per second", "default": 1000},
                **SCOPE_ARG_PROPERTIES,
            },
            "required": ["target"],
        },
    ),
    Tool(
        name="tls_cert_info",
        description=(
            "Fetch TLS certificate details (issuer, subject, validity dates, SANs) "
            "for a host:port via nmap's ssl-cert script. Useful for detecting cert "
            "renewals/changes on a monitored host."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "IP address or hostname (authorized targets only)"},
                "port": {"type": "integer", "default": 443},
                **SCOPE_ARG_PROPERTIES,
            },
            "required": ["host"],
        },
    ),
]


@server.list_tools()
async def list_tools() -> list[Tool]:
    return TOOLS


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "nmap_scan":
        target = arguments["target"]
        if err := validate_ip(target):
            return [TextContent(type="text", text=err)]
        if err := check_scope_from_args(arguments, target, "nmap_scan"):
            return [TextContent(type="text", text=err)]
        flags, err = _parse_nmap_flags(arguments.get("flags", "-sV -T4 --open"))
        if err:
            return [TextContent(type="text", text=err)]
        timeout = int(arguments.get("timeout", 300))
        result = exec_in_toolchain(["nmap"] + flags + [target], timeout=timeout, engagement_id=arguments.get("engagement_id"))

    elif name == "masscan_scan":
        target = arguments["target"]
        if err := validate_ip(target):
            return [TextContent(type="text", text=err)]
        if err := check_scope_from_args(arguments, target, "masscan_scan"):
            return [TextContent(type="text", text=err)]
        ports = arguments.get("ports", "1-1000")
        rate = int(arguments.get("rate", 1000))
        result = exec_in_toolchain(
            ["masscan", target, "-p", ports, "--rate", str(rate), "--output-format", "list"],
            timeout=600,
            engagement_id=arguments.get("engagement_id"),
        )

    elif name == "tls_cert_info":
        host = arguments["host"]
        if err := validate_ip(host):
            return [TextContent(type="text", text=err)]
        if err := check_scope_from_args(arguments, host, "tls_cert_info"):
            return [TextContent(type="text", text=err)]
        port = int(arguments.get("port", 443))
        result = exec_in_toolchain(
            ["nmap", "-p", str(port), "--script", "ssl-cert", "-Pn", host],
            timeout=60,
            engagement_id=arguments.get("engagement_id"),
        )

    else:
        result = mcp_error("unknown_tool", name)

    return [TextContent(type="text", text=result)]


async def main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
