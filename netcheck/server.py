"""Streamable HTTP MCP server for read-only network diagnostics."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send
import uvicorn

from .formatters import (
    format_dns_query_compact,
    format_domain_check_compact,
    format_http_check_compact,
    format_port_check_compact,
    format_whois_compact,
)
from .safety import (
    CALL_TIMEOUT_SECONDS,
    RateLimitError,
    SlidingWindowRateLimiter,
    ValidationError,
    create_audit_logger,
    log_tool_call,
)
from .tools import (
    domain_check_tool,
    dns_query_tool,
    http_check_tool,
    port_check_tool,
    whois_tool,
)

DEFAULT_SECRET_PATH = Path.home() / ".config" / "netcheck" / "secret"
READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)


def load_secret(path: Path | None = None) -> str:
    secret_path = path or Path(os.environ.get("NETCHECK_SECRET_FILE", str(DEFAULT_SECRET_PATH)))
    if not secret_path.is_file():
        raise RuntimeError(f"Secret file not found at {secret_path}")
    token = secret_path.read_text(encoding="utf-8").strip()
    if len(token) < 32:
        raise RuntimeError("Secret token is unexpectedly short.")
    return token


class SecretPathGateMiddleware:
    """Return 404 Not Found for every HTTP path except exact /mcp/<secret>."""

    def __init__(self, app: ASGIApp, expected_path: str) -> None:
        self.app = app
        self.expected_path = expected_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            req_path = scope.get("path", "")
            if not hmac.compare_digest(req_path, self.expected_path):
                response = PlainTextResponse("Not Found\n", status_code=404)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_mcp_server() -> MCPServer:
    audit_logger = create_audit_logger()
    rate_limiter = SlidingWindowRateLimiter()

    mcp = MCPServer(
        name="cs-netcheck",
        instructions=(
            "Read-only network diagnostic tools for hosting customer support "
            "(WHOIS, DNS, TLS certificate, HTTP/HTTPS check, and restricted TCP port check)."
        ),
    )

    async def _execute_guarded(
        tool_name: str,
        args_for_log: dict[str, Any],
        coro: Any,
        *,
        formatter: Any | None = None,
        full: bool = False,
    ) -> str:
        log_tool_call(audit_logger, tool_name, args_for_log)
        try:
            rate_limiter.check_and_record()
            result = await asyncio.wait_for(coro, timeout=CALL_TIMEOUT_SECONDS)
            if not full and formatter is not None:
                return formatter(result)
            return json.dumps(result, ensure_ascii=False, indent=2)
        except (ValidationError, RateLimitError) as exc:
            raise ToolError(str(exc)) from exc
        except asyncio.TimeoutError as exc:
            raise ToolError(
                f"Tool call exceeded {int(CALL_TIMEOUT_SECONDS)}s timeout."
            ) from exc

    @mcp.tool(
        name="domain_check",
        description=(
            "Run a read-only diagnostic bundle for a domain: WHOIS (registry NS, registrar, "
            "status, expiry), DNS (NS, A, AAAA, MX, TXT/SPF, _dmarc, SOA serial, DS, CAA at "
            "1.1.1.1, 8.8.8.8, and the first authoritative nameserver), TLS certificate on "
            "port 443, and HTTP/HTTPS status, redirect chain, and total time. Returns compact "
            "plain text by default; set full=true for complete JSON."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def domain_check(domain: str, full: bool = False) -> str:
        return await _execute_guarded(
            "domain_check",
            {"domain": domain, "full": full},
            domain_check_tool(domain),
            formatter=format_domain_check_compact,
            full=full,
        )

    @mcp.tool(
        name="dns_query",
        description=(
            "Query read-only DNS records for a hostname. Supports standard record types "
            "(A, AAAA, NS, MX, TXT, CNAME, SOA, CAA, DS, PTR, SRV, etc.) and an optional "
            "public resolver or authoritative server (default 1.1.1.1)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def dns_query(name: str, type: str = "A", server: str | None = None) -> str:
        return await _execute_guarded(
            "dns_query",
            {"name": name, "type": type, "server": server},
            dns_query_tool(name, type, server),
            formatter=format_dns_query_compact,
            full=False,
        )

    @mcp.tool(
        name="whois",
        description=(
            "Run a read-only WHOIS lookup for a public domain name or public IP address. "
            "Returns compact plain text by default; set full=true for complete JSON."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def whois(target: str, full: bool = False) -> str:
        return await _execute_guarded(
            "whois",
            {"target": target, "full": full},
            whois_tool(target),
            formatter=format_whois_compact,
            full=full,
        )

    @mcp.tool(
        name="http_check",
        description=(
            "Fetch a public http/https URL safely (no SSRF) and return HTTP status, "
            "redirect chain, response headers, and body preview (1 KB compact, 2 KB full). "
            "Returns compact plain text by default; set full=true for complete JSON."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def http_check(url: str, full: bool = False) -> str:
        return await _execute_guarded(
            "http_check",
            {"url": url, "full": full},
            http_check_tool(url, include_body=True),
            formatter=format_http_check_compact,
            full=full,
        )

    @mcp.tool(
        name="port_check",
        description=(
            "Perform a read-only TCP connect check (5 s timeout) against a public host or IP "
            "on an allowed hosting port (21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, "
            "2083, 2087, 3306)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def port_check(host: str, port: int) -> str:
        return await _execute_guarded(
            "port_check",
            {"host": host, "port": port},
            port_check_tool(host, port),
            formatter=format_port_check_compact,
            full=False,
        )

    return mcp


def create_app() -> ASGIApp:
    secret = load_secret()
    endpoint_path = f"/mcp/{secret}"

    allowed_hosts = [
        "127.0.0.1",
        "127.0.0.1:*",
        "localhost",
        "localhost:*",
    ]
    extra_hosts = os.environ.get("NETCHECK_ALLOWED_HOSTS", "").strip()
    if extra_hosts:
        allowed_hosts.extend(h.strip() for h in extra_hosts.split(",") if h.strip())

    allowed_origins = [
        "http://127.0.0.1:*",
        "http://localhost:*",
    ]
    extra_origins = os.environ.get("NETCHECK_ALLOWED_ORIGINS", "").strip()
    if extra_origins:
        allowed_origins.extend(o.strip() for o in extra_origins.split(",") if o.strip())

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )

    mcp = build_mcp_server()
    starlette_app = mcp.streamable_http_app(
        streamable_http_path=endpoint_path,
        transport_security=transport_security,
        host="127.0.0.1",
    )
    return SecretPathGateMiddleware(starlette_app, expected_path=endpoint_path)


def main() -> None:
    app = create_app()
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8787,
        access_log=False,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
