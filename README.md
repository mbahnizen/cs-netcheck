# cs-netcheck

Read-only network diagnostics MCP server for hosting customer support, built with Python 3 and the official `mcp` SDK over Streamable HTTP transport.

The server listens only on `127.0.0.1:8787` and serves MCP strictly at `/mcp/<secret>`, where `<secret>` is loaded from `~/.config/netcheck/secret` (`chmod 600`, never committed). Every other HTTP path returns `404 Not Found`.

## Output Format

By default, all tools return **compact plain-text lines** (not JSON) to minimize token usage while preserving all support-relevant diagnostic data.

`domain_check`, `whois`, and `http_check` accept an optional `full: bool = false` parameter to return the full structured JSON payload when needed.

## Tools

All tools are strictly read-only.

### `domain_check(domain, full=false)`
Runs a full domain diagnostic in a single call. Each section reports its own error instead of failing the entire call.
- **Compact output (default)**:
  - `whois`: registry-aware parsers for generic EPP/ICANN plus `.au` (auDA), `.uk` (Nominet), `.nz`, `.ae` (aeDA), and `.tw` (TWNIC). Deduplicates status codes (without ICANN URLs), marks registries that omit expiry as `not published by registry`, warns `expires in N days` when under 30 days, prints `whois raw` (first 12 non-empty lines) if a field cannot be parsed, and prints `whois  not registered` (skipping empty sections) for unregistered domains.
  - `dns`: single normalized record set from `1.1.1.1` (`NS`, `A`, `AAAA`, `MX`, `SPF`, `DMARC`, `TXT` showing `ms=` & `google-site-verification` in full, named verification keys, and `+N unnamed tokens` for random tokens without `=`, `SOA` serial, `DNSSEC`, and grouped `CAA`). Queries automatically retry once over TCP on timeout or truncation and always report the real error reason instead of `UNKNOWN`.
  - `DNSSEC`: queries `DS` at validating resolvers (`1.1.1.1`, `8.8.8.8`) and `DNSKEY` at the child authoritative server (never `DS` at the child authoritative server), validates RFC 4034 key tags, and checks `+cd` on `SERVFAIL` to distinguish `none (no DS)`, `signed, validates (DS <tag> <alg>, DNSKEY present)`, and `BROKEN: DS at registry (...) but ...`.
  - `differs`: shown only when `8.8.8.8`, the first authoritative nameserver, or WHOIS registry NS actually differs from `1.1.1.1` (identical non-`NOERROR` statuses across all resolvers are not repeated). Annotates SOA-only diffs with `(likely caching lag)` and A/AAAA diffs on CDN/cloud DNS providers (Cloudflare, AWS Route 53, Akamai, Google Cloud DNS, Azure) with `(rotating answers, normal for this provider)`.
  - `tls`: subject CN, short issuer, SANs (up to 20, then `+N more`), expiry date with days remaining, verify result, and an explicit warning if the certificate does not cover the domain.
  - `http` / `https`: status, redirect chain joined with `->`, final URL if different, and total time.
- **Full output (`full=true`)**: complete JSON across all three DNS servers, parsed WHOIS, DNSSEC evaluation, TLS metadata, and HTTP/HTTPS timing.

### `dns_query(name, type="A", server=None)`
Queries DNS records via `dig` (with single TCP retry on timeout or truncation) for a validated hostname (including underscore labels such as `_dmarc.example.com`) and an allowed read-only record type (`A`, `AAAA`, `CAA`, `CNAME`, `DNSKEY`, `DS`, `HTTPS`, `MX`, `NAPTR`, `NS`, `PTR`, `SOA`, `SPF`, `SRV`, `SVCB`, `TLSA`, `TXT`). Defaults to `1.1.1.1` when `server` is omitted.

### `whois(target, full=false)`
Runs `whois` for a validated public domain name or public IP address.
- **Compact output (default)**:
  - Domain: registrar, deduplicated status codes, creation date, expiry date (or `not published by registry`), registrar abuse email, and registry NS (or `not registered`, plus `whois raw` fallback when fields cannot be parsed).
  - IP: `org`, `netname`, `country`, and `cidr`.
- **Full output (`full=true`)**: JSON containing parsed fields and truncated raw WHOIS output.

### `http_check(url, full=false)`
Fetches a validated public `http://` or `https://` URL via `curl` with manual hop-by-hop redirect following (up to 10 hops) and IP pinning (`--resolve`).
- **Compact output (default)**: status and redirect chain, selected headers only (`server`, `location`, `content-type`, `cache-control`, `x-powered-by`, `cf-ray`, `x-litespeed-cache`, and `set-cookie` names without values), and the first 1 KB of the response body.
- **Full output (`full=true`)**: JSON containing all response headers and the first 2 KB of the response body.

### `port_check(host, port)`
Performs a TCP connect-only check (5 s timeout) against a validated public host or IP. Only the following ports are allowed:
`21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 2083, 2087, 3306`.
Returns host, resolved IP, port, open/closed status, latency, and error (if any).

## Safety Rules

- **No shell execution**: every subprocess uses list arguments (`create_subprocess_exec`), never `shell=True`. No `nmap` or arbitrary commands.
- **Strict input validation**: hostnames are validated and converted from IDN to ASCII punycode; IPs are parsed with Python's `ipaddress` module; leading `-` arguments are rejected.
- **SSRF protection**: loopback/localhost, private, reserved, link-local, multicast, unspecified, and CGNAT (`100.64.0.0/10`) addresses are refused — including hostnames that resolve to them and HTTP redirect targets.
- **Resource limits**: 10 s timeout per command, 30 s timeout per tool call, at most 8 KB output per section, and a sliding-window rate limit of 30 calls per minute.
- **Audit logging**: every call (`time`, `tool`, `arguments`) is appended as JSONL to `~/.local/state/netcheck/calls.log` with automatic log rotation (`5 MB` × 5 backups). The endpoint secret is never logged.
- **Transport security**: bound strictly to `127.0.0.1:8787`, exact constant-time secret path match, and DNS rebinding `Host`/`Origin` validation.

## Configuration

Only loopback hosts and origins are allowed by default. When the server sits behind a reverse proxy on a public hostname, allow that hostname and your MCP client's origin with environment variables (comma-separated):

- `NETCHECK_ALLOWED_HOSTS`: extra `Host` values, for example `your-server.example.com,your-server.example.com:*`
- `NETCHECK_ALLOWED_ORIGINS`: extra `Origin` values, for example `https://your-server.example.com,https://client.example.com`

## Tests

Run the completeness and compaction quality check:

```bash
~/cs-netcheck/.venv/bin/python -m unittest discover -s ~/cs-netcheck/tests -v
```

## Service Management

The server runs under systemd as `netcheck.service` (`Restart=always`).

```bash
# Check status
sudo systemctl status netcheck

# Restart after updates or config changes
sudo systemctl restart netcheck

# View service logs
sudo journalctl -u netcheck -n 50 --no-pager

# View call audit log
tail -n 20 ~/.local/state/netcheck/calls.log
```

## Print Connector URL (on VPS only)

```bash
echo "https://your-server.example.com/mcp/$(cat ~/.config/netcheck/secret)"
```
