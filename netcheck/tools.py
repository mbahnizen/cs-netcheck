"""Read-only network diagnostic tool implementations."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import re
import struct
import time
from typing import Any
from urllib.parse import urljoin
import weakref

from .safety import (
    COMMAND_TIMEOUT_SECONDS,
    MAX_HTTP_BODY_BYTES,
    MAX_SECTION_BYTES,
    ValidationError,
    cap_section,
    resolve_and_verify,
    run_cmd,
    truncate_text,
    validate_dns_type,
    validate_host_or_ip,
    validate_hostname,
    validate_http_url,
    validate_port,
)

MAX_REDIRECTS = 10
PORT_CHECK_TIMEOUT_SECONDS = 5.0
_DIG_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _get_dig_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _DIG_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(12)
        _DIG_SEMAPHORES[loop] = sem
    return sem

_EXPIRY_OMITTED_TLDS = frozenset({"au", "nz", "ae"})

_NOT_REGISTERED_PATTERNS = (
    re.compile(r"(?im)^\s*no match\b"),
    re.compile(r"(?im)^\s*not found\b"),
    re.compile(r"(?im)^\s*no data found\b"),
    re.compile(r"(?im)^\s*domain not found\b"),
    re.compile(r"(?im)^\s*no entries found\b"),
    re.compile(r"(?im)^\s*no object found\b"),
    re.compile(r"(?im)^\s*the queried object does not exist\b"),
    re.compile(r"(?im)^\s*status:\s*free\s*$"),
    re.compile(r"(?im)^\s*(?:domain\s+)?[a-z0-9._-]+\s+is\s+free\b"),
    re.compile(r"(?im)^\s*no match for\b"),
)

_HOSTNAME_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _tld_of(domain: str | None) -> str:
    if not domain:
        return ""
    parts = domain.strip().lower().rstrip(".").split(".")
    return parts[-1] if parts else ""


def _parse_nominet_uk_whois(raw_text: str) -> dict[str, Any]:
    """Parse Nominet (.uk) indented block WHOIS format."""
    registrar: str | None = None
    statuses: list[str] = []
    expiry: str | None = None
    created: str | None = None
    registry_ns: list[str] = []
    seen_ns: set[str] = set()

    lines = raw_text.splitlines()
    section: str | None = None

    for line in lines:
        stripped = line.strip()
        if not stripped:
            section = None
            continue
        if stripped.startswith("--") or stripped.startswith("*"):
            section = None
            continue

        low = stripped.lower()
        if low == "registrar:":
            section = "registrar"
            continue
        if low == "registration status:":
            section = "status"
            continue
        if low == "relevant dates:":
            section = "dates"
            continue
        if low == "name servers:":
            section = "ns"
            continue
        if low.startswith("whois lookup made at") or low.endswith(":"):
            if low.endswith(":") and not low.startswith(("url:", "registered on:", "expiry date:", "last updated:")):
                section = None
                continue

        if section == "registrar":
            if registrar is None and not low.startswith("url:"):
                registrar = stripped
            continue

        if section == "status":
            if stripped and stripped not in statuses:
                statuses.append(stripped)
            continue

        if section == "dates":
            m_exp = re.match(r"(?i)^Expiry date:\s*(.+)$", stripped)
            if m_exp and expiry is None:
                expiry = m_exp.group(1).strip()
                continue
            m_cre = re.match(r"(?i)^Registered on:\s*(.+)$", stripped)
            if m_cre and created is None:
                created = m_cre.group(1).strip()
                continue

        if section == "ns":
            first_tok = stripped.split()[0].rstrip(".").lower()
            if _HOSTNAME_TOKEN_RE.match(first_tok) and first_tok not in seen_ns:
                seen_ns.add(first_tok)
                registry_ns.append(first_tok)
            continue

    return {
        "registry_ns": registry_ns,
        "registrar": registrar,
        "status": statuses,
        "expiry": expiry,
        "created": created,
        "abuse_email": None,
    }


def _parse_twnic_tw_whois(raw_text: str) -> dict[str, Any]:
    """Parse TWNIC (.tw) WHOIS format."""
    registrar: str | None = None
    statuses: list[str] = []
    expiry: str | None = None
    created: str | None = None
    abuse_email: str | None = None
    registry_ns: list[str] = []
    seen_ns: set[str] = set()

    in_ns = False
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            in_ns = False
            continue

        low = stripped.lower()
        if low.startswith("domain servers in listed order:"):
            in_ns = True
            continue

        if in_ns:
            if ":" in stripped:
                in_ns = False
            else:
                tok = stripped.split()[0].rstrip(".").lower()
                if _HOSTNAME_TOKEN_RE.match(tok) and tok not in seen_ns:
                    seen_ns.add(tok)
                    registry_ns.append(tok)
                continue

        m_reg = re.match(r"(?i)^(?:Registration Service Provider|Registrar(?:\s+Name)?)\s*:\s*(.+)$", stripped)
        if m_reg and registrar is None:
            registrar = m_reg.group(1).strip()
            continue

        m_st = re.match(r"(?i)^(?:Domain Status|Status)\s*:\s*(.+)$", stripped)
        if m_st:
            for item in m_st.group(1).split(","):
                s = item.strip()
                if s and s not in statuses:
                    statuses.append(s)
            continue

        m_exp = re.match(r"(?i)^Record expires on\s+(.+)$", stripped)
        if m_exp and expiry is None:
            expiry = m_exp.group(1).strip()
            continue

        m_cre = re.match(r"(?i)^Record created on\s+(.+)$", stripped)
        if m_cre and created is None:
            created = m_cre.group(1).strip()
            continue

        m_ab = re.match(r"(?i)^(?:Registrar Abuse Contact Email|Abuse Contact Email)\s*:\s*(.+)$", stripped)
        if m_ab and abuse_email is None:
            abuse_email = m_ab.group(1).strip()
            continue

    return {
        "registry_ns": registry_ns,
        "registrar": registrar,
        "status": statuses,
        "expiry": expiry,
        "created": created,
        "abuse_email": abuse_email,
    }


def parse_whois_domain(raw_text: str, domain: str | None = None) -> dict[str, Any]:
    """Extract registry NS, registrar, status, expiry, created date, and abuse email from WHOIS."""
    tld = _tld_of(domain)
    raw_head = [ln.rstrip() for ln in raw_text.splitlines() if ln.strip()][:12]

    # Registry-specific block parsers first
    if tld == "uk":
        parsed = _parse_nominet_uk_whois(raw_text)
    elif tld == "tw":
        parsed = _parse_twnic_tw_whois(raw_text)
    else:
        parsed = {
            "registry_ns": [],
            "registrar": None,
            "status": [],
            "expiry": None,
            "created": None,
            "abuse_email": None,
        }

    # Generic key: value pass fills in anything not already captured (covers .au, .nz, .ae, .com, .ca, .id, .io, etc.)
    registry_ns: list[str] = list(parsed["registry_ns"])
    seen_ns: set[str] = set(registry_ns)
    registrar: str | None = parsed["registrar"]
    statuses: list[str] = list(parsed["status"])
    seen_status: set[str] = {s.lower() for s in statuses}
    expiry: str | None = parsed["expiry"]
    created: str | None = parsed["created"]
    abuse_email: str | None = parsed["abuse_email"]

    ns_re = re.compile(r"^\s*(?:Name Server|nserver|Nameserver|DNS|ns_name_\d+)\s*:\s*(.+?)\s*$", re.I)
    reg_re = re.compile(
        r"^\s*(?:Registrar Name|Registrar|Sponsoring Registrar|Registrar Organization|"
        r"Registration Service Provider|registrar_name)\s*:\s*(.+?)\s*$",
        re.I,
    )
    status_re = re.compile(r"^\s*(?:Domain Status|Status|state|domain_status)\s*:\s*(.+?)\s*$", re.I)
    exp_re = re.compile(
        r"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|"
        r"Expiration Date|Expiry Date|Expiration Time|paid-till|Expire Date|"
        r"Renewal date|domain_datebilleduntil)\s*:\s*(.+?)\s*$",
        re.I,
    )
    created_re = re.compile(
        r"^\s*(?:Creation Date|Created On|Created Date|Created|Registration Time|"
        r"Registered on|domain_dateregistered)\s*:\s*(.+?)\s*$",
        re.I,
    )
    abuse_re = re.compile(
        r"^\s*(?:Registrar Abuse Contact Email|Abuse Contact Email)\s*:\s*(.+?)\s*$",
        re.I,
    )

    for line in raw_text.splitlines():
        if not line.strip() or line.lstrip().startswith(("%", "#")):
            continue

        m = ns_re.match(line)
        if m:
            ns_val = m.group(1).strip().split()[0].rstrip(".").lower()
            if _HOSTNAME_TOKEN_RE.match(ns_val) and ns_val not in seen_ns:
                seen_ns.add(ns_val)
                registry_ns.append(ns_val)
            continue

        if registrar is None:
            m = reg_re.match(line)
            if m and m.group(1).strip():
                registrar = m.group(1).strip()
                continue

        m = status_re.match(line)
        if m:
            raw_st = m.group(1).strip()
            # Split comma-separated EPP codes if there is no URL in the string
            st_items = (
                [p.strip() for p in raw_st.split(",") if p.strip()]
                if ("," in raw_st and "http" not in raw_st.lower())
                else [raw_st]
            )
            for st_val in st_items:
                if st_val and st_val.lower() not in seen_status:
                    seen_status.add(st_val.lower())
                    statuses.append(st_val)
            continue

        if expiry is None:
            m = exp_re.match(line)
            if m and m.group(1).strip():
                expiry = m.group(1).strip()
                continue

        if created is None:
            m = created_re.match(line)
            if m and m.group(1).strip():
                created = m.group(1).strip()
                continue

        if abuse_email is None:
            m = abuse_re.match(line)
            if m and m.group(1).strip():
                abuse_email = m.group(1).strip()
                continue

    # Check not-registered markers only when no registration data was found
    not_registered = False
    if not registrar and not registry_ns and not statuses:
        head_text = "\n".join(raw_head)
        for pat in _NOT_REGISTERED_PATTERNS:
            if pat.search(head_text) or pat.search(raw_text):
                not_registered = True
                break

    expiry_not_published = (not not_registered) and (expiry is None) and (tld in _EXPIRY_OMITTED_TLDS)

    result: dict[str, Any] = {
        "registry_ns": registry_ns,
        "registrar": registrar,
        "status": statuses,
        "expiry": expiry,
        "created": created,
        "abuse_email": abuse_email,
        "not_registered": not_registered,
        "expiry_not_published": expiry_not_published,
    }

    missing_core = (
        not not_registered
        and (
            registrar is None
            or not statuses
            or not registry_ns
            or (expiry is None and not expiry_not_published)
        )
    )
    if missing_core and raw_head:
        result["raw_head"] = raw_head

    return result


def parse_whois_ip(raw_text: str) -> dict[str, Any]:
    """Extract org, netname, country, and CIDR from IP WHOIS output."""
    org: str | None = None
    org_fallback: str | None = None
    descr_fallback: str | None = None
    netname: str | None = None
    country: str | None = None
    cidr: str | None = None
    inetnum_range: str | None = None

    org_name_re = re.compile(r"^\s*(?:OrgName|org-name|Organization|owner)\s*:\s*(.+?)\s*$", re.I)
    org_id_re = re.compile(r"^\s*org\s*:\s*(.+?)\s*$", re.I)
    descr_re = re.compile(r"^\s*descr\s*:\s*(.+?)\s*$", re.I)
    netname_re = re.compile(r"^\s*NetName\s*:\s*(.+?)\s*$", re.I)
    country_re = re.compile(r"^\s*Country\s*:\s*(.+?)\s*$", re.I)
    cidr_re = re.compile(r"^\s*(?:CIDR|route6?)\s*:\s*(.+?)\s*$", re.I)
    inetnum_re = re.compile(r"^\s*(?:inetnum|inet6num|NetRange)\s*:\s*(.+?)\s*$", re.I)

    for line in raw_text.splitlines():
        if not line.strip() or line.lstrip().startswith(("%", "#")):
            continue

        if org is None:
            m = org_name_re.match(line)
            if m and m.group(1).strip():
                org = m.group(1).strip()
                continue
        if org_fallback is None:
            m = org_id_re.match(line)
            if m and m.group(1).strip():
                org_fallback = m.group(1).strip()
                continue
        if descr_fallback is None:
            m = descr_re.match(line)
            if m and m.group(1).strip():
                descr_fallback = m.group(1).strip()
                continue
        if netname is None:
            m = netname_re.match(line)
            if m and m.group(1).strip():
                netname = m.group(1).strip()
                continue
        if country is None:
            m = country_re.match(line)
            if m and m.group(1).strip():
                country = m.group(1).strip().upper()
                continue
        if cidr is None:
            m = cidr_re.match(line)
            if m and m.group(1).strip():
                cidr = m.group(1).strip()
                continue
        if inetnum_range is None:
            m = inetnum_re.match(line)
            if m and m.group(1).strip():
                inetnum_range = m.group(1).strip()
                continue

    if cidr is None and inetnum_range:
        if "/" in inetnum_range:
            cidr = inetnum_range
        elif "-" in inetnum_range:
            parts = [p.strip() for p in inetnum_range.split("-", 1)]
            try:
                start_ip = ipaddress.ip_address(parts[0])
                end_ip = ipaddress.ip_address(parts[1])
                nets = list(ipaddress.summarize_address_range(start_ip, end_ip))
                cidr = ", ".join(str(n) for n in nets)
            except ValueError:
                cidr = inetnum_range
        else:
            cidr = inetnum_range

    return {
        "org": org or descr_fallback or org_fallback,
        "netname": netname,
        "country": country,
        "cidr": cidr,
    }


async def whois_tool(target: str) -> dict[str, Any]:
    """Run read-only WHOIS for a domain name or public IP."""
    normalized, is_ip = validate_host_or_ip(target)
    rc, stdout, stderr, _ = await run_cmd(
        ["whois", "--", normalized],
        timeout=COMMAND_TIMEOUT_SECONDS,
    )
    out_text = stdout.decode("utf-8", errors="replace").strip()
    err_text = stderr.decode("utf-8", errors="replace").strip()

    if rc != 0 and not out_text:
        return cap_section(
            {
                "target": normalized,
                "type": "ip" if is_ip else "domain",
                "error": err_text or f"whois exited with code {rc}",
            }
        )

    clipped, truncated = truncate_text(out_text, max_bytes=MAX_SECTION_BYTES - 1024)
    result: dict[str, Any] = {
        "target": normalized,
        "type": "ip" if is_ip else "domain",
        "output": clipped,
        "truncated": truncated,
        "parsed": parse_whois_ip(out_text) if is_ip else parse_whois_domain(out_text, domain=normalized),
    }
    if err_text:
        result["stderr"] = truncate_text(err_text, max_bytes=512)[0]
    return cap_section(result)


def compute_dnskey_keytag(rdata: str) -> tuple[int, int, int] | None:
    """Compute RFC 4034 key tag from DNSKEY rdata string -> (key_tag, algorithm, flags)."""
    parts = rdata.strip().split()
    if len(parts) < 4:
        return None
    try:
        flags = int(parts[0])
        protocol = int(parts[1])
        algorithm = int(parts[2])
        key_bytes = base64.b64decode("".join(parts[3:]))
    except Exception:
        return None

    wire = struct.pack("!HBB", flags, protocol, algorithm) + key_bytes
    if algorithm == 1:
        if len(wire) < 3:
            return None
        key_tag = (wire[-3] << 8) | wire[-2]
    else:
        ac = 0
        for idx, b in enumerate(wire):
            ac += b if (idx & 1) else (b << 8)
        ac += (ac >> 16) & 0xFFFF
        key_tag = ac & 0xFFFF
    return key_tag, algorithm, flags


def parse_ds_tag_alg(rdata: str) -> tuple[int, int] | None:
    parts = rdata.strip().split()
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return int(parts[0]), int(parts[1])
    return None


def _parse_dig_output(raw_text: str) -> dict[str, Any]:
    status: str | None = None
    flags: set[str] = set()
    answers: list[dict[str, Any]] = []
    authority: list[dict[str, Any]] = []
    section: str | None = None

    status_re = re.compile(r"status:\s*([A-Z0-9_]+)")
    flags_re = re.compile(r"flags:\s*([^;]+);")

    for line in raw_text.splitlines():
        if line.startswith(";; ->>HEADER<<-"):
            m = status_re.search(line)
            if m:
                status = m.group(1)
            continue
        if line.startswith(";; flags:"):
            mf = flags_re.search(line)
            if mf:
                flags = set(mf.group(1).strip().split())
            continue
        if line.startswith(";; ANSWER SECTION:"):
            section = "answer"
            continue
        if line.startswith(";; AUTHORITY SECTION:"):
            section = "authority"
            continue
        if line.startswith(";;"):
            section = None
            continue
        if not line.strip() or line.startswith(";"):
            continue

        parts = line.split(None, 4)
        if len(parts) == 5:
            rec = {
                "name": parts[0],
                "ttl": int(parts[1]) if parts[1].isdigit() else parts[1],
                "class": parts[2],
                "type": parts[3],
                "value": parts[4].strip(),
            }
            if section == "answer":
                answers.append(rec)
            elif section == "authority":
                authority.append(rec)

    return {
        "status": status,
        "flags": sorted(flags),
        "answers": answers,
        "authority": authority,
    }


def _classify_dig_error(out_text: str, err_text: str, server_ip: str, rc: int) -> str:
    combined = f"{out_text}\n{err_text}".lower()
    if "network unreachable" in combined or "host unreachable" in combined or "no route to host" in combined:
        if ":" in server_ip:
            return "no IPv4 address for the nameserver"
        return "network unreachable"
    if "connection refused" in combined:
        return "connection refused"
    if "timed out" in combined or "no servers could be reached" in combined or "communications error" in combined:
        if ":" in server_ip:
            return "no IPv4 address for the nameserver"
        return "timeout"
    if "truncated" in combined:
        return "truncated"
    for line in f"{out_text}\n{err_text}".splitlines():
        cleaned = line.strip().lstrip(";").strip()
        if cleaned and not cleaned.startswith("<<>>") and not cleaned.startswith("("):
            return cleaned[:120]
    return f"dig failed (exit {rc})"


async def _run_dig_once(
    qname: str,
    rtype: str,
    server_ip: str,
    *,
    tcp: bool = False,
    cd: bool = False,
    dig_time: int = 3,
) -> tuple[int, str, str, dict[str, Any]]:
    args = [
        "dig",
        "+noall",
        "+answer",
        "+authority",
        "+comments",
        f"+time={dig_time}",
        "+tries=1",
    ]
    if tcp:
        args.append("+tcp")
    if cd:
        args.append("+cd")
    args.extend([f"@{server_ip}", qname, rtype])

    async with _get_dig_semaphore():
        rc, stdout, stderr, _ = await run_cmd(args, timeout=COMMAND_TIMEOUT_SECONDS)

    out_text = stdout.decode("utf-8", errors="replace")
    err_text = stderr.decode("utf-8", errors="replace").strip()
    parsed = _parse_dig_output(out_text)
    return rc, out_text, err_text, parsed


async def _run_dig(qname: str, rtype: str, server_ip: str, *, cd: bool = False) -> dict[str, Any]:
    """Run dig over UDP and retry once over TCP on timeout or truncation; never return UNKNOWN."""
    try:
        rc, out_text, err_text, parsed = await _run_dig_once(
            qname, rtype, server_ip, tcp=False, cd=cd, dig_time=3
        )
    except TimeoutError:
        rc, out_text, err_text, parsed = -1, "timed out", "", {"status": None, "flags": [], "answers": [], "authority": []}

    needs_tcp_retry = False
    if parsed["status"] is None:
        reason = _classify_dig_error(out_text, err_text, server_ip, rc)
        if reason in ("timeout", "truncated"):
            needs_tcp_retry = True
    elif "tc" in parsed["flags"]:
        needs_tcp_retry = True

    if needs_tcp_retry:
        try:
            rc2, out2, err2, parsed2 = await _run_dig_once(
                qname, rtype, server_ip, tcp=True, cd=cd, dig_time=4
            )
            if parsed2["status"] is not None:
                parsed2["transport"] = "tcp"
                return parsed2
            rc, out_text, err_text, parsed = rc2, out2, err2, parsed2
        except TimeoutError:
            return {"error": "no IPv4 address for the nameserver" if ":" in server_ip else "timeout"}

    if parsed["status"] is None:
        return {"error": _classify_dig_error(out_text, err_text, server_ip, rc)}

    if "tc" in parsed["flags"] and not parsed["answers"]:
        return {"error": "truncated"}

    return parsed


async def dns_query_tool(name: str, rtype: str = "A", server: str | None = None) -> dict[str, Any]:
    """Query DNS records for name/type against an optional public server (default 1.1.1.1)."""
    qname = validate_hostname(name, allow_underscore=True, require_dot=True)
    qtype = validate_dns_type(rtype)

    if server is None or not server.strip():
        server_display = "1.1.1.1"
        server_ip = "1.1.1.1"
    else:
        srv_norm, is_ip = validate_host_or_ip(server)
        server_ip, _ = await resolve_and_verify(srv_norm, 53, is_ip=is_ip)
        server_display = srv_norm if srv_norm == server_ip else f"{srv_norm} ({server_ip})"

    parsed = await _run_dig(qname, qtype, server_ip)
    result: dict[str, Any] = {
        "name": qname,
        "type": qtype,
        "server": server_display,
    }
    result.update(parsed)
    return cap_section(result)


def _extract_values(dig_result: dict[str, Any], expected_type: str | None = None) -> dict[str, Any]:
    if "error" in dig_result:
        return {"error": dig_result["error"]}
    vals = [
        r["value"]
        for r in dig_result.get("answers", [])
        if expected_type is None or r.get("type") == expected_type
    ]
    out: dict[str, Any] = {
        "status": dig_result.get("status"),
        "records": vals,
    }
    if dig_result.get("flags"):
        out["flags"] = dig_result["flags"]
    return out


async def _query_dns_bundle(
    domain: str,
    server_ip: str,
    *,
    is_authoritative: bool = False,
) -> dict[str, Any]:
    """Query DNS record bundle. Resolvers query DS; child authoritative servers query DNSKEY."""
    queries: dict[str, tuple[str, str]] = {
        "NS": (domain, "NS"),
        "A": (domain, "A"),
        "AAAA": (domain, "AAAA"),
        "MX": (domain, "MX"),
        "TXT": (domain, "TXT"),
        "DMARC": (f"_dmarc.{domain}", "TXT"),
        "SOA": (domain, "SOA"),
        "CAA": (domain, "CAA"),
    }
    if is_authoritative:
        queries["DNSKEY"] = (domain, "DNSKEY")
    else:
        queries["DS"] = (domain, "DS")

    keys = list(queries.keys())
    results = await asyncio.gather(
        *(_run_dig(qn, qt, server_ip) for qn, qt in queries.values()),
        return_exceptions=True,
    )

    bundle: dict[str, Any] = {}
    for key, res in zip(keys, results):
        if isinstance(res, Exception):
            bundle[key.lower()] = {"error": str(res)}
            continue
        if key == "TXT":
            txt_info = _extract_values(res, "TXT")
            if "records" in txt_info:
                spf = [v for v in txt_info["records"] if "v=spf1" in v.lower()]
                txt_info["spf"] = spf
            bundle["txt"] = txt_info
        elif key == "DMARC":
            bundle["dmarc"] = _extract_values(res, "TXT")
        elif key == "SOA":
            soa_info = _extract_values(res, "SOA")
            if "records" in soa_info and soa_info["records"]:
                parts = soa_info["records"][0].split()
                if len(parts) >= 3 and parts[2].isdigit():
                    soa_info["serial"] = int(parts[2])
            bundle["soa"] = soa_info
        else:
            bundle[key.lower()] = _extract_values(res, key)

    return bundle


async def _tls_check(domain: str) -> dict[str, Any]:
    """Inspect TLS certificate on port 443 via openssl s_client + x509."""
    connect_ip, _ = await resolve_and_verify(domain, 443, is_ip=False)
    ip_arg = f"[{connect_ip}]:443" if ":" in connect_ip else f"{connect_ip}:443"

    rc, stdout, stderr, _ = await run_cmd(
        [
            "openssl",
            "s_client",
            "-connect",
            ip_arg,
            "-servername",
            domain,
            "-showcerts",
        ],
        timeout=COMMAND_TIMEOUT_SECONDS,
        stdin_data=b"",
    )
    out_text = stdout.decode("utf-8", errors="replace")
    err_text = stderr.decode("utf-8", errors="replace").strip()

    cert_match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        out_text,
        flags=re.S,
    )
    if not cert_match:
        return {
            "connect_ip": connect_ip,
            "error": err_text or f"No TLS certificate presented (openssl exit {rc})",
        }

    verify_match = re.search(r"Verify return code:\s*(.+)", out_text)
    verify_result = verify_match.group(1).strip() if verify_match else None

    pem_bytes = cert_match.group(0).encode("ascii")
    rc2, x_out, x_err, _ = await run_cmd(
        [
            "openssl",
            "x509",
            "-noout",
            "-issuer",
            "-subject",
            "-dates",
            "-ext",
            "subjectAltName",
        ],
        timeout=COMMAND_TIMEOUT_SECONDS,
        stdin_data=pem_bytes,
    )
    if rc2 != 0:
        return {
            "connect_ip": connect_ip,
            "error": x_err.decode("utf-8", errors="replace").strip() or "Failed to parse X.509 certificate",
        }

    x_text = x_out.decode("utf-8", errors="replace")
    issuer: str | None = None
    subject: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    sans: list[str] = []

    in_san = False
    for line in x_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("issuer="):
            issuer = stripped[len("issuer=") :].strip()
            in_san = False
        elif stripped.startswith("subject="):
            subject = stripped[len("subject=") :].strip()
            in_san = False
        elif stripped.startswith("notBefore="):
            not_before = stripped[len("notBefore=") :].strip()
            in_san = False
        elif stripped.startswith("notAfter="):
            not_after = stripped[len("notAfter=") :].strip()
            in_san = False
        elif stripped.startswith("X509v3 Subject Alternative Name:"):
            in_san = True
        elif in_san:
            if not stripped:
                in_san = False
            else:
                for item in stripped.split(","):
                    cleaned = item.strip()
                    if cleaned:
                        sans.append(cleaned)

    return cap_section(
        {
            "connect_ip": connect_ip,
            "issuer": issuer,
            "subject": subject,
            "sans": sans,
            "not_before": not_before,
            "not_after": not_after,
            "verify": verify_result,
        }
    )


def _parse_http_response(raw_bytes: bytes) -> tuple[int | None, dict[str, str], list[tuple[str, str]], bytes]:
    """Parse curl -i output into (status_code, headers_lower_map, header_pairs, body_bytes)."""
    data = raw_bytes
    while True:
        sep_idx = data.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = data.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            return None, {}, [], data

        header_block = data[:sep_idx].decode("iso-8859-1", errors="replace")
        rest = data[sep_idx + sep_len :]
        lines = [ln.rstrip("\r") for ln in header_block.splitlines() if ln.strip()]
        if not lines:
            return None, {}, [], rest

        status_line = lines[0]
        m = re.match(r"^HTTP/\S+\s+(\d{3})\b", status_line)
        status_code = int(m.group(1)) if m else None

        if status_code is not None and 100 <= status_code < 200 and rest.startswith(b"HTTP/"):
            data = rest
            continue

        pairs: list[tuple[str, str]] = []
        headers_lower: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                k_clean = k.strip()
                v_clean = v.strip()
                pairs.append((k_clean, v_clean))
                k_low = k_clean.lower()
                if k_low in headers_lower:
                    headers_lower[k_low] = f"{headers_lower[k_low]}, {v_clean}"
                else:
                    headers_lower[k_low] = v_clean

        return status_code, headers_lower, pairs, rest


async def http_check_tool(url: str, *, include_body: bool = True) -> dict[str, Any]:
    """Perform safe HTTP/HTTPS check via curl with hop-by-hop SSRF validation."""
    current_url, host, port, is_ip = validate_http_url(url)
    initial_url = current_url
    redirect_chain: list[dict[str, Any]] = []
    total_time = 0.0

    final_status: int | None = None
    final_headers: list[tuple[str, str]] = []
    final_body = b""
    body_truncated = False

    max_read_bytes = (16384 + MAX_HTTP_BODY_BYTES + 1) if include_body else 16384

    for hop in range(MAX_REDIRECTS + 1):
        connect_ip, _ = await resolve_and_verify(host, port, is_ip=is_ip)

        args = [
            "curl",
            "-sS",
            "-i",
            "--max-redirs",
            "0",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--connect-timeout",
            "5",
            "--max-time",
            str(int(COMMAND_TIMEOUT_SECONDS)),
        ]
        if not is_ip:
            ip_fmt = f"[{connect_ip}]" if ":" in connect_ip else connect_ip
            args.extend(["--resolve", f"{host}:{port}:{ip_fmt}"])
        args.extend(["--", current_url])

        t0 = time.monotonic()
        rc, stdout, stderr, stream_truncated = await run_cmd(
            args,
            timeout=COMMAND_TIMEOUT_SECONDS,
            max_stdout_bytes=max_read_bytes,
        )
        hop_time = round(time.monotonic() - t0, 3)
        total_time += hop_time

        status_code, headers_lower, header_pairs, body_bytes = _parse_http_response(stdout)
        if status_code is None:
            err_msg = stderr.decode("utf-8", errors="replace").strip()
            return cap_section(
                {
                    "initial_url": initial_url,
                    "final_url": current_url,
                    "redirect_chain": redirect_chain,
                    "total_time_seconds": round(total_time, 3),
                    "error": err_msg or f"curl failed with exit code {rc}",
                }
            )

        location = headers_lower.get("location")
        if status_code in (301, 302, 303, 307, 308) and location:
            next_raw = urljoin(current_url, location)
            redirect_chain.append(
                {
                    "url": current_url,
                    "status": status_code,
                    "location": location,
                    "time_seconds": hop_time,
                }
            )
            if hop >= MAX_REDIRECTS:
                return cap_section(
                    {
                        "initial_url": initial_url,
                        "final_url": current_url,
                        "status": status_code,
                        "redirect_chain": redirect_chain,
                        "total_time_seconds": round(total_time, 3),
                        "error": f"Exceeded maximum redirect limit ({MAX_REDIRECTS})",
                    }
                )
            try:
                current_url, host, port, is_ip = validate_http_url(next_raw)
            except ValidationError as exc:
                return cap_section(
                    {
                        "initial_url": initial_url,
                        "final_url": current_url,
                        "status": status_code,
                        "redirect_chain": redirect_chain,
                        "total_time_seconds": round(total_time, 3),
                        "error": f"Blocked redirect target: {exc}",
                    }
                )
            continue

        final_status = status_code
        final_headers = header_pairs
        final_body = body_bytes[:MAX_HTTP_BODY_BYTES]
        body_truncated = stream_truncated or (len(body_bytes) > MAX_HTTP_BODY_BYTES)
        break

    result: dict[str, Any] = {
        "initial_url": initial_url,
        "final_url": current_url,
        "status": final_status,
        "redirect_chain": redirect_chain,
        "total_time_seconds": round(total_time, 3),
    }

    if include_body:
        headers_dict: dict[str, str | list[str]] = {}
        for k, v in final_headers:
            if k in headers_dict:
                existing = headers_dict[k]
                if isinstance(existing, list):
                    existing.append(v)
                else:
                    headers_dict[k] = [existing, v]
            else:
                headers_dict[k] = v

        result["headers"] = headers_dict
        result["body_preview"] = final_body.decode("utf-8", errors="replace")
        result["body_bytes_returned"] = len(final_body)
        result["body_truncated"] = body_truncated

    return cap_section(result)


async def port_check_tool(host: str, port: int) -> dict[str, Any]:
    """TCP connect-only check with 5 s timeout on allowed ports."""
    valid_port = validate_port(port)
    norm_host, is_ip = validate_host_or_ip(host)
    connect_ip, _ = await resolve_and_verify(norm_host, valid_port, is_ip=is_ip)

    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_ip, valid_port),
            timeout=PORT_CHECK_TIMEOUT_SECONDS,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass
        del reader
        return {
            "host": norm_host,
            "resolved_ip": connect_ip,
            "port": valid_port,
            "open": True,
            "latency_ms": latency_ms,
        }
    except asyncio.TimeoutError:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "host": norm_host,
            "resolved_ip": connect_ip,
            "port": valid_port,
            "open": False,
            "latency_ms": latency_ms,
            "error": f"TCP connect timed out after {int(PORT_CHECK_TIMEOUT_SECONDS)}s",
        }
    except OSError as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "host": norm_host,
            "resolved_ip": connect_ip,
            "port": valid_port,
            "open": False,
            "latency_ms": latency_ms,
            "error": str(exc),
        }


def _evaluate_dnssec(
    dns_1111: dict[str, Any],
    dns_8888: dict[str, Any],
    dns_auth: dict[str, Any],
    *,
    servfail_clears_with_cd: bool,
    fallback_dnskeys: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate DNSSEC status from DS (resolvers), DNSKEY (authoritative), and +cd test."""
    ds_raw: list[str] = []
    for bundle in (dns_1111, dns_8888):
        if isinstance(bundle, dict) and "error" not in bundle:
            recs = (bundle.get("ds") or {}).get("records") or []
            if recs:
                ds_raw = list(recs)
                break

    ds_parsed: list[dict[str, Any]] = []
    ds_tag_algs: set[tuple[int, int]] = set()
    for raw in ds_raw:
        ta = parse_ds_tag_alg(raw)
        if ta:
            ds_tag_algs.add(ta)
            ds_parsed.append({"tag": ta[0], "alg": ta[1], "raw": raw})

    auth_records = dns_auth.get("records") if isinstance(dns_auth.get("records"), dict) else None
    dnskey_entry = (auth_records.get("dnskey") or {}) if auth_records else {}
    dnskey_raw: list[str] = []
    dnskey_checked = False
    if "error" not in dnskey_entry and dnskey_entry.get("status") == "NOERROR":
        dnskey_raw = list(dnskey_entry.get("records") or [])
        dnskey_checked = True
    elif fallback_dnskeys is not None:
        dnskey_raw = list(fallback_dnskeys)
        dnskey_checked = True

    dnskey_tags: list[dict[str, Any]] = []
    dnskey_tag_algs: set[tuple[int, int]] = set()
    for raw in dnskey_raw:
        kt = compute_dnskey_keytag(raw)
        if kt:
            dnskey_tag_algs.add((kt[0], kt[1]))
            dnskey_tags.append({"tag": kt[0], "alg": kt[1], "flags": kt[2]})

    if not ds_parsed:
        if servfail_clears_with_cd:
            return {
                "status": "broken",
                "ds": [],
                "dnskeys": dnskey_tags,
                "servfail_clears_with_cd": True,
                "reasons": ["SERVFAIL at validating resolvers"],
            }
        return {
            "status": "none",
            "ds": [],
            "dnskeys": dnskey_tags,
            "servfail_clears_with_cd": False,
            "reasons": [],
        }

    reasons: list[str] = []
    if dnskey_checked:
        if not dnskey_tags:
            reasons.append("no DNSKEY")
        elif ds_tag_algs and not (ds_tag_algs & dnskey_tag_algs):
            reasons.append("key tag mismatch")
    if servfail_clears_with_cd:
        reasons.append("SERVFAIL at validating resolvers")

    status = "broken" if reasons else "validates"
    return {
        "status": status,
        "ds": ds_parsed,
        "dnskeys": dnskey_tags,
        "servfail_clears_with_cd": servfail_clears_with_cd,
        "reasons": reasons,
    }


async def domain_check_tool(domain: str) -> dict[str, Any]:
    """Run comprehensive read-only domain diagnostics in one call."""
    norm_domain = validate_hostname(domain, allow_underscore=False, require_dot=True)

    async def _safe_whois() -> dict[str, Any]:
        try:
            rc, stdout, stderr, _ = await run_cmd(
                ["whois", "--", norm_domain],
                timeout=COMMAND_TIMEOUT_SECONDS,
            )
            out_text = stdout.decode("utf-8", errors="replace").strip()
            err_text = stderr.decode("utf-8", errors="replace").strip()
            if rc != 0 and not out_text:
                return {"error": err_text or f"whois exited with code {rc}"}
            parsed = parse_whois_domain(out_text, domain=norm_domain)
            return cap_section(parsed)
        except Exception as exc:
            return {"error": str(exc)}

    async def _safe_dns_resolver(server_ip: str) -> dict[str, Any]:
        try:
            return await _query_dns_bundle(norm_domain, server_ip, is_authoritative=False)
        except Exception as exc:
            return {"error": str(exc)}

    async def _safe_tls() -> dict[str, Any]:
        try:
            return await _tls_check(norm_domain)
        except Exception as exc:
            return {"error": str(exc)}

    async def _safe_http(scheme: str) -> dict[str, Any]:
        try:
            return await http_check_tool(f"{scheme}://{norm_domain}/", include_body=False)
        except Exception as exc:
            return {"error": str(exc)}

    whois_res, dns_1111, dns_8888, tls_res, http_res, https_res = await asyncio.gather(
        _safe_whois(),
        _safe_dns_resolver("1.1.1.1"),
        _safe_dns_resolver("8.8.8.8"),
        _safe_tls(),
        _safe_http("http"),
        _safe_http("https"),
    )

    # Detect SERVFAIL at validating resolvers (1.1.1.1 / 8.8.8.8) that clears with +cd
    servfail_clears_with_cd = False
    cd_ns_records: list[str] = []
    resolvers_servfail: list[str] = []
    for srv_ip, bundle in (("1.1.1.1", dns_1111), ("8.8.8.8", dns_8888)):
        if isinstance(bundle, dict) and "error" not in bundle:
            if any((bundle.get(k) or {}).get("status") == "SERVFAIL" for k in ("soa", "a", "ns")):
                resolvers_servfail.append(srv_ip)

    if resolvers_servfail:
        cd_tasks = [_run_dig(norm_domain, "SOA", srv_ip, cd=True) for srv_ip in resolvers_servfail]
        cd_tasks.append(_run_dig(norm_domain, "NS", resolvers_servfail[0], cd=True))
        cd_results = await asyncio.gather(*cd_tasks, return_exceptions=True)
        for res in cd_results[:-1]:
            if isinstance(res, dict) and res.get("status") == "NOERROR":
                servfail_clears_with_cd = True
        ns_cd = cd_results[-1]
        if isinstance(ns_cd, dict) and ns_cd.get("status") == "NOERROR":
            cd_ns_records = [r["value"] for r in ns_cd.get("answers", []) if r.get("type") == "NS"]

    # Determine first authoritative nameserver from DNS NS -> WHOIS registry_ns -> +cd NS
    auth_ns_host: str | None = None
    for candidate_bundle in (dns_1111, dns_8888):
        ns_recs = candidate_bundle.get("ns", {}).get("records", []) if isinstance(candidate_bundle, dict) else []
        if ns_recs:
            auth_ns_host = str(ns_recs[0]).rstrip(".").lower()
            break
    if auth_ns_host is None and isinstance(whois_res, dict):
        reg_ns = whois_res.get("registry_ns") or []
        if reg_ns:
            auth_ns_host = str(reg_ns[0]).rstrip(".").lower()
    if auth_ns_host is None and cd_ns_records:
        auth_ns_host = str(cd_ns_records[0]).rstrip(".").lower()

    if auth_ns_host:
        try:
            valid_ns = validate_hostname(auth_ns_host, allow_underscore=False, require_dot=True)
            auth_ip, all_ips = await resolve_and_verify(valid_ns, 53, is_ip=False)
            has_ipv4 = any(":" not in ip for ip in all_ips)
            if not has_ipv4:
                dns_auth: dict[str, Any] = {
                    "nameserver": valid_ns,
                    "nameserver_ip": auth_ip,
                    "error": "no IPv4 address for the nameserver",
                }
            else:
                auth_records = await _query_dns_bundle(norm_domain, auth_ip, is_authoritative=True)
                dns_auth = {
                    "nameserver": valid_ns,
                    "nameserver_ip": auth_ip,
                    "records": auth_records,
                }
        except Exception as exc:
            dns_auth = {"nameserver": auth_ns_host, "error": str(exc)}
    else:
        dns_auth = {"error": "No authoritative nameserver found"}

    # Fallback DNSKEY check via 1.1.1.1 +cd if DS exists but authoritative DNSKEY couldn't be queried
    fallback_dnskeys: list[str] | None = None
    has_ds = any(
        isinstance(b, dict) and bool((b.get("ds") or {}).get("records"))
        for b in (dns_1111, dns_8888)
    )
    auth_dnskey_ok = (
        isinstance(dns_auth.get("records"), dict)
        and "error" not in (dns_auth["records"].get("dnskey") or {})
        and (dns_auth["records"].get("dnskey") or {}).get("status") == "NOERROR"
    )
    if has_ds and not auth_dnskey_ok:
        dk_res = await _run_dig(norm_domain, "DNSKEY", "1.1.1.1", cd=True)
        if "error" not in dk_res and dk_res.get("status") == "NOERROR":
            fallback_dnskeys = [r["value"] for r in dk_res.get("answers", []) if r.get("type") == "DNSKEY"]

    dnssec_eval = _evaluate_dnssec(
        dns_1111,
        dns_8888,
        dns_auth,
        servfail_clears_with_cd=servfail_clears_with_cd,
        fallback_dnskeys=fallback_dnskeys,
    )

    return {
        "domain": norm_domain,
        "whois": cap_section(whois_res),
        "dns": {
            "1.1.1.1": cap_section(dns_1111),
            "8.8.8.8": cap_section(dns_8888),
            "authoritative": cap_section(dns_auth),
            "dnssec": dnssec_eval,
        },
        "tls": cap_section(tls_res),
        "http": cap_section(http_res),
        "https": cap_section(https_res),
    }
