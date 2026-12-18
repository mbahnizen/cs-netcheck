"""Compact plain-text formatters for read-only network diagnostics."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from .safety import MAX_SECTION_BYTES, truncate_text

COMPACT_HTTP_BODY_BYTES = 1024
MAX_SANS_DISPLAY = 20

_IMPORTANT_HTTP_HEADERS = (
    "server",
    "location",
    "content-type",
    "cache-control",
    "x-powered-by",
    "cf-ray",
    "x-litespeed-cache",
)

_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%SZ",
    "%Y-%m-%d",
    "%d-%b-%Y",
    "%Y.%m.%d",
    "%b %d %H:%M:%S %Y GMT",
    "%b  %d %H:%M:%S %Y GMT",
)

_VALID_TXT_KEY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RANDOM_TOKEN_CHARS = set("/+*!$%#")

_ROTATING_DNS_SUFFIXES = (
    ".ns.cloudflare.com",
    ".cloudflare.net",
    ".akam.net",
    ".akamaiedge.net",
    ".akadns.net",
    ".googledomains.com",
    ".google.com",
    ".azure-dns.com",
    ".azure-dns.net",
    ".azure-dns.org",
    ".azure-dns.info",
)


def parse_utc_datetime(raw: str | None) -> datetime | None:
    """Parse common WHOIS and OpenSSL date formats into a UTC datetime."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = re.sub(r"\s+", " ", raw.strip())
    # Strip trailing timezone annotation like "(UTC+8)" or "(UTC)"
    cleaned = re.sub(r"\s*\(UTC[+-]?\d*(?::\d+)?\)\s*$", "", cleaned, flags=re.I)

    try:
        iso_candidate = cleaned.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def format_expiry_date(raw: str | None, *, always_days: bool = False, warn_under_days: int = 30) -> str:
    """Format expiry date as YYYY-MM-DD, with days remaining when requested or < warn_under_days."""
    if not raw:
        return "-"
    dt = parse_utc_datetime(raw)
    if dt is None:
        return raw.strip()
    date_str = dt.strftime("%Y-%m-%d")
    now = datetime.now(timezone.utc)
    days_left = (dt - now).days

    if always_days:
        if days_left < 0:
            return f"{date_str} (expired {abs(days_left)} days ago)"
        return f"{date_str} ({days_left} days)"

    if days_left < 0:
        return f"{date_str} (expired {abs(days_left)} days ago)"
    if days_left < warn_under_days:
        return f"{date_str} (expires in {days_left} days)"
    return date_str


def format_iso_date(raw: str | None) -> str:
    if not raw:
        return "-"
    dt = parse_utc_datetime(raw)
    return dt.strftime("%Y-%m-%d") if dt is not None else raw.strip()


def clean_whois_statuses(statuses: list[str] | None) -> list[str]:
    """Keep status codes/phrases without ICANN URLs, deduplicated case-insensitively."""
    if not statuses:
        return []
    result: list[str] = []
    seen_lower: set[str] = set()
    for entry in statuses:
        text = str(entry).strip()
        if not text:
            continue
        # Remove trailing URLs (e.g. https://icann.org/epp#clientTransferProhibited)
        text = re.sub(r"\s+https?://\S+", "", text).strip()
        if not text:
            continue
        low = text.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            result.append(text)
    return result


def unquote_txt(raw: str) -> str:
    """Join dig multi-string quoted TXT chunks and strip surrounding quotes."""
    s = raw.strip()
    if '"' in s:
        parts = re.findall(r'"((?:\\.|[^"\\])*)"', s)
        if parts:
            joined = "".join(parts)
            return joined.replace('\\"', '"').replace("\\\\", "\\").strip()
    return s.strip('"').strip()


def is_important_txt(txt_value: str) -> bool:
    """Return True for ms= and google-site-verification TXT records."""
    low = unquote_txt(txt_value).lower()
    return low.startswith("ms=") or low.startswith("google-site-verification=")


def classify_other_txt(txt_value: str) -> tuple[str, str | None]:
    """Classify a non-SPF/DMARC/ms/google TXT record as ('named', key) or ('unnamed', None).

    Keys without '=' that look random (>25 chars or containing /+*!$%#) are counted
    as unnamed tokens rather than listed by name.
    """
    val = unquote_txt(txt_value)
    if not val:
        return "unnamed", None

    # Pattern like ZOOM_verify_<token>
    m_verify = re.match(r"^([A-Za-z0-9-]+_verify)_[A-Za-z0-9._-]+$", val)
    if m_verify:
        return "named", m_verify.group(1)

    # Genuine key=value (non-empty clean key and non-empty value, not trailing base64 '=')
    if "=" in val:
        left, right = val.split("=", 1)
        left_s = left.strip()
        right_s = right.strip()
        if left_s and right_s and _VALID_TXT_KEY_RE.match(left_s):
            if "." in left_s and len(left_s) > 36:
                left_s = left_s.split(".", 1)[0]
            return "named", left_s

    # Genuine key:value (not URL, clean short key)
    if ":" in val and not val.lower().startswith(("http://", "https://")):
        left, right = val.split(":", 1)
        left_s = left.strip()
        if left_s and right.strip() and _VALID_TXT_KEY_RE.match(left_s) and len(left_s) <= 25:
            return "named", left_s

    # No '=': random-looking tokens (>25 chars or special chars) become unnamed tokens
    if len(val) > 25 or any(ch in _RANDOM_TOKEN_CHARS for ch in val):
        return "unnamed", None

    first_tok = val.split()[0]
    if len(first_tok) > 25 or any(ch in _RANDOM_TOKEN_CHARS for ch in first_tok):
        return "unnamed", None
    return "named", first_tok


def extract_txt_key(txt_value: str) -> str | None:
    """Return key name for named other TXT records, or None for unnamed random tokens."""
    kind, key = classify_other_txt(txt_value)
    return key if kind == "named" else None


def normalize_hostname_val(val: str) -> str:
    s = val.strip().lower()
    if s != ".":
        s = s.rstrip(".")
    return s


def is_rotating_dns_provider(nameservers: list[str]) -> bool:
    """Return True if any NS belongs to Cloudflare, Route 53, Akamai, Google Cloud DNS, or Azure."""
    for ns in nameservers:
        h = normalize_hostname_val(ns)
        if ".awsdns-" in h:
            return True
        if any(h.endswith(sfx) for sfx in _ROTATING_DNS_SUFFIXES):
            return True
    return False


def normalize_ds_record(raw: str) -> str:
    parts = raw.strip().split()
    if len(parts) >= 4:
        return f"{parts[0]} {parts[1]} {parts[2]} {''.join(parts[3:]).upper()}"
    return re.sub(r"\s+", " ", raw.strip()).upper()


def parse_caa_record(raw: str) -> tuple[str, str]:
    """Parse '<flags> <tag> "<value>"' into (tag_lower, value_unquoted_lower)."""
    parts = raw.strip().split(None, 2)
    if len(parts) == 3:
        tag = parts[1].strip().lower()
        val = unquote_txt(parts[2]).lower()
        return tag, val
    return "other", unquote_txt(raw).lower()


def normalize_record_list(rtype: str, records: list[str]) -> list[str]:
    """Normalize a list of DNS record values for order-insensitive comparison."""
    rt = rtype.lower()
    out: list[str] = []
    for rec in records:
        if rt == "ns":
            out.append(normalize_hostname_val(rec))
        elif rt in ("a", "aaaa"):
            out.append(rec.strip().lower())
        elif rt == "mx":
            parts = rec.strip().split(None, 1)
            if len(parts) == 2:
                out.append(f"{parts[0]} {normalize_hostname_val(parts[1])}")
            else:
                out.append(normalize_hostname_val(rec))
        elif rt in ("txt", "dmarc"):
            out.append(unquote_txt(rec))
        elif rt == "soa":
            parts = rec.strip().split()
            if len(parts) >= 3 and parts[2].isdigit():
                out.append(parts[2])
            else:
                out.append(re.sub(r"\s+", " ", rec.strip().lower()))
        elif rt == "ds":
            out.append(normalize_ds_record(rec))
        elif rt == "caa":
            tag, val = parse_caa_record(rec)
            out.append(f"{tag} {val}")
        else:
            out.append(rec.strip())

    if rt == "mx":
        def _mx_sort_key(item: str) -> tuple[int, str]:
            p = item.split(None, 1)
            return (int(p[0]) if p and p[0].isdigit() else 999999, p[1] if len(p) > 1 else item)
        return sorted(set(out), key=_mx_sort_key)

    return sorted(set(out))


def format_caa_grouped(raw_records: list[str]) -> str:
    if not raw_records:
        return "-"
    grouped: dict[str, list[str]] = {}
    for rec in raw_records:
        tag, val = parse_caa_record(rec)
        grouped.setdefault(tag, [])
        if val not in grouped[tag]:
            grouped[tag].append(val)

    order = ["issue", "issuewild", "iodef"]
    ordered_tags = [t for t in order if t in grouped] + sorted(t for t in grouped if t not in order)
    parts: list[str] = []
    for tag in ordered_tags:
        vals = sorted(grouped[tag])
        parts.append(f"{tag} {', '.join(vals)}")
    return " | ".join(parts)


def format_txt_compact(all_txt_records: list[str]) -> tuple[str, str]:
    """Split apex TXT records into (spf_display, other_txt_display)."""
    spf_recs: list[str] = []
    important_recs: list[str] = []
    named_keys: list[str] = []
    named_count = 0
    unnamed_count = 0

    for raw in all_txt_records:
        val = unquote_txt(raw)
        if "v=spf1" in val.lower():
            spf_recs.append(val)
        elif is_important_txt(val):
            important_recs.append(val)
        else:
            kind, key = classify_other_txt(val)
            if kind == "named" and key:
                named_count += 1
                named_keys.append(key)
            else:
                unnamed_count += 1

    spf_recs = sorted(set(spf_recs))
    important_recs = sorted(set(important_recs))
    unique_named_keys = sorted(set(named_keys))

    spf_str = " | ".join(spf_recs) if spf_recs else "-"

    extra_chunks: list[str] = []
    if named_count > 0:
        extra_chunks.append(f"+{named_count} other: {', '.join(unique_named_keys)}")
    if unnamed_count > 0:
        extra_chunks.append(f"+{unnamed_count} unnamed tokens")

    parts: list[str] = []
    if important_recs:
        parts.append(", ".join(important_recs))
    if extra_chunks:
        joined_extra = "; ".join(extra_chunks)
        if important_recs:
            parts.append(f"({joined_extra})")
        else:
            parts.append(joined_extra)

    txt_str = " ".join(parts) if parts else "-"
    return spf_str, txt_str


def _extract_dn_field(dn: str | None, key: str) -> str | None:
    if not dn:
        return None
    m = re.search(rf"(?:^|,\s*){re.escape(key)}\s*=\s*([^,]+)", dn)
    return m.group(1).strip() if m else None


def format_short_issuer(issuer_dn: str | None) -> str:
    if not issuer_dn:
        return "-"
    cn = _extract_dn_field(issuer_dn, "CN")
    org = _extract_dn_field(issuer_dn, "O")
    if cn and org:
        if org.lower() in cn.lower() or len(cn) >= 16:
            return cn
        return f"{org} {cn}"
    return cn or org or issuer_dn.strip()


def format_subject_cn(subject_dn: str | None) -> str:
    if not subject_dn:
        return "-"
    return _extract_dn_field(subject_dn, "CN") or subject_dn.strip()


def cert_covers_domain(domain: str, sans: list[str], subject_cn: str | None) -> bool:
    """Check RFC 6125 hostname coverage against DNS SANs (or CN if SANs empty)."""
    target = domain.strip().lower().rstrip(".")
    candidates: list[str] = []
    for san in sans:
        s = san.strip()
        if s.upper().startswith("DNS:"):
            candidates.append(s[4:].strip().lower().rstrip("."))
    if not candidates and subject_cn:
        candidates.append(subject_cn.strip().lower().rstrip("."))

    for pat in candidates:
        if pat == target:
            return True
        if pat.startswith("*.") and len(pat) > 2:
            suffix = pat[2:]
            if target.endswith("." + suffix):
                left = target[: -(len(suffix) + 1)]
                if left and "." not in left:
                    return True
    return False


def format_http_chain(info: dict[str, Any]) -> str:
    """Format HTTP/HTTPS status, redirect chain as '->', final URL if different, and total time."""
    chain = info.get("redirect_chain") or []
    parts: list[str] = []
    for hop in chain:
        st = hop.get("status")
        loc = hop.get("location") or ""
        parts.append(f"{st} -> {loc}")

    total_t = info.get("total_time_seconds")
    time_str = f"{total_t:.2f}s" if isinstance(total_t, (int, float)) else ""

    if "error" in info:
        prefix = " -> ".join(parts) + " -> " if parts else ""
        suffix = f" ({time_str})" if time_str else ""
        return f"{prefix}error: {info['error']}{suffix}"

    status = info.get("status")
    parts.append(str(status) if status is not None else "-")
    line = " -> ".join(parts)

    initial_url = info.get("initial_url")
    final_url = info.get("final_url")
    if final_url and initial_url and final_url != initial_url and (not chain or chain[-1].get("location") != final_url):
        line += f" ({final_url})"

    if time_str:
        line += f" {time_str}"
    return line


def _format_dns_entry_value(rtype: str, entry: dict[str, Any]) -> str:
    if "error" in entry:
        return f"error: {entry['error']}"
    status = entry.get("status")
    if not status:
        return "error: no DNS response"
    records = entry.get("records") or []
    if status != "NOERROR":
        if records:
            norm = normalize_record_list(rtype, records)
            return f"{status} ({', '.join(norm)})"
        return status
    if not records:
        return "-"
    rt = rtype.lower()
    if rt == "soa":
        serial = entry.get("serial")
        if serial is not None:
            return f"serial {serial}"
        return ", ".join(normalize_record_list("soa", records))
    if rt == "caa":
        return format_caa_grouped(records)
    if rt == "txt":
        spf_s, txt_s = format_txt_compact(records)
        if spf_s != "-" and txt_s != "-":
            return f"SPF {spf_s} | {txt_s}"
        return spf_s if spf_s != "-" else txt_s
    if rt == "ds":
        return ", ".join(normalize_record_list("ds", records))
    return ", ".join(normalize_record_list(rt, records))


def _format_dnssec_line(dns_sec: dict[str, Any], d1: dict[str, Any]) -> str:
    ev = dns_sec.get("dnssec")
    if isinstance(ev, dict):
        status = ev.get("status")
        ds_list = ev.get("ds") or []
        tags_str = ", ".join(f"{item['tag']} {item['alg']}" for item in ds_list)
        if status == "none":
            ds_entry = d1.get("ds") or {}
            if "error" in ds_entry:
                return f"error: {ds_entry['error']}"
            st = ds_entry.get("status")
            if st and st != "NOERROR":
                return st
            return "none (no DS)"
        if status == "validates":
            return f"signed, validates (DS {tags_str}, DNSKEY present)"
        if status == "broken":
            reasons = ", ".join(ev.get("reasons") or ["validation failed"])
            if tags_str:
                return f"BROKEN: DS at registry ({tags_str}) but {reasons}"
            return f"BROKEN: {reasons}"

    # Fallback if dnssec eval dict not present
    ds_entry = d1.get("ds") or {}
    if "error" in ds_entry:
        return f"error: {ds_entry['error']}"
    st = ds_entry.get("status")
    if st and st != "NOERROR":
        return st
    ds_norm = normalize_record_list("ds", ds_entry.get("records") or [])
    if ds_norm:
        return f"signed (DS {', '.join(ds_norm)})"
    return "none (no DS)"


def _is_nxdomain_everywhere(d1: dict[str, Any], d8: dict[str, Any]) -> bool:
    for b in (d1, d8):
        if not isinstance(b, dict) or "error" in b:
            return False
        for k in ("ns", "a", "soa"):
            if (b.get(k) or {}).get("status") != "NXDOMAIN":
                return False
    return True


def _has_any_dns_records(bundle: dict[str, Any]) -> bool:
    if not isinstance(bundle, dict) or "error" in bundle:
        return False
    for k in ("ns", "a", "aaaa", "mx", "txt", "dmarc", "soa", "ds", "caa"):
        if (bundle.get(k) or {}).get("records"):
            return True
    return False


def format_domain_check_compact(data: dict[str, Any]) -> str:
    """Format full domain_check dict into compact plain-text lines."""
    domain = data.get("domain", "")
    lines: list[str] = [f"domain {domain}"]

    whois_sec = data.get("whois") or {}
    dns_sec = data.get("dns") or {}
    d1 = dns_sec.get("1.1.1.1") or {}
    d8 = dns_sec.get("8.8.8.8") or {}
    dauth_wrap = dns_sec.get("authoritative") or {}
    auth_ns_name = dauth_wrap.get("nameserver")
    dauth = dauth_wrap.get("records") if isinstance(dauth_wrap.get("records"), dict) else None

    # Not registered check: print one line 'whois  not registered' and skip empty sections
    is_not_reg = bool(whois_sec.get("not_registered")) or _is_nxdomain_everywhere(d1, d8)
    if is_not_reg and not _has_any_dns_records(d1) and not _has_any_dns_records(d8):
        lines.append("whois  not registered")
        return "\n".join(lines)

    # 1. WHOIS
    if "error" in whois_sec:
        lines.append(f"whois  error: {whois_sec['error']}")
    elif whois_sec.get("not_registered"):
        lines.append("whois  not registered")
    else:
        registrar = whois_sec.get("registrar") or "-"
        statuses = clean_whois_statuses(whois_sec.get("status"))
        status_str = ", ".join(statuses) if statuses else "-"
        if whois_sec.get("expiry_not_published"):
            expiry_str = "not published by registry"
        else:
            expiry_str = format_expiry_date(whois_sec.get("expiry"), always_days=False, warn_under_days=30)
        reg_ns = sorted({normalize_hostname_val(n) for n in (whois_sec.get("registry_ns") or []) if n})
        reg_ns_str = ", ".join(reg_ns) if reg_ns else "-"
        lines.append(
            f"whois  registrar {registrar} | status {status_str} | expires {expiry_str} | registry NS {reg_ns_str}"
        )
        raw_head = whois_sec.get("raw_head") or []
        if raw_head:
            lines.append("whois raw")
            for rline in raw_head[:12]:
                lines.append(f"  {rline}")

    # 2. DNS
    auth_label = f"authoritative {auth_ns_name}" if auth_ns_name else "authoritative NS"
    lines.append(f"dns    (1.1.1.1; 8.8.8.8 and {auth_label} agree unless listed under \"differs\")")

    if "error" in d1:
        lines.append(f"  1.1.1.1 error: {d1['error']}")
    else:
        for label, key in (("NS", "ns"), ("A", "a"), ("AAAA", "aaaa"), ("MX", "mx")):
            entry = d1.get(key) or {}
            lines.append(f"  {label:<5} {_format_dns_entry_value(key, entry)}")

        txt_entry = d1.get("txt") or {}
        if "error" in txt_entry:
            lines.append(f"  SPF   error: {txt_entry['error']}")
            lines.append(f"  TXT   error: {txt_entry['error']}")
        elif txt_entry.get("status") != "NOERROR":
            st = txt_entry.get("status") or "error: no DNS response"
            lines.append(f"  SPF   {st}")
            lines.append(f"  TXT   {st}")
        else:
            spf_str, txt_str = format_txt_compact(txt_entry.get("records") or [])
            lines.append(f"  SPF   {spf_str}")
            lines.append(f"  TXT   {txt_str}")

        dmarc_entry = d1.get("dmarc") or {}
        lines.append(f"  DMARC {_format_dns_entry_value('dmarc', dmarc_entry)}")

        soa_entry = d1.get("soa") or {}
        lines.append(f"  SOA   {_format_dns_entry_value('soa', soa_entry)}")

        lines.append(f"  DNSSEC {_format_dnssec_line(dns_sec, d1)}")

        caa_entry = d1.get("caa") or {}
        lines.append(f"  CAA   {_format_dns_entry_value('caa', caa_entry)}")

    # Gather NS list for rotating CDN/cloud DNS detection
    all_ns_hosts: list[str] = []
    if isinstance(d1, dict) and "error" not in d1:
        all_ns_hosts.extend((d1.get("ns") or {}).get("records") or [])
    if isinstance(whois_sec, dict) and "error" not in whois_sec:
        all_ns_hosts.extend(whois_sec.get("registry_ns") or [])
    rotating_provider = is_rotating_dns_provider(all_ns_hosts)

    differs: list[str] = []

    # Compare registry NS (whois) vs DNS NS (1.1.1.1)
    if "error" not in whois_sec and "error" not in d1:
        reg_ns_norm = sorted({normalize_hostname_val(n) for n in (whois_sec.get("registry_ns") or []) if n})
        dns_ns_entry = d1.get("ns") or {}
        dns_ns_norm = normalize_record_list("ns", dns_ns_entry.get("records") or [])
        if reg_ns_norm and dns_ns_norm and reg_ns_norm != dns_ns_norm:
            differs.append(
                f"registry NS ({', '.join(reg_ns_norm)}) != DNS NS ({', '.join(dns_ns_norm)})"
            )

    # Compare 8.8.8.8 and authoritative against 1.1.1.1
    def _compare_server(srv_label: str, other_bundle: dict[str, Any] | None, *, is_auth: bool = False) -> None:
        if other_bundle is None:
            if is_auth and "error" in dauth_wrap:
                differs.append(f"{srv_label} error: {dauth_wrap['error']}")
            return
        if "error" in other_bundle:
            differs.append(f"{srv_label} error: {other_bundle['error']}")
            return

        check_list = [
            ("NS", "ns"),
            ("A", "a"),
            ("AAAA", "aaaa"),
            ("MX", "mx"),
            ("TXT", "txt"),
            ("DMARC", "dmarc"),
            ("SOA", "soa"),
            ("CAA", "caa"),
        ]
        if not is_auth:
            check_list.append(("DS", "ds"))

        # If every single queried record failed with the identical error on this server, collapse to 1 line
        errors_seen = {
            (other_bundle.get(key) or {}).get("error")
            for _, key in check_list
            if "error" in (other_bundle.get(key) or {})
        }
        all_errored = all("error" in (other_bundle.get(key) or {}) for _, key in check_list)
        if all_errored and len(errors_seen) == 1:
            only_err = next(iter(errors_seen))
            differs.append(f"{srv_label} all queries failed ({only_err})")
            return

        srv_diffs: list[tuple[str, str]] = []  # (key, formatted_line)
        for label, key in check_list:
            e1 = d1.get(key) or {} if "error" not in d1 else {}
            e2 = other_bundle.get(key) or {}

            if "error" in e2:
                e1_err = e1.get("error") if isinstance(e1, dict) else None
                if e1_err != e2["error"]:
                    srv_diffs.append((key, f"{srv_label} {label} error: {e2['error']}"))
                continue

            st1 = e1.get("status") if "error" not in e1 else None
            st2 = e2.get("status")

            r1 = normalize_record_list(key, e1.get("records") or []) if "error" not in e1 else []
            r2 = normalize_record_list(key, e2.get("records") or [])

            # Same status & same records (including same non-NOERROR like NXDOMAIN/SERVFAIL) -> not a diff
            if st1 == st2 and r1 == r2:
                continue

            val_str = _format_dns_entry_value(key, e2)
            note = ""
            if (
                key in ("a", "aaaa")
                and rotating_provider
                and st1 == "NOERROR"
                and st2 == "NOERROR"
                and r1
                and r2
            ):
                note = " (rotating answers, normal for this provider)"
            srv_diffs.append((key, f"{srv_label} {label} {val_str}{note}"))

        # If ONLY SOA serial differs for this server, annotate with (likely caching lag)
        if len(srv_diffs) == 1 and srv_diffs[0][0] == "soa":
            e1_soa = d1.get("soa") or {}
            e2_soa = other_bundle.get("soa") or {}
            if e1_soa.get("status") == "NOERROR" and e2_soa.get("status") == "NOERROR":
                srv_diffs[0] = ("soa", srv_diffs[0][1] + " (likely caching lag)")

        for _, line in srv_diffs:
            differs.append(line)

    _compare_server("8.8.8.8", d8, is_auth=False)
    _compare_server(auth_label, dauth, is_auth=True)

    if differs:
        lines.append("differs")
        for dline in differs:
            lines.append(f"  {dline}")

    # 3. TLS
    tls_sec = data.get("tls") or {}
    if "error" in tls_sec:
        lines.append(f"tls    error: {tls_sec['error']}")
    else:
        cn = format_subject_cn(tls_sec.get("subject"))
        issuer = format_short_issuer(tls_sec.get("issuer"))
        raw_sans = tls_sec.get("sans") or []
        clean_sans = [s[4:].strip() if s.upper().startswith("DNS:") else s.strip() for s in raw_sans]
        if not clean_sans:
            sans_str = "-"
        elif len(clean_sans) > MAX_SANS_DISPLAY:
            extra = len(clean_sans) - MAX_SANS_DISPLAY
            sans_str = ", ".join(clean_sans[:MAX_SANS_DISPLAY]) + f" (+{extra} more)"
        else:
            sans_str = ", ".join(clean_sans)

        expires_str = format_expiry_date(tls_sec.get("not_after"), always_days=True)
        verify_raw = tls_sec.get("verify") or ""
        verify_str = "ok" if verify_raw.strip().startswith("0 (ok)") else (verify_raw.strip() or "-")

        covers = cert_covers_domain(domain, raw_sans, cn if cn != "-" else None)
        coverage_note = "" if covers else f" | WARNING: cert does not cover {domain}"
        lines.append(
            f"tls    CN {cn} | issuer {issuer} | SANs {sans_str} | expires {expires_str} | verify {verify_str}{coverage_note}"
        )

    # 4. HTTP / HTTPS
    http_sec = data.get("http") or {}
    https_sec = data.get("https") or {}
    lines.append(f"http   {format_http_chain(http_sec)}")
    lines.append(f"https  {format_http_chain(https_sec)}")

    out, _ = truncate_text("\n".join(lines), max_bytes=MAX_SECTION_BYTES)
    return out


def format_whois_compact(data: dict[str, Any]) -> str:
    """Format whois_tool dict into compact plain-text lines."""
    target = data.get("target", "")
    wtype = data.get("type", "domain")
    if "error" in data:
        return f"whois {target}\nerror: {data['error']}"

    parsed = data.get("parsed") or {}
    if wtype == "ip":
        org = parsed.get("org") or "-"
        netname = parsed.get("netname") or "-"
        country = parsed.get("country") or "-"
        cidr = parsed.get("cidr") or "-"
        return (
            f"whois {target} (IP)\n"
            f"org {org} | netname {netname} | country {country} | cidr {cidr}"
        )

    if parsed.get("not_registered"):
        return f"whois {target}\nnot registered"

    registrar = parsed.get("registrar") or "-"
    statuses = clean_whois_statuses(parsed.get("status"))
    status_str = ", ".join(statuses) if statuses else "-"
    created_str = format_iso_date(parsed.get("created"))
    if parsed.get("expiry_not_published"):
        expiry_str = "not published by registry"
    else:
        expiry_str = format_expiry_date(parsed.get("expiry"), always_days=False, warn_under_days=30)
    abuse = parsed.get("abuse_email") or "-"
    reg_ns = sorted({normalize_hostname_val(n) for n in (parsed.get("registry_ns") or []) if n})
    reg_ns_str = ", ".join(reg_ns) if reg_ns else "-"

    lines = [
        f"whois {target}",
        f"registrar {registrar} | status {status_str} | created {created_str} | expires {expiry_str}",
        f"abuse {abuse} | registry NS {reg_ns_str}",
    ]
    raw_head = parsed.get("raw_head") or []
    if raw_head:
        lines.append("whois raw")
        for rline in raw_head[:12]:
            lines.append(f"  {rline}")
    return "\n".join(lines)


def format_http_check_compact(data: dict[str, Any]) -> str:
    """Format http_check_tool dict into compact plain-text lines."""
    initial_url = data.get("initial_url", "")
    lines = [
        f"http_check {initial_url}",
        f"status  {format_http_chain(data)}",
    ]
    if "error" in data:
        return "\n".join(lines)

    raw_headers = data.get("headers") or {}
    lower_map: dict[str, str | list[str]] = {}
    for k, v in raw_headers.items():
        lk = k.lower()
        if lk in lower_map:
            existing = lower_map[lk]
            if isinstance(existing, list):
                existing.extend(v if isinstance(v, list) else [v])
            else:
                lower_map[lk] = [existing] + (v if isinstance(v, list) else [v])
        else:
            lower_map[lk] = v

    kept_headers: list[str] = []
    for h in _IMPORTANT_HTTP_HEADERS:
        if h in lower_map:
            val = lower_map[h]
            val_str = ", ".join(val) if isinstance(val, list) else str(val)
            kept_headers.append(f"{h}: {val_str}")

    if "set-cookie" in lower_map:
        sc = lower_map["set-cookie"]
        sc_list = sc if isinstance(sc, list) else [sc]
        cookie_names: list[str] = []
        seen_c: set[str] = set()
        for item in sc_list:
            name = str(item).split(";", 1)[0].split("=", 1)[0].strip()
            if name and name not in seen_c:
                seen_c.add(name)
                cookie_names.append(name)
        if cookie_names:
            kept_headers.append(f"set-cookie: {', '.join(cookie_names)}")

    lines.append(f"headers {' | '.join(kept_headers) if kept_headers else '-'}")

    body_preview = data.get("body_preview") or ""
    if not body_preview:
        lines.append("body    -")
    else:
        body_bytes = body_preview.encode("utf-8", errors="replace")
        was_cut = bool(data.get("body_truncated")) or len(body_bytes) > COMPACT_HTTP_BODY_BYTES
        clipped = body_bytes[:COMPACT_HTTP_BODY_BYTES].decode("utf-8", errors="ignore")
        trunc_label = ", truncated" if was_cut else ""
        lines.append(f"body ({len(clipped.encode('utf-8'))}B{trunc_label})")
        lines.append(clipped)

    out, _ = truncate_text("\n".join(lines), max_bytes=MAX_SECTION_BYTES)
    return out


def format_dns_query_compact(data: dict[str, Any]) -> str:
    """Format dns_query_tool dict into compact plain-text lines."""
    name = data.get("name", "")
    rtype = data.get("type", "")
    server = data.get("server", "")
    if "error" in data:
        return f"dns_query {name} {rtype} @{server} | error: {data['error']}"

    status = data.get("status") or "error: no DNS response"
    lines = [f"dns_query {name} {rtype} @{server} | status {status}"]
    answers = data.get("answers") or []
    if answers:
        for rec in answers:
            lines.append(f"  {rec.get('ttl')} {rec.get('class')} {rec.get('type')} {rec.get('value')}")
    else:
        lines.append("  -")
        authority = data.get("authority") or []
        if authority:
            lines.append("authority")
            for rec in authority[:5]:
                lines.append(f"  {rec.get('name')} {rec.get('ttl')} {rec.get('type')} {rec.get('value')}")

    out, _ = truncate_text("\n".join(lines), max_bytes=MAX_SECTION_BYTES)
    return out


def format_port_check_compact(data: dict[str, Any]) -> str:
    """Format port_check_tool dict into a compact plain-text line."""
    host = data.get("host", "")
    ip = data.get("resolved_ip", "")
    port = data.get("port", "")
    state = "open" if data.get("open") else "closed"
    lat = data.get("latency_ms")
    lat_str = f"{lat}ms" if lat is not None else "-"
    err = data.get("error")
    err_part = f" | {err}" if err else ""
    return f"port_check {host}:{port} ({ip}) | {state} | {lat_str}{err_part}"
