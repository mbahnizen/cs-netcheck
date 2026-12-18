"""Quality & completeness tests verifying compact output preserves all support-relevant data."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netcheck.formatters import (
    MAX_SANS_DISPLAY,
    classify_other_txt,
    clean_whois_statuses,
    format_domain_check_compact,
    format_http_check_compact,
    format_iso_date,
    format_subject_cn,
    format_whois_compact,
    is_important_txt,
    normalize_hostname_val,
    normalize_record_list,
    parse_caa_record,
    unquote_txt,
)
from netcheck.tools import (
    domain_check_tool,
    http_check_tool,
    parse_ds_tag_alg,
    parse_whois_domain,
    whois_tool,
)

LIVE_TEST_DOMAINS = ("example.com", "wikipedia.org", "cloudflare.com")


def assert_domain_compact_complete(full_data: dict, compact_text: str) -> None:
    """Assert every distinct support-relevant value from full_data appears in compact_text."""
    compact_lower = compact_text.lower()
    assert "UNKNOWN" not in compact_text, f"Found forbidden UNKNOWN in output:\n{compact_text}"

    whois_sec = full_data.get("whois") or {}
    if whois_sec.get("not_registered") and "whois  not registered" in compact_text:
        return

    # 1. WHOIS checks
    if "error" not in whois_sec:
        if whois_sec.get("registrar"):
            assert whois_sec["registrar"] in compact_text, f"Missing registrar: {whois_sec['registrar']}"
        for code in clean_whois_statuses(whois_sec.get("status")):
            assert code.lower() in compact_lower, f"Missing WHOIS status: {code}"
        if whois_sec.get("expiry"):
            exp_iso = format_iso_date(whois_sec["expiry"])
            assert exp_iso in compact_text, f"Missing WHOIS expiry: {exp_iso}"
        elif whois_sec.get("expiry_not_published"):
            assert "not published by registry" in compact_text
        for ns in whois_sec.get("registry_ns") or []:
            norm_ns = normalize_hostname_val(ns)
            assert norm_ns in compact_lower, f"Missing registry NS: {norm_ns}"

    # 2. DNS checks across 1.1.1.1, 8.8.8.8, and authoritative
    dns_sec = full_data.get("dns") or {}
    bundles = [
        ("1.1.1.1", dns_sec.get("1.1.1.1") or {}),
        ("8.8.8.8", dns_sec.get("8.8.8.8") or {}),
        ("authoritative", (dns_sec.get("authoritative") or {}).get("records") or {}),
    ]

    for srv_name, bundle in bundles:
        if "error" in bundle:
            assert bundle["error"] in compact_text, f"Missing DNS bundle error for {srv_name}"
            continue

        rtypes = ("ns", "a", "aaaa", "mx", "txt", "dmarc", "soa", "caa")
        if srv_name != "authoritative":
            rtypes = rtypes + ("ds",)

        for rtype in rtypes:
            entry = bundle.get(rtype) or {}
            if "error" in entry:
                assert entry["error"] in compact_text, f"Missing {srv_name} {rtype} error"
                continue

            status = entry.get("status")
            if status and status != "NOERROR":
                assert status in compact_text, f"Missing non-NOERROR status {status} ({srv_name} {rtype})"

            records = entry.get("records") or []
            if rtype in ("ns", "a", "aaaa", "mx"):
                for val in normalize_record_list(rtype, records):
                    assert val in compact_lower, f"Missing {srv_name} {rtype} value {val!r}"
            elif rtype == "soa":
                if entry.get("serial") is not None:
                    assert str(entry["serial"]) in compact_text, f"Missing SOA serial {entry['serial']}"
            elif rtype == "ds":
                for rec in records:
                    ta = parse_ds_tag_alg(rec)
                    if ta:
                        assert f"{ta[0]} {ta[1]}" in compact_text, f"Missing DS tag/alg {ta!r}"
            elif rtype == "caa":
                for rec in records:
                    tag, val = parse_caa_record(rec)
                    assert tag in compact_lower and val in compact_lower, f"Missing CAA {tag} {val!r}"
            elif rtype == "dmarc":
                for rec in records:
                    unq = unquote_txt(rec)
                    assert unq in compact_text, f"Missing DMARC record {unq!r}"
            elif rtype == "txt":
                for rec in records:
                    unq = unquote_txt(rec)
                    if "v=spf1" in unq.lower() or is_important_txt(unq):
                        assert unq in compact_text, f"Missing important TXT record {unq!r}"
                    else:
                        kind, key_name = classify_other_txt(unq)
                        if kind == "named" and key_name:
                            assert key_name in compact_text, f"Missing TXT key name {key_name!r} for {unq!r}"
                            if "=" in unq:
                                val_part = unq.split("=", 1)[1].strip()
                                if len(val_part) >= 12:
                                    assert val_part not in compact_text, (
                                        f"Unexpected non-important TXT value leaked: {val_part!r}"
                                    )
                        else:
                            assert "unnamed tokens" in compact_text, f"Missing unnamed tokens count for {unq!r}"
                            assert unq not in compact_text, f"Random unnamed TXT token leaked: {unq!r}"

    # 3. TLS checks
    tls_sec = full_data.get("tls") or {}
    if "error" not in tls_sec:
        cn = format_subject_cn(tls_sec.get("subject"))
        if cn != "-":
            assert cn in compact_text, f"Missing TLS CN: {cn}"
        sans = [s[4:].strip() if s.upper().startswith("DNS:") else s.strip() for s in (tls_sec.get("sans") or [])]
        for san in sans[:MAX_SANS_DISPLAY]:
            assert san in compact_text, f"Missing TLS SAN: {san}"
        if len(sans) > MAX_SANS_DISPLAY:
            assert f"+{len(sans) - MAX_SANS_DISPLAY} more" in compact_text
        if tls_sec.get("not_after"):
            exp_iso = format_iso_date(tls_sec["not_after"])
            assert exp_iso in compact_text, f"Missing TLS expiry: {exp_iso}"

    # 4. HTTP / HTTPS checks
    for scheme in ("http", "https"):
        h = full_data.get(scheme) or {}
        if "error" not in h and h.get("status") is not None:
            assert str(h["status"]) in compact_text, f"Missing {scheme} status {h['status']}"
        for hop in h.get("redirect_chain") or []:
            assert str(hop["status"]) in compact_text, f"Missing {scheme} redirect status"
            if hop.get("location"):
                assert hop["location"] in compact_text, f"Missing {scheme} redirect location"


class CompactCompletenessTests(unittest.TestCase):
    def test_live_domains_completeness_and_size(self) -> None:
        async def _run() -> list[tuple[str, int, int, str]]:
            stats: list[tuple[str, int, int, str]] = []
            for domain in LIVE_TEST_DOMAINS:
                full_data = await domain_check_tool(domain)
                full_json = json.dumps(full_data, ensure_ascii=False, indent=2)
                compact = format_domain_check_compact(full_data)

                assert_domain_compact_complete(full_data, compact)
                self.assertLess(len(compact), len(full_json))
                stats.append((domain, len(full_json), len(compact), compact))
            return stats

        stats = asyncio.run(_run())
        cf_compact = dict((d, c) for d, _, _, c in stats)["cloudflare.com"]
        self.assertIn("DNSSEC signed, validates (DS", cf_compact)
        self.assertIn("DNSKEY present", cf_compact)

        print("\n=== Live Full vs Compact Character Counts ===")
        for dom, full_len, comp_len, _ in stats:
            pct = (1.0 - (comp_len / full_len)) * 100.0
            print(f"{dom:16s} full={full_len:6d} chars | compact={comp_len:5d} chars | saved={pct:5.1f}%")

    def test_live_dnssec_broken_and_not_registered(self) -> None:
        async def _run() -> None:
            broken = await domain_check_tool("dnssec-failed.org")
            broken_compact = format_domain_check_compact(broken)
            assert_domain_compact_complete(broken, broken_compact)
            self.assertIn("DNSSEC BROKEN: DS at registry", broken_compact)
            self.assertIn("SERVFAIL at validating resolvers", broken_compact)

            nx = await domain_check_tool("thisdomaindoesnotexist-zx81q.com")
            nx_compact = format_domain_check_compact(nx)
            self.assertEqual(
                nx_compact,
                "domain thisdomaindoesnotexist-zx81q.com\nwhois  not registered",
            )

        asyncio.run(_run())

    def test_live_whois_and_http_compact(self) -> None:
        async def _run() -> None:
            w_dom = await whois_tool("example.com")
            w_dom_compact = format_whois_compact(w_dom)
            self.assertIn("created 1995-08-14", w_dom_compact)
            self.assertIn("abuse ", w_dom_compact)
            self.assertIn("registry NS", w_dom_compact)

            w_ip = await whois_tool("1.1.1.1")
            w_ip_compact = format_whois_compact(w_ip)
            self.assertIn("org ", w_ip_compact)
            self.assertIn("netname APNIC-LABS", w_ip_compact)
            self.assertIn("country AU", w_ip_compact)
            self.assertIn("cidr 1.1.1.0/24", w_ip_compact)

            hc = await http_check_tool("https://example.com/", include_body=True)
            hc_compact = format_http_check_compact(hc)
            self.assertIn("status  200", hc_compact)
            self.assertIn("server: cloudflare", hc_compact.lower())
            self.assertIn("content-type:", hc_compact.lower())
            self.assertIn("Example Domain", hc_compact)

        asyncio.run(_run())

    def test_differs_annotations_and_unnamed_tokens(self) -> None:
        soon = (datetime.now(timezone.utc) + timedelta(days=12)).strftime("%Y-%m-%dT00:00:00Z")
        sample = {
            "domain": "tenant.example.org",
            "whois": {
                "registrar": "Test Registrar",
                "status": ["clientTransferProhibited https://icann.org/epp#clientTransferProhibited", "clienttransferprohibited"],
                "expiry": soon,
                "registry_ns": ["ns1.old.org", "ns2.old.org"],
                "not_registered": False,
                "expiry_not_published": False,
            },
            "dns": {
                "1.1.1.1": {
                    "ns": {"status": "NOERROR", "records": ["a.ns.cloudflare.com.", "b.ns.cloudflare.com."]},
                    "a": {"status": "NOERROR", "records": ["203.0.113.10"]},
                    "aaaa": {"status": "NOERROR", "records": []},
                    "mx": {"status": "NOERROR", "records": ["10 mail.tenant.example.org."]},
                    "txt": {
                        "status": "NOERROR",
                        "records": [
                            '"v=spf1 -all"',
                            '"ms=MS12345"',
                            '"stripe-verification=supersecret123456"',
                            '"_2oo886ridwaywg0t2lhzdsi5ose3uwe"',
                            '"abc/def+ghi"',
                        ],
                    },
                    "dmarc": {"status": "NXDOMAIN", "records": []},
                    "soa": {"status": "NOERROR", "records": ["a.ns.cloudflare.com. dns.cloudflare.com. 2026112501 3600 600 86400 300"], "serial": 2026112501},
                    "ds": {"status": "NOERROR", "records": []},
                    "caa": {"status": "NOERROR", "records": []},
                },
                "8.8.8.8": {
                    "ns": {"status": "NOERROR", "records": ["a.ns.cloudflare.com.", "b.ns.cloudflare.com."]},
                    "a": {"status": "NOERROR", "records": ["203.0.113.99"]},
                    "aaaa": {"status": "NOERROR", "records": []},
                    "mx": {"status": "NOERROR", "records": ["10 mail.tenant.example.org."]},
                    "txt": {
                        "status": "NOERROR",
                        "records": [
                            '"v=spf1 -all"',
                            '"ms=MS12345"',
                            '"stripe-verification=supersecret123456"',
                            '"_2oo886ridwaywg0t2lhzdsi5ose3uwe"',
                            '"abc/def+ghi"',
                        ],
                    },
                    "dmarc": {"status": "NXDOMAIN", "records": []},
                    "soa": {"status": "NOERROR", "records": ["a.ns.cloudflare.com. dns.cloudflare.com. 2026112501 3600 600 86400 300"], "serial": 2026112501},
                    "ds": {"status": "NOERROR", "records": []},
                    "caa": {"status": "NOERROR", "records": []},
                },
                "authoritative": {
                    "nameserver": "a.ns.cloudflare.com",
                    "nameserver_ip": "203.0.113.2",
                    "records": {
                        "ns": {"status": "NOERROR", "records": ["a.ns.cloudflare.com.", "b.ns.cloudflare.com."]},
                        "a": {"status": "NOERROR", "records": ["203.0.113.10"]},
                        "aaaa": {"status": "NOERROR", "records": []},
                        "mx": {"status": "NOERROR", "records": ["10 mail.tenant.example.org."]},
                        "txt": {
                            "status": "NOERROR",
                            "records": [
                                '"v=spf1 -all"',
                                '"ms=MS12345"',
                                '"stripe-verification=supersecret123456"',
                                '"_2oo886ridwaywg0t2lhzdsi5ose3uwe"',
                                '"abc/def+ghi"',
                            ],
                        },
                        "dmarc": {"status": "NXDOMAIN", "records": []},
                        "soa": {"status": "NOERROR", "records": ["a.ns.cloudflare.com. dns.cloudflare.com. 2026112502 3600 600 86400 300"], "serial": 2026112502},
                        "dnskey": {"status": "NOERROR", "records": []},
                        "caa": {"status": "NOERROR", "records": []},
                    },
                },
                "dnssec": {"status": "none", "ds": [], "dnskeys": [], "servfail_clears_with_cd": False, "reasons": []},
            },
            "tls": {
                "connect_ip": "203.0.113.10",
                "issuer": "C = US, O = Let's Encrypt, CN = R11",
                "subject": "CN = other.example.org",
                "sans": ["DNS:other.example.org"],
                "not_before": "Nov 01 00:00:00 2026 GMT",
                "not_after": "Feb 01 00:00:00 2027 GMT",
                "verify": "0 (ok)",
            },
            "http": {"initial_url": "http://tenant.example.org/", "final_url": "https://tenant.example.org/", "status": 200, "redirect_chain": [{"url": "http://tenant.example.org/", "status": 301, "location": "https://tenant.example.org/", "time_seconds": 0.05}], "total_time_seconds": 0.12},
            "https": {"initial_url": "https://tenant.example.org/", "final_url": "https://tenant.example.org/", "status": 200, "redirect_chain": [], "total_time_seconds": 0.09},
        }
        compact = format_domain_check_compact(sample)
        assert_domain_compact_complete(sample, compact)
        self.assertIn("expires in", compact)
        self.assertIn("registry NS (ns1.old.org, ns2.old.org) != DNS NS", compact)
        self.assertIn("8.8.8.8 A 203.0.113.99 (rotating answers, normal for this provider)", compact)
        self.assertIn("authoritative a.ns.cloudflare.com SOA serial 2026112502 (likely caching lag)", compact)
        # Same NXDOMAIN on DMARC at all 3 servers must NOT appear in differs
        self.assertIn("DMARC NXDOMAIN", compact)
        self.assertNotIn("8.8.8.8 DMARC", compact)
        self.assertNotIn("a.ns.cloudflare.com DMARC", compact)
        self.assertIn("+2 unnamed tokens", compact)
        self.assertNotIn("_2oo886ridwaywg0t2lhzdsi5ose3uwe", compact)
        self.assertNotIn("abc/def+ghi", compact)
        self.assertIn("WARNING: cert does not cover tenant.example.org", compact)

    def test_whois_raw_fallback_when_unparseable(self) -> None:
        raw = "\n".join(f"Custom Field {i}: val{i}" for i in range(1, 16))
        parsed = parse_whois_domain(raw, domain="odd.example")
        self.assertIn("raw_head", parsed)
        self.assertEqual(len(parsed["raw_head"]), 12)
        compact = format_whois_compact({"target": "odd.example", "type": "domain", "parsed": parsed})
        self.assertIn("whois raw", compact)
        self.assertIn("Custom Field 1: val1", compact)
        self.assertIn("Custom Field 12: val12", compact)
        self.assertNotIn("Custom Field 13:", compact)

    def test_http_check_compact_headers_and_body_cap(self) -> None:
        sample_http = {
            "initial_url": "https://example.org/",
            "final_url": "https://www.example.org/",
            "status": 200,
            "redirect_chain": [{"url": "https://example.org/", "status": 301, "location": "https://www.example.org/", "time_seconds": 0.04}],
            "total_time_seconds": 0.25,
            "headers": {
                "Server": "LiteSpeed",
                "Content-Type": "text/html; charset=utf-8",
                "X-Powered-By": "PHP/8.3",
                "X-LiteSpeed-Cache": "hit",
                "X-Secret-Header": "should-not-appear",
                "Set-Cookie": ["PHPSESSID=secretvalue123; Path=/; HttpOnly", "wp_lang=en_US; Path=/"],
            },
            "body_preview": "A" * 1800,
            "body_bytes_returned": 1800,
            "body_truncated": False,
        }
        compact = format_http_check_compact(sample_http)
        self.assertIn("status  301 -> https://www.example.org/ -> 200 0.25s", compact)
        self.assertIn("server: LiteSpeed", compact)
        self.assertIn("x-powered-by: PHP/8.3", compact)
        self.assertIn("x-litespeed-cache: hit", compact)
        self.assertIn("set-cookie: PHPSESSID, wp_lang", compact)
        self.assertNotIn("secretvalue123", compact)
        self.assertNotIn("en_US", compact)
        self.assertNotIn("should-not-appear", compact)
        self.assertIn("body (1024B, truncated)", compact)


if __name__ == "__main__":
    unittest.main(verbosity=2)
