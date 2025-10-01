# patterns.py
# -*- coding: utf-8 -*-
"""
Regex helpers, heuristics and fallbacks.
Expanded: SMTP/DHCP detection, richer source inference, path-based source hint.
"""

import re
from datetime import timezone, datetime
from dateutil import parser as dtparser

# Basic regexes
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_STATUS = re.compile(r"\b(?:status|code|status_code)\s*[:=]\s*(\d{3})\b", re.I)
RE_ANY_3DIGIT = re.compile(r"\b(\d{3})\b")
RE_PROTO = re.compile(r"\b(TCP|UDP|ICMP|HTTP|HTTPS|SMTP|FTP|DHCP|DNS|VPN)\b", re.I)
RE_PROCESS = re.compile(r"\bprocess(?:name)?[:=]\s*([A-Za-z0-9_\-\.]+)\b", re.I)
RE_IDS_FLOW = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+) -> (\d{1,3}(?:\.\d{1,3}){3}):(\d+)")

# Timestamps
RE_TS_APACHE = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s*[+\-]\d{4})\]")
RE_TS_SYSLOG = re.compile(r"\b([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")
RE_TS_ISO = re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:\d{2})?)\b")
RE_TS_FULLDATE = re.compile(r"\b(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\b")

# Heuristics
RE_SMTP_CODE = re.compile(r"\b([245]\d{2})\b")  # 2xx/4xx/5xx
RE_DHCP_TOK = re.compile(r"\bDHCP(?:DISCOVER|REQUEST|ACK|NAK|OFFER)\b", re.I)
RE_VPN_TOK = re.compile(r"\bSSL VPN|IPsec|AnyConnect|OpenVPN|strongSwan\b", re.I)
RE_DNS_TOK = re.compile(r"\b(BIND|Unbound|dnsmasq|named|query|resolver)\b", re.I)

ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "HTTP", "HTTPS", "SMTP", "FTP", "DHCP", "DNS", "VPN"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def parse_timestamp_iso(raw: str) -> str | None:
    for regex in (RE_TS_ISO, RE_TS_APACHE, RE_TS_SYSLOG, RE_TS_FULLDATE):
        m = regex.search(raw)
        if m:
            try:
                dt = dtparser.parse(m.group(1))
                return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                continue
    try:
        dt = dtparser.parse(raw, fuzzy=True)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def extract_ips_ports(raw: str):
    m = RE_IDS_FLOW.search(raw)
    if m:
        return m.group(1), m.group(3)
    ips = RE_IPV4.findall(raw)
    if len(ips) >= 2:
        return ips[0], ips[1]
    elif len(ips) == 1:
        return ips[0], None
    return None, None


def extract_status_code(raw: str) -> int | None:
    # explicit status=xxx first
    m = RE_STATUS.search(raw)
    if m:
        return int(m.group(1))
    # SMTP-like codes (2xx/4xx/5xx) in maily lines
    if RE_SMTP_CODE.search(raw):
        code = int(RE_SMTP_CODE.search(raw).group(1))
        return code
    # generic 3-digit fallback (guarded later by protocol)
    m2 = RE_ANY_3DIGIT.search(raw)
    if m2:
        return int(m2.group(1))
    return None


def extract_process(raw: str) -> str | None:
    m = RE_PROCESS.search(raw)
    if m:
        return m.group(1)
    m2 = re.search(r"([A-Za-z]+)\[\d+\]", raw)
    if m2:
        return m2.group(1)
    return None


def guess_protocol(raw: str) -> str | None:
    m = RE_PROTO.search(raw)
    if m:
        return m.group(1).upper()
    # heuristics
    if RE_DHCP_TOK.search(raw):
        return "DHCP"
    if RE_SMTP_CODE.search(raw) or ("Sender=" in raw and "Recipient=" in raw):
        return "SMTP"
    if RE_VPN_TOK.search(raw):
        return "VPN"
    if RE_DNS_TOK.search(raw) or "DNS" in raw:
        return "DNS"
    return None


def extract_basic_fields(raw: str) -> dict:
    ts = parse_timestamp_iso(raw) or utc_now_iso()
    src_ip, dst_ip = extract_ips_ports(raw)
    protocol = guess_protocol(raw)
    status_code = extract_status_code(raw)
    process = extract_process(raw)
    return {
        "timestamp_iso": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol if protocol in ALLOWED_PROTOCOLS else None,
        "process": process,
        "status_code": status_code,
    }


# --- category/source inference (fallbacks & hints) ---

def infer_category(raw: str) -> str:
    r = raw.lower()
    if "vpn" in r or "ipsec" in r or "anyconnect" in r or "openvpn" in r: return "vpn"
    if "umbrella" in r or "proxy" in r: return "proxy"
    if "dns" in r or "bind" in r or "unbound" in r or "resolver" in r: return "dns"
    if "dhcp" in r or "dhcpdiscover" in r or "dhcpoffer" in r or "dhcpack" in r: return "dhcp"
    if any(x in r for x in ["firewall","cdfw","tmg","palo alto","asa"]): return "firewall"
    if any(x in r for x in ["ids","ips","attack","exploit","suricata","snort","rce"]): return "ids"
    if any(x in r for x in ["smtp","exchange","postfix","dovecot","sender=","recipient="," 5", " 4", " 2"]): return "mail"
    if any(x in r for x in ["http","https","web","url="]): return "http"
    if any(x in r for x in ["db","sql","query"]): return "db"
    if any(x in r for x in ["auth","login","failed password","invalid credentials"]): return "auth"
    if any(x in r for x in ["icmp","tcp","udp","port","connection"]): return "network"
    return "other"


def infer_source(raw: str) -> str:
    r = raw.lower()
    if any(x in r for x in ["fortinet","fgt","ssl vpn tunnel"]): return "Fortinet"
    if "umbrella" in r or "openresolver" in r or "proxy" in r: return "Cisco Umbrella"
    if "bind" in r or "named[" in r: return "BIND DNS"
    if "unbound" in r: return "Unbound DNS"
    if "dhcpd" in r: return "ISC DHCP"
    if "apache" in r: return "Apache HTTP Server"
    if "nginx" in r: return "Nginx"
    if "suricata" in r: return "Suricata IDS"
    if "snort" in r: return "Snort IDS"
    if "aws alb" in r: return "AWS ALB"
    if "gcp" in r and "proxy" in r: return "GCP Secure Web Proxy"
    if "exchange" in r or "msexchange" in r: return "Microsoft Exchange"
    if "postfix" in r: return "Postfix"
    if "dovecot" in r: return "Dovecot"
    if "systemd" in r: return "Systemd"
    if "kernel:" in r: return "Linux Kernel"
    if "asa-" in r or "cisco asa" in r: return "Cisco ASA"
    if "anyconnect" in r: return "Cisco AnyConnect"
    if "openvpn" in r: return "OpenVPN"
    if "strongswan" in r: return "strongSwan IPsec"
    return "Unknown"


def infer_source_from_path(path_or_name: str | None) -> str | None:
    if not path_or_name:
        return None
    p = path_or_name.lower()
    if "umbrella" in p or "proxy" in p: return "Cisco Umbrella"
    if "vpn_fortinet" in p or "fortinet" in p: return "Fortinet"
    if "syslog_dhcp" in p or "dhcp" in p: return "ISC DHCP"
    if "dns" in p or "bind" in p: return "BIND DNS"
    if "alb" in p: return "AWS ALB"
    if "gcp" in p and "proxy" in p: return "GCP Secure Web Proxy"
    if "exchange" in p: return "Microsoft Exchange"
    return None
