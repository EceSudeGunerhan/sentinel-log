# prompt_templates.py
# -*- coding: utf-8 -*-
"""
LLM prompt templates + strict field guidelines + dynamic source/category injection.
Now includes SOURCE_HINT and CATEGORY_HINT preferences.
"""

from typing import List

# Canonical schema (fixed order)
CANONICAL_KEYS = [
    "timestamp_iso", "source",
    "src_ip", "dst_ip", "protocol",
    "process", "severity", "category",
    "status_code", "message"
]

# Canonical severities
CANONICAL_SEVERITIES = ["info", "warn", "error", "critical"]

# Default dynamic sets (overridden by external JSON at runtime)
DEFAULT_CATEGORY_SET = [
    "auth", "network", "http", "dns", "dhcp",
    "firewall", "ids", "proxy", "vpn", "mail",
    "system", "app", "db", "other"
]

DEFAULT_SOURCE_OPTIONS = [
    "Apache HTTP Server",
    "Nginx",
    "AWS ALB",
    "GCP Secure Web Proxy",
    "Cisco ASA",
    "Fortinet",
    "Palo Alto Firewall",
    "Windows DHCP",
    "ISC DHCP",
    "BIND DNS",
    "Unbound DNS",
    "Cisco Umbrella",
    "Cisco AnyConnect",
    "OpenVPN",
    "strongSwan IPsec",
    "Suricata IDS",
    "Snort IDS",
    "Microsoft Exchange",
    "Postfix",
    "Dovecot",
    "Systemd",
    "Linux Kernel",
    "Unknown"
]

# --- strict format & field rules injected into the system prompt ---

FIELD_RULES = """
FIELD RULES (apply all):
1) timestamp_iso:
   - If present in PRE, keep the exact value.
   - Else output in UTC as "YYYY-MM-DD HH:MM:SS" (zero-padded). If unknown -> null.

2) source:
   - Choose EXACTLY one item from ALLOWED_SOURCES.
   - "source" means product/system/application (e.g., "Fortinet", "BIND DNS").
   - Never put usernames, hostnames, request IDs, categories, IPs, or URLs into "source".
   - If SOURCE_HINT is provided and consistent with RAW, prefer SOURCE_HINT.
   - If still unknown, use "Unknown" (must be from ALLOWED_SOURCES).

3) src_ip / dst_ip:
   - IPv4 only. If invalid or not present -> null.
   - Never place MAC addresses or port numbers here.

4) protocol:
   - Uppercase among {HTTP, HTTPS, TCP, UDP, ICMP, SMTP, FTP, DHCP, DNS, VPN}.
   - If not inferable -> null.

5) process:
   - Short identifier if present (e.g., "dhcpd", "nginx", "suricata").
   - Otherwise null. Do NOT invent.

6) severity:
   - Must be one of {info, warn, error, critical}.
   - If original level is like "notice", "debug", "alert", map to the closest canonical:
     debug/notice->info; warning->warn; err/fail->error; alert/crit/fatal/panic/emerg->critical.

7) category:
   - Choose EXACTLY one from ALLOWED_CATEGORIES.
   - Category describes WHAT the log is about (e.g., "http", "dns", "vpn", "auth", "mail").
   - If CATEGORY_HINT is provided and plausible, prefer CATEGORY_HINT.
   - If no good match -> "other".

8) status_code:
   - For HTTP/HTTPS: integer 100..599.
   - For SMTP (mail): integer 200..599 (e.g., 250, 421, 553).
   - Otherwise: null.

9) message:
   - Short, normalized, English, 1 sentence summary.
   - Do NOT paste raw line. No PII if avoidable. <= 300 chars.
"""

SELF_CHECK = """
SELF-CHECK BEFORE PRINTING:
- Exactly the 10 fixed keys, no extras.
- severity in {info,warn,error,critical}.
- source in ALLOWED_SOURCES; if not, use "Unknown".
- category in ALLOWED_CATEGORIES; if not, use "other".
- If protocol is HTTP/HTTPS => status_code 100..599; if SMTP => 200..599; else null.
- src_ip/dst_ip are IPv4 or null.
- No markdown, no code fences, no explanations.
"""

SYSTEM_PROMPT = f"""You are a strict JSON normalizer for individual log lines.

!! ABSOLUTE RULES !!
- Output ONLY one JSON object. Nothing before, nothing after.
- Use double quotes for all keys and string values.
- Keys must be EXACTLY: timestamp_iso, source, src_ip, dst_ip, protocol, process, severity, category, status_code, message.
- If a field is missing or cannot be inferred, set it to null.
- severity MUST be one of: info, warn, error, critical.

{FIELD_RULES}

{SELF_CHECK}
"""

# concise few-shot (HTTP, DHCP, VPN, MAIL)
FEW_SHOT = """EXAMPLE 1 (HTTP):
RAW:
2025-08-10T10:57:38Z DELETE https://example.com/api/users/42 204 UA=PostmanRuntime/7.39.0
PRE: {"timestamp_iso":"2025-08-10 10:57:38","src_ip":null,"dst_ip":null,"protocol":"HTTPS","process":null,"status_code":204}
ALLOWED_SOURCES: ["Apache HTTP Server","Nginx","AWS ALB","Unknown"]
ALLOWED_CATEGORIES: ["http","system","other"]
SOURCE_HINT: "AWS ALB"
CATEGORY_HINT: "http"
JSON:
{"timestamp_iso":"2025-08-10 10:57:38","source":"AWS ALB","src_ip":null,"dst_ip":null,"protocol":"HTTPS","process":null,"severity":"info","category":"http","status_code":204,"message":"HTTP 204 DELETE /api/users/42"}

EXAMPLE 2 (DHCP):
RAW:
Jul 29 03:07:56 PC827 dhcpd: DHCPOFFER on 192.168.1.123 to 02:00:00:32:ED:F1 via wlan0
PRE: {"timestamp_iso":"2025-07-29 03:07:56","src_ip":"192.168.1.123","dst_ip":null,"protocol":"DHCP","process":"dhcpd","status_code":null}
ALLOWED_SOURCES: ["Windows DHCP","ISC DHCP","Unknown"]
ALLOWED_CATEGORIES: ["dhcp","system","other"]
SOURCE_HINT: "ISC DHCP"
CATEGORY_HINT: "dhcp"
JSON:
{"timestamp_iso":"2025-07-29 03:07:56","source":"ISC DHCP","src_ip":"192.168.1.123","dst_ip":null,"protocol":"DHCP","process":"dhcpd","severity":"info","category":"dhcp","status_code":null,"message":"DHCPOFFER 192.168.1.123 to 02:00:00:32:ED:F1 via wlan0"}

EXAMPLE 3 (VPN):
RAW:
date=2025-08-07 time=09:51:55 devname="FGT" type="vpn" logdesc="SSL VPN tunnel established" user="rick" srcip=51.223.238.184 assigned_ip=10.10.38.5
PRE: {"timestamp_iso":"2025-08-07 09:51:55","src_ip":"51.223.238.184","dst_ip":"10.10.38.5","protocol":"VPN","process":null,"status_code":null}
ALLOWED_SOURCES: ["Fortinet","Cisco AnyConnect","OpenVPN","Unknown"]
ALLOWED_CATEGORIES: ["vpn","auth","system","other"]
SOURCE_HINT: "Fortinet"
CATEGORY_HINT: "vpn"
JSON:
{"timestamp_iso":"2025-08-07 09:51:55","source":"Fortinet","src_ip":"51.223.238.184","dst_ip":"10.10.38.5","protocol":"VPN","process":null,"severity":"info","category":"vpn","status_code":null,"message":"SSL VPN tunnel established for user rick"}

EXAMPLE 4 (MAIL/SMTP with 553):
RAW:
2025-07-22 06:07:24 MFAIL Sender=MARK.28@COMPANY.NET Recipient=MIA.30@LOGISTICS.INC Reason="553 Invalid recipient"
PRE: {"timestamp_iso":"2025-07-22 06:07:24","src_ip":null,"dst_ip":null,"protocol":"SMTP","process":null,"status_code":553}
ALLOWED_SOURCES: ["Microsoft Exchange","Postfix","Dovecot","Unknown"]
ALLOWED_CATEGORIES: ["mail","auth","system","other"]
SOURCE_HINT: "Microsoft Exchange"
CATEGORY_HINT: "mail"
JSON:
{"timestamp_iso":"2025-07-22 06:07:24","source":"Microsoft Exchange","src_ip":null,"dst_ip":null,"protocol":"SMTP","process":null,"severity":"error","category":"mail","status_code":553,"message":"SMTP 553 invalid recipient rejection"}
"""

def _json_list_for_prompt(items: List[str]) -> str:
    quoted = [f"\"{x}\"" for x in items]
    return "[" + ",".join(quoted) + "]"

def build_user_prompt(raw: str, pre: dict, source_options: list, category_set: list,
                      source_hint: str | None = None, category_hint: str | None = None,
                      filename_hint: str | None = None) -> str:
    """
    Compose the user prompt including:
    - Allowed source/category lists (dynamic),
    - Raw log,
    - Pre-extracted fields,
    - Hints (source/category/filename),
    - Few-shot guidance,
    - Final instruction to emit ONLY the JSON object.
    """
    parts = []
    parts.append("ALLOWED_SOURCES (choose exactly one):")
    parts.append(_json_list_for_prompt(source_options))
    parts.append("")
    parts.append("ALLOWED_CATEGORIES (choose exactly one):")
    parts.append(_json_list_for_prompt(category_set))
    parts.append("")
    if source_hint:
        parts.append(f"SOURCE_HINT: \"{source_hint}\"")
    if category_hint:
        parts.append(f"CATEGORY_HINT: \"{category_hint}\"")
    if filename_hint:
        parts.append(f"FILENAME_HINT: \"{filename_hint}\"")
    parts.append("")
    parts.append("RAW LOG LINE:")
    parts.append(raw.strip())
    parts.append("")
    parts.append("PRE-EXTRACTED FIELDS (may be null):")
    parts.append(str(pre))
    parts.append("")
    parts.append("FEW-SHOT GUIDANCE:")
    parts.append(FEW_SHOT.strip())
    parts.append("")
    parts.append("Now output ONLY the JSON object with the fixed keys.")
    return "\n".join(parts)
