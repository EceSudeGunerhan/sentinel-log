# normalize_logs.py
# -*- coding: utf-8 -*-
"""
LLM-driven normalization with:
- SOURCE_HINT (raw + filename) and CATEGORY_HINT to reduce Unknown/other.
- Dynamic source/category lists (JSON-configurable).
- Post-LLM validation (HTTP & SMTP status codes, IP/Protocol checks).
- Guarded dynamic category growth (counts + thresholds).
"""

import os
import json
import time
import argparse
import pathlib
import re
import random
from typing import List, Tuple, Dict, Any, Optional
from datetime import datetime, timezone

import httpx
from dotenv import load_dotenv
from tqdm import tqdm

from scripts.patterns import (
    extract_basic_fields,
    infer_category,
    infer_source,
    infer_source_from_path,
    RE_IPV4,
    ALLOWED_PROTOCOLS,
)
from scripts.prompt_templates import (
    SYSTEM_PROMPT,
    build_user_prompt,
    CANONICAL_KEYS,
    CANONICAL_SEVERITIES,
    DEFAULT_CATEGORY_SET,
    DEFAULT_SOURCE_OPTIONS,
)

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL = os.getenv("GROQ_MODEL", "qwen/qwen3-32b")
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"

SLEEP_BETWEEN_S = 0.3
TIMEOUT = 40
MAX_RETRIES = 3

CATEGORY_SET_PATH_DEFAULT = "artifacts/category_set.json"
SOURCE_OPTIONS_PATH_DEFAULT = "artifacts/source_options.json"
CATEGORY_COUNTS_PATH_DEFAULT = "artifacts/category_counts.json"

# --- dynamic category growth guardrails ---
NEW_CAT_MIN_LEN = 3
NEW_CAT_MAX_LEN = 18
NEW_CAT_ALLOWED_CHARS = re.compile(r"^[a-z][a-z0-9\-]{2,}$")
NEW_CAT_BLACKLIST = {
    "education","ssl vpn","network-traffic","notice","debug","warning",
    "success","failure","allowed","blocked","unknown","user","wendy"
}
PROMOTE_MIN_TOTAL = 10
PROMOTE_MIN_SOURCES = 2


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def clean_model_output(txt: str) -> str:
    if "<think>" in txt and "</think>" in txt:
        txt = txt.split("</think>", 1)[-1].strip()
    txt = re.sub(r"^```(json)?", "", txt.strip(), flags=re.I | re.M)
    txt = re.sub(r"```$", "", txt.strip(), flags=re.I | re.M)
    return txt.strip()


def safe_json_from_text(txt: str) -> Optional[dict]:
    txt = clean_model_output(txt)
    try:
        return json.loads(txt)
    except Exception:
        pass
    start = txt.find("{")
    end = txt.rfind("}")
    if start != -1 and end != -1 and end > start:
        block = txt[start:end + 1]
        try:
            return json.loads(block)
        except Exception:
            return None
    return None


def call_groq_chat(system_prompt: str, user_prompt: str) -> Tuple[Optional[dict], dict]:
    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": GROQ_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0,
        "max_tokens": 1024,
    }

    retries = 0
    while retries < MAX_RETRIES:
        t0 = time.perf_counter()
        try:
            with httpx.Client(timeout=TIMEOUT) as client:
                resp = client.post(GROQ_URL, headers=headers, json=payload)
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            data = resp.json()

            if resp.status_code == 429:
                wait_s = 2 ** retries + random.random()
                print(f"[WARN] Rate limit hit. Waiting {wait_s:.2f}s before retry...")
                time.sleep(wait_s)
                retries += 1
                continue

            if resp.status_code >= 400:
                return None, {"status": resp.status_code, "error": data.get("error", data), "latency_ms": elapsed_ms}

            content = data["choices"][0]["message"]["content"]
            parsed = safe_json_from_text(content)
            if parsed:
                return parsed, {"status": resp.status_code, "latency_ms": elapsed_ms}
            else:
                print(f"[WARN] JSON parse failed. Retrying... ({retries+1})")
                retries += 1
                time.sleep(1.5)
        except Exception as e:
            wait_s = 2 ** retries
            print(f"[ERROR] Exception: {e}. Retrying in {wait_s}s...")
            time.sleep(wait_s)
            retries += 1

    return None, {"status": "fail", "error": "Max retries exceeded"}


# --- JSON helpers for dynamic lists + counts ---

def load_list_from_json(path: pathlib.Path, default_list: List[str]) -> List[str]:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump(default_list, f, ensure_ascii=False, indent=2)
        return list(default_list)
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list) and all(isinstance(x, str) for x in data):
            return data
    except Exception:
        pass
    with path.open("w", encoding="utf-8") as f:
        json.dump(default_list, f, ensure_ascii=False, indent=2)
    return list(default_list)


def load_counts(path: pathlib.Path) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump({}, f, ensure_ascii=False, indent=2)
        return {}
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    with path.open("w", encoding="utf-8") as f:
        json.dump({}, f, ensure_ascii=False, indent=2)
    return {}


def save_counts(path: pathlib.Path, counts: Dict[str, Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        json.dump(counts, f, ensure_ascii=False, indent=2)


# --- validators & coercers for every field ---

def is_ipv4(s: Optional[str]) -> bool:
    if not s:
        return False
    return bool(RE_IPV4.fullmatch(s))


def severity_normalize(s: Optional[str]) -> str:
    if not s:
        return "info"
    s = str(s).lower()
    if s in ("info", "information", "informational"):
        return "info"
    if s in ("warn", "warning"):
        return "warn"
    if s in ("err", "error", "failed", "failure"):
        return "error"
    if s in ("crit", "critical", "fatal", "panic", "alert", "emerg"):
        return "critical"
    return "info"


def validate_and_fix(obj: dict, pre: dict, raw: str,
                     source_options: List[str], category_set: List[str],
                     source_hint: Optional[str], category_hint: Optional[str]) -> dict:
    """Coerce to canonical schema and fix inconsistencies field-by-field."""
    fixed = {k: obj.get(k, None) for k in CANONICAL_KEYS}

    # 1) timestamp_iso
    if not fixed.get("timestamp_iso"):
        fixed["timestamp_iso"] = pre.get("timestamp_iso")

    # 2) protocol
    if fixed.get("protocol"):
        fixed["protocol"] = str(fixed["protocol"]).upper()
        if fixed["protocol"] not in ALLOWED_PROTOCOLS:
            fixed["protocol"] = None
    # infer SMTP if mail-like and LLM missed it
    if not fixed.get("protocol") and (category_hint == "mail" or "Sender=" in raw and "Recipient=" in raw):
        fixed["protocol"] = "SMTP"

    # 3) status_code rule (HTTP/HTTPS or SMTP)
    sc = fixed.get("status_code")
    try:
        sc_int = int(sc) if sc is not None else None
    except Exception:
        sc_int = None

    if fixed.get("protocol") in ("HTTP", "HTTPS"):
        fixed["status_code"] = sc_int if (sc_int is not None and 100 <= sc_int <= 599) else pre.get("status_code")
        if fixed["status_code"] is None or not (100 <= int(fixed["status_code"]) <= 599):
            fixed["status_code"] = None
    elif fixed.get("protocol") == "SMTP" or (category_hint == "mail"):
        # SMTP 2xx/4xx/5xx
        fixed["status_code"] = sc_int if (sc_int is not None and 200 <= sc_int <= 599) else pre.get("status_code")
        if fixed["status_code"] is None or not (200 <= int(fixed["status_code"]) <= 599):
            # last-resort: scan raw for a 2xx/4xx/5xx
            import re as _re
            m = _re.search(r"\b([245]\d{2})\b", raw)
            fixed["status_code"] = int(m.group(1)) if m else None
    else:
        fixed["status_code"] = None

    # 4) severity
    fixed["severity"] = severity_normalize(fixed.get("severity"))
    if fixed["severity"] not in CANONICAL_SEVERITIES:
        fixed["severity"] = "info"

    # 5) src_ip / dst_ip
    if not is_ipv4(fixed.get("src_ip")):
        fixed["src_ip"] = pre.get("src_ip") if is_ipv4(pre.get("src_ip")) else None
    if not is_ipv4(fixed.get("dst_ip")):
        fixed["dst_ip"] = pre.get("dst_ip") if is_ipv4(pre.get("dst_ip")) else None

    # 6) process (short id or null)
    proc = fixed.get("process")
    if proc is not None:
        proc = str(proc).strip()
        if len(proc) == 0 or len(proc) > 64:
            proc = None
    fixed["process"] = proc

    # 7) source (prefer hint; then whitelist; else fallback)
    src = fixed.get("source")
    if source_hint in source_options and source_hint:
        fixed["source"] = source_hint
    elif src not in source_options:
        guess = infer_source(raw)
        fixed["source"] = guess if guess in source_options else "Unknown"

    # 8) category (prefer hint; then whitelist)
    cat = fixed.get("category")
    if category_hint in category_set and category_hint:
        fixed["category"] = category_hint
    elif cat not in category_set:
        fixed["category"] = "other"

    # 9) message (short, not raw dump)
    msg = fixed.get("message")
    if msg is None:
        msg = ""
    msg = str(msg).strip()
    if len(msg) == 0:
        if fixed["protocol"] in ("HTTP", "HTTPS") and fixed["status_code"] is not None:
            msg = f"HTTP {fixed['status_code']} event"
        elif fixed["protocol"] == "SMTP" and fixed["status_code"] is not None:
            msg = f"SMTP {fixed['status_code']} event"
        else:
            msg = "Log event"
    if len(msg) > 600:
        msg = msg[:600]
    fixed["message"] = msg

    # 10) respect PRE if LLM left some fields empty
    for k, v in pre.items():
        if fixed.get(k) in (None, "", []):
            if v is not None:
                if k in ("src_ip", "dst_ip"):
                    from scripts.normalize_logs import is_ipv4 as _is_ipv4  # avoid cycle in type-checkers
                # but we already validated above; keep simple:
                fixed[k] = v

    return fixed


# --- dynamic category growth with guardrails ---

def category_sane(candidate: str) -> bool:
    c = (candidate or "").strip().lower()
    if c in ("", "null", "none"):
        return False
    if c in NEW_CAT_BLACKLIST:
        return False
    if not (NEW_CAT_MIN_LEN <= len(c) <= NEW_CAT_MAX_LEN):
        return False
    if not NEW_CAT_ALLOWED_CHARS.fullmatch(c):
        return False
    if any(w in c for w in ["user", "name", "id", "uuid", "request", "response", "status", "code"]):
        return False
    return True


def maybe_autosuggest_category(
    fixed: dict,
    raw: str,
    category_set: List[str],
    counts: Dict[str, Dict[str, Any]],
    counts_path: pathlib.Path,
    enable: bool
) -> Tuple[dict, List[str], Dict[str, Dict[str, Any]]]:
    if not enable:
        return fixed, category_set, counts

    current = fixed.get("category") or "other"
    cand = current if current != "other" else infer_category(raw)

    # record counts
    meta = counts.get(cand, {"total": 0, "sources": {}})
    meta["total"] += 1
    srcname = fixed.get("source") or "Unknown"
    meta["sources"][srcname] = meta["sources"].get(srcname, 0) + 1
    counts[cand] = meta
    save_counts(counts_path, counts)

    if cand in category_set or cand == "other":
        return fixed, category_set, counts

    if not category_sane(cand):
        return fixed, category_set, counts

    total = meta["total"]
    unique_sources = len([s for s, n in meta["sources"].items() if n > 0])
    if total >= PROMOTE_MIN_TOTAL and unique_sources >= PROMOTE_MIN_SOURCES:
        category_set = list(category_set) + [cand]
        print(f"[INFO] Promoting new category: {cand} (total={total}, sources={unique_sources})")
        fixed["category"] = cand

    return fixed, category_set, counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="artifacts/sampled_logs.jsonl")
    ap.add_argument("--output", default="artifacts/normalized_logs.jsonl")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--category-set", default=CATEGORY_SET_PATH_DEFAULT)
    ap.add_argument("--source-options", default=SOURCE_OPTIONS_PATH_DEFAULT)
    ap.add_argument("--cat-counts", default=CATEGORY_COUNTS_PATH_DEFAULT)
    ap.add_argument("--autosuggest-cat", action="store_true", help="Enable guarded auto-extension of category set")
    args = ap.parse_args()

    inp = pathlib.Path(args.input)
    outp = pathlib.Path(args.output)
    outp.parent.mkdir(parents=True, exist_ok=True)

    if not inp.exists():
        print(f"Input not found: {inp}")
        return
    if not GROQ_API_KEY:
        print("Missing GROQ_API_KEY in .env")
        return

    category_path = pathlib.Path(args.category_set)
    source_path = pathlib.Path(args.source_options)
    counts_path = pathlib.Path(args.cat_counts)

    category_set = load_list_from_json(category_path, DEFAULT_CATEGORY_SET)
    source_options = load_list_from_json(source_path, DEFAULT_SOURCE_OPTIONS)
    cat_counts = load_counts(counts_path)

    total, ok_count = 0, 0
    with inp.open("r", encoding="utf-8", errors="ignore") as fin, \
         outp.open("w", encoding="utf-8") as fout:

        for line in tqdm(fin, desc="Normalizing", unit="log"):
            if args.limit and total >= args.limit:
                break
            total += 1
            try:
                rec = json.loads(line)
                raw = rec.get("raw", "")
                pre = extract_basic_fields(raw)

                # Hints (from raw and filename/path)
                filename_hint = rec.get("source_file")
                source_hint = infer_source_from_path(filename_hint) or infer_source(raw)
                category_hint = infer_category(raw)

                user_prompt = build_user_prompt(
                    raw, pre, source_options, category_set,
                    source_hint=source_hint, category_hint=category_hint,
                    filename_hint=filename_hint
                )
                parsed, meta = call_groq_chat(SYSTEM_PROMPT, user_prompt)

                if not parsed:
                    # hard fallback if LLM fails badly
                    fixed = {
                        "timestamp_iso": pre.get("timestamp_iso") or utc_now_iso(),
                        "source": source_hint if source_hint in source_options else infer_source(raw),
                        "src_ip": pre.get("src_ip") if pre.get("src_ip") else None,
                        "dst_ip": pre.get("dst_ip") if pre.get("dst_ip") else None,
                        "protocol": pre.get("protocol"),
                        "process": pre.get("process"),
                        "severity": "info",
                        "category": category_hint if category_hint in category_set else "other",
                        "status_code": pre.get("status_code"),
                        "message": raw[:200]
                    }
                else:
                    fixed = validate_and_fix(parsed, pre, raw, source_options, category_set, source_hint, category_hint)

                # Guarded dynamic class growth
                fixed, category_set, cat_counts = maybe_autosuggest_category(
                    fixed, raw, category_set, cat_counts, counts_path, enable=args.autosuggest_cat
                )

                # persist updated category set if changed
                with category_path.open("w", encoding="utf-8") as f:
                    json.dump(category_set, f, ensure_ascii=False, indent=2)

                fout.write(json.dumps(fixed, ensure_ascii=False) + "\n")
                ok_count += 1

                time.sleep(SLEEP_BETWEEN_S)

            except Exception as e:
                fb = {
                    "timestamp_iso": utc_now_iso(),
                    "source": "Unknown",
                    "src_ip": None,
                    "dst_ip": None,
                    "protocol": None,
                    "process": None,
                    "severity": "info",
                    "category": "other",
                    "status_code": None,
                    "message": str(line)[:200]
                }
                fout.write(json.dumps(fb, ensure_ascii=False) + "\n")

    print(f"\nDone. total={total}, written={ok_count}")
    print(f"Output -> {outp}")
    print(f"Category set -> {category_path}")
    print(f"Category counts -> {counts_path}")


if __name__ == "__main__":
    main()
