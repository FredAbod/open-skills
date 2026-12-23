#!/usr/bin/env python3
"""Read-only scan for common Paystack integration mistakes.

Usage: python3 scan.py PATH [--json]

Makes no network calls, runs none of the scanned code, writes nothing, and
masks keys in its output. Results are leads from text patterns, not proof:
read the code before reporting one. Exit code: 0 scan finished, 2 bad path.
"""
import argparse
import json
import os
import re
import sys

EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html",
        ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs", ".dart",
        ".json", ".yml", ".yaml", ".toml"}
CONFIG_EXTS = {".json", ".yml", ".yaml", ".toml", ".env"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
             ".next", ".nuxt", "coverage", "target"}
MAX_BYTES = 1_000_000
# Tests and built files are searched for keys only: other rules misfire there.
KEYS_ONLY_DIRS = {"test", "tests", "__tests__", "__mocks__", "spec", "dist", "build"}
KEYS_ONLY_NAME = re.compile(r"\.(?:test|spec|min)\.\w+$|^test_|_test\.\w+$")
MINIFIED_LINE = 2000
ORDER = {"critical": 0, "high": 1, "medium": 2, "check": 3}

SECRET = re.compile(r"\b(sk_live_|sk_test_|rk_live_|rk_test_|whsec_)([A-Za-z0-9_]{16,})")
PLACEHOLDER = re.compile(r"x{4,}|your|example|placeholder|change_?me", re.I)
PUBLIC_ENV = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_\w*PAYSTACK\w*SECRET\w*", re.I)
LEGACY_SIG = re.compile(r"x[-_]paystack[-_]signature", re.I)
CURRENT_SIG = re.compile(r"(?<!x[-_])paystack[-_]signature", re.I)
API = re.compile(r"api\.paystack\.co", re.I)
VERIFY = re.compile(r"transaction/verify|transaction\.verify\s*\(|verifyTransaction|verify_transaction", re.I)
INIT = re.compile(r"transaction/initialize|transaction\.initialize\s*\(|initializeTransaction|initialize_transaction", re.I)
EVENT = re.compile(r"charge\.success")
CLIENT = re.compile(r"""^\s*['"]use client['"]|\bfrom\s+['"]react['"]|\bdocument\.|\bwindow\.""", re.M)
STRINGIFIED = re.compile(
    r"\.update\(\s*(?:JSON\.stringify|json\.dumps|json_encode)\s*\(|"
    r"hash_hmac\([^;\n]*json_encode|hmac\.new\([^\n]*json\.dumps", re.I)
CONST_TIME = re.compile(r"timingSafeEqual|compare_digest|hash_equals|secure_compare|hmac\.Equal|"
                        r"constant_time_compare|MessageDigest\.isEqual|FixedTimeEquals", re.I)
AMOUNT_COMPARE = re.compile(
    r"amount\w*['\")\]]*\s*(?:!==?|===?|<|>)|(?:!==?|===?|<|>)\s*[\w.$>\[\]'\"-]*amount", re.I)
CURRENCY_COMPARE = re.compile(
    r"currency\w*['\")\]]*\s*(?:!==?|===?)|(?:!==?|===?)\s*[\w.$>\[\]'\"-]*currency", re.I)
CLIENT_AMOUNT = re.compile(
    r"\{[^}\n]*\bamount\b[^}\n]*\}\s*=\s*(?:await\s+)?(?:req|request|ctx\.request)\b|"
    r"\b(?:req|request)\.(?:body|json|data|POST|GET|form|query)\b[^\n;]*\bamount\b|"
    r"\$_(?:POST|GET|REQUEST)\[['\"]amount", re.I)
IDEMPOTENT = re.compile(
    r"idempoten|already|duplicate|processed|fulfilled|completed|on conflict|unique|for update|get_or_create|"
    r"firstOrCreate|status['\"]?\s*[:=!]+\s*['\"]pending", re.I)
SUBUNIT = re.compile(r"\*\s*100\b|\b100\s*\*|kobo|subunit|pesewa|cents|minor", re.I)


def mask(text):
    return SECRET.sub(lambda m: m.group(1) + "****", text)


def strip_comments(text, ext):
    """Blank out comments but keep line numbers."""
    blank = lambda m: "\n" * m.group(0).count("\n")
    if ext == ".py" or ext == ".rb":
        return re.sub(r"(?m)^\s*#.*$", "", text)
    text = re.sub(r"(?s)/\*.*?\*/|<!--.*?-->", blank, text)
    return re.sub(r"(?m)(^|\s)//.*$", r"\1", text)


def files_under(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = os.path.join(base, name)
            is_env = name == ".env" or name.startswith(".env.")
            if os.path.islink(path) or not (is_env or os.path.splitext(name)[1] in EXTS):
                continue
            try:
                if os.path.getsize(path) <= MAX_BYTES:
                    yield path
            except OSError:
                continue


def scan(root):
    findings, count = [], 0
    legacy_at = current_seen = None
    paystack_seen = False

    def add(rule, severity, path, line, message):
        findings.append({"rule": rule, "severity": severity, "file": path,
                         "line": line, "message": message})

    for path in files_under(root):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        count += 1
        rel = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
        name = os.path.basename(path)
        is_env = name == ".env" or name.startswith(".env.")
        ext = ".env" if is_env else os.path.splitext(name)[1]
        line_of = lambda text, m: text.count("\n", 0, m.start()) + 1

        for m in SECRET.finditer(raw):
            if PLACEHOLDER.search(m.group(2)):
                continue
            live = "live" in m.group(1)
            if is_env:
                add("PS01", "check", rel, line_of(raw, m),
                    f"{m.group(1)}**** in an env file. Confirm the file is git-ignored and was never committed.")
            else:
                add("PS01", "critical" if live else "high", rel, line_of(raw, m),
                    f"{m.group(1)}**** is written into the project. Replace the key, then load it from the server environment. "
                    "Other providers use some of these prefixes, so confirm whose key it is.")
        for m in PUBLIC_ENV.finditer(raw):
            add("PS02", "critical", rel, line_of(raw, m),
                f"{m.group(0)} has a prefix that ships it to the browser. Rename it and use it only on the server.")

        if (ext in CONFIG_EXTS or KEYS_ONLY_NAME.search(name)
                or KEYS_ONLY_DIRS & set(rel.split(os.sep)[:-1])
                or max(map(len, raw.splitlines()), default=0) > MINIFIED_LINE):
            continue
        code = strip_comments(raw, ext)
        if not re.search("paystack", code, re.I):
            continue
        paystack_seen = True
        if CURRENT_SIG.search(code):
            current_seen = True
        legacy = LEGACY_SIG.search(code)
        if legacy and legacy_at is None:
            legacy_at = (rel, line_of(code, legacy))

        api = API.search(code)
        if api and CLIENT.search(code):
            add("PS03", "high", rel, line_of(code, api),
                "Looks like browser code calling the Paystack API. The call needs the secret key, so move it to the server.")

        event, verify, init = EVENT.search(code), VERIFY.search(code), INIT.search(code)
        signed = legacy or CURRENT_SIG.search(code)
        if event and not signed:
            add("PS04", "critical", rel, line_of(code, event),
                "Handles charge.success with no signature check in this file. Confirm it is checked elsewhere; "
                "if not, anyone can post a fake payment.")
        m = STRINGIFIED.search(code)
        if m and signed:
            add("PS05", "high", rel, line_of(code, m),
                "Signature is computed over re-serialised JSON. Hash the exact raw request body instead.")
        if signed and not CONST_TIME.search(code):
            add("PS07", "medium", rel, line_of(code, legacy or CURRENT_SIG.search(code)),
                "No constant-time comparison found for the signature.")
        confirms = event or verify
        if confirms:
            at = line_of(code, confirms)
            if not AMOUNT_COMPARE.search(code):
                add("PS08", "critical", rel, at,
                    "Confirms a payment but no amount comparison found in this file. A small payment could unlock a large order.")
            if not CURRENCY_COMPARE.search(code):
                add("PS09", "medium", rel, at, "No currency comparison found where the payment is confirmed.")
            if not IDEMPOTENT.search(code):
                add("PS10", "high", rel, at,
                    "No sign of duplicate protection. The callback, webhook and retries can each deliver value.")
        if verify and not re.search(r"['\"]success['\"]", code):
            add("PS11", "high", rel, line_of(code, verify),
                "Verifies a transaction but never checks for 'success'. The top-level status only describes the API call; use data.status.")
        if init:
            m = CLIENT_AMOUNT.search(code)
            if m:
                add("PS12", "high", rel, line_of(code, m),
                    "Amount appears to come from the request. Look the price up on the server from the order.")
            if not SUBUNIT.search(code):
                add("PS13", "check", rel, line_of(code, init),
                    "No sign of subunit conversion. Paystack expects the amount multiplied by 100 (kobo for naira).")

    if legacy_at and not current_seen:
        add("PS06", "medium", legacy_at[0], legacy_at[1],
            "Only the deprecated x-paystack-signature header is checked. Add Paystack-Signature support "
            "before deleting the secret key, or webhooks will stop.")
    findings.sort(key=lambda f: (ORDER[f["severity"]], f["file"], f["line"], f["rule"]))
    return {"files_scanned": count, "paystack_code_found": paystack_seen, "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only Paystack integration scan")
    parser.add_argument("path")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    if not os.path.exists(args.path):
        print(f"Path not found: {args.path}", file=sys.stderr)
        return 2
    result = scan(args.path)
    if args.json:
        print(mask(json.dumps(result, indent=2)))
        return 0
    print(f"Files scanned: {result['files_scanned']}")
    if not result["paystack_code_found"]:
        print("No Paystack code found. Check the path before calling this a pass.")
    for f in result["findings"]:
        print(mask(f"[{f['severity'].upper()} if confirmed] {f['rule']} {f['file']}:{f['line']}\n    {f['message']}"))
    print(f"\n{len(result['findings'])} lead(s). These are text matches: read the code to confirm each one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
