#!/usr/bin/env python3
"""Read-only scan for common Paystack integration mistakes.

Usage: python3 scan.py PATH [--json]

Makes no network calls, runs none of the scanned code, writes nothing, and
masks keys in its output. Results are leads from text patterns, not proof:
read the code before reporting one. A missing check is looked for in the whole
product (the nearest folder with a manifest such as package.json or go.mod).
If something like it exists in another file, the lead drops to CHECK and names
that file. Git history is not searched. Exit code: 0 scan finished, 2 bad path.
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
KEYS_ONLY_DIRS = {"test", "tests", "__tests__", "__mocks__", "spec", "dist", "build",
                  ".output", ".svelte-kit", ".vercel", ".netlify"}
MANIFESTS = {"package.json", "go.mod", "composer.json", "pyproject.toml", "requirements.txt",
             "manage.py", "Gemfile", "pom.xml", "build.gradle", "pubspec.yaml"}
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
CSP = re.compile(r"connect-src|default-src|script-src|content-security-policy", re.I)
VERIFY = re.compile(r"transaction/verify|transaction\.verify\s*\(|verifyTransaction|verify_transaction", re.I)
INIT = re.compile(r"transaction/initialize|transaction\.initialize\s*\(|initializeTransaction|initialize_transaction", re.I)
EVENT = re.compile(r"charge\.success")
CLIENT = re.compile(r"""^\s*['"]use client['"]|\bfrom\s+['"]react['"]|\bdocument\.|\bwindow\.""", re.M)
STRINGIFIED = re.compile(
    r"\.update\(\s*(?:JSON\.stringify|json\.dumps|json_encode)\s*\(|"
    r"hash_hmac\([^;\n]*json_encode|hmac\.new\([^\n]*json\.dumps", re.I)
STRINGIFY_BODY = re.compile(r"JSON\.stringify\(\s*(?:req|request|ctx\.request)\.body\s*\)")
CATCH_200 = re.compile(
    r"catch\s*(?:\([^)]*\))?\s*\{(?:(?!\n\s*\}).){0,600}?(?:sendStatus\(\s*200|status\(\s*200)", re.S)
SUCCESS = re.compile(r"['\"]success['\"]", re.I)
MONEY_FILE = re.compile(r"paystack|webhook|charge|payment|settle|funding", re.I)
CONST_TIME = re.compile(r"timingSafeEqual|compare_digest|hash_equals|secure_compare|hmac\.Equal|"
                        r"constant_time_compare|MessageDigest\.isEqual|FixedTimeEquals", re.I)
AMOUNT_COMPARE = re.compile(
    r"amount\w*['\")\]]*\s*(?:!==?|===?|<|>)|(?:!==?|===?|<|>)\s*[\w.$>\[\]'\"-]*amount", re.I)
CURRENCY_COMPARE = re.compile(
    r"currency\w*['\")\]]*\s*(?:!==?|===?)|(?:!==?|===?)\s*[\w.$>\[\]'\"-]*currency|"
    r"(?:EqualFold|equalsIgnoreCase|strcasecmp|localeCompare)\([^)\n]*currency|"
    r"currency\w*(?:\(\))?\.(?:equals|equalsIgnoreCase|localeCompare|toUpperCase|toLowerCase|upper|lower)\(", re.I)
CLIENT_AMOUNT = re.compile(
    r"\{[^}\n]*\bamount\b[^}\n]*\}\s*=\s*(?:await\s+)?(?:req|request|ctx\.request)\b|"
    r"\b(?:req|request)\.(?:body|json|data|POST|GET|form|query)\b[^\n;]*\bamount\b|"
    r"\$_(?:POST|GET|REQUEST)\[['\"]amount", re.I)
IDEMPOTENT = re.compile(
    r"idempoten|already|duplicate|processed|fulfilled|completed|on conflict|unique|for update|get_or_create|"
    r"firstOrCreate|status['\"]?\s*[:=!]+\s*['\"]pending", re.I)
SUBUNIT = re.compile(r"\*\s*100\b|\b100\s*\*|kobo|subunit|pesewa|cents|minor", re.I)


def label(severity):
    return "CHECK" if severity == "check" else severity.upper() + " if confirmed"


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


def product_of(path, root, cache):
    """Nearest folder at or above path, inside root, that holds a manifest."""
    folder = os.path.dirname(path)
    top = root if os.path.isdir(root) else os.path.dirname(root)
    start = folder
    if start not in cache:
        while True:
            try:
                if MANIFESTS & set(os.listdir(folder or ".")):
                    break
            except OSError:
                pass
            if os.path.abspath(folder) == os.path.abspath(top):
                break
            folder = os.path.dirname(folder)
        cache[start] = folder
    return cache[start]


def scan(root):
    findings, sources, cache, count = [], [], {}, 0

    def add(rule, severity, path, line, message):
        findings.append({"rule": rule, "severity": severity, "file": path,
                         "line": line, "message": message})

    line_of = lambda text, m: text.count("\n", 0, m.start()) + 1

    # Pass 1: keys everywhere, and collect the source files.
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
        sources.append((rel, product_of(path, root, cache), strip_comments(raw, ext)))

    paystack = [f for f in sources if re.search("paystack", f[2], re.I)]
    products = {product for _, product, _ in paystack}

    def elsewhere(pattern, rel, product, money_only=True):
        """Other files in the same product that seem to hold the missing check."""
        hits = [(not re.search("paystack", code, re.I), other) for other, prod, code in sources
                if prod == product and other != rel and pattern.search(code)
                and (not money_only or MONEY_FILE.search(code))]
        return [other for _, other in sorted(hits)[:2]]

    # Pass 2: Paystack code, with the rest of the product as context.
    for rel, product, code in paystack:
        def missing(rule, severity, line, message, pattern, money_only=True):
            if pattern.search(code):
                return
            others = elsewhere(pattern, rel, product, money_only)
            if others:
                severity = "check"
                message += " Something like it is in " + " and ".join(others) + ": confirm this path reaches it."
            add(rule, severity, rel, line, message)

        api = next((m for m in API.finditer(code)
                    if not CSP.search(code[code.rfind("\n", 0, m.start()) + 1:
                                           (code.find("\n", m.end()) + 1 or len(code))])), None)
        if api and CLIENT.search(code):
            add("PS03", "high", rel, line_of(code, api),
                "Looks like browser code calling the Paystack API. The call needs the secret key, so move it to the server.")

        event, verify, init = EVENT.search(code), VERIFY.search(code), INIT.search(code)
        legacy, current = LEGACY_SIG.search(code), CURRENT_SIG.search(code)
        signed = legacy or current
        if event:
            missing("PS04", "critical", line_of(code, event),
                    "Handles charge.success with no signature check in this file. If nothing checks it, anyone can post a fake payment.",
                    re.compile(LEGACY_SIG.pattern + "|" + CURRENT_SIG.pattern, re.I))
        if signed:
            at = line_of(code, signed)
            m = STRINGIFIED.search(code)
            if m:
                add("PS05", "high", rel, line_of(code, m),
                    "Signature is computed over re-serialised JSON. Hash the exact raw request body instead.")
            else:
                m = STRINGIFY_BODY.search(code)
                if m:
                    add("PS05", "check", rel, line_of(code, m),
                        "The parsed body is turned back into JSON near a signature check. Confirm the signature always uses the raw body.")
            if legacy:
                missing("PS06", "medium", at,
                        "Reads only the deprecated x-paystack-signature header. Add Paystack-Signature support before deleting "
                        "the secret key, or webhooks will stop. The old header still arrives while a secret key exists.",
                        CURRENT_SIG)
            missing("PS07", "medium", at, "No constant-time comparison found for the signature.", CONST_TIME, money_only=False)
        confirms = event or verify
        if confirms:
            at = line_of(code, confirms)
            missing("PS08", "critical", at,
                    "Confirms a payment but no amount comparison found in this file. A small payment could unlock a large order.",
                    AMOUNT_COMPARE)
            missing("PS09", "medium", at, "No currency comparison found where the payment is confirmed.", CURRENCY_COMPARE)
            missing("PS10", "high", at,
                    "No sign of duplicate protection. The callback, webhook and retries can each deliver value.", IDEMPOTENT)
            missing("PS11", "high", at,
                    "Never checks for 'success'. An event name or the top-level status is not enough; check data.status.", SUCCESS)
        if init:
            m = CLIENT_AMOUNT.search(code)
            if m:
                add("PS12", "high", rel, line_of(code, m),
                    "Amount appears to come from the request. Look the price up on the server from the order.")
            missing("PS13", "check", line_of(code, init),
                    "No sign of subunit conversion. Paystack expects the amount multiplied by 100 (kobo for naira).", SUBUNIT)
        m = CATCH_200.search(code) if event else None
        if m:
            add("PS14", "high", rel, line_of(code, m),
                "Answers 200 after an error. Paystack will not retry, so a paid customer may never be credited.")

    findings.sort(key=lambda f: (ORDER[f["severity"]], f["file"], f["line"], f["rule"]))
    names = sorted(os.path.relpath(p or ".", root if os.path.isdir(root) else os.path.dirname(root) or ".") for p in products)
    return {"files_scanned": count, "paystack_code_found": bool(paystack),
            "products": names, "findings": findings}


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
    if len(result["products"]) > 1:
        print("Paystack code is in more than one product. Trace and judge each one: " + ", ".join(result["products"]))
    for f in result["findings"]:
        print(mask(f"[{label(f['severity'])}] {f['rule']} {f['file']}:{f['line']}\n    {f['message']}"))
    print(f"\n{len(result['findings'])} lead(s). These are text matches: read the code to confirm each one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
