#!/usr/bin/env python3
"""
leak-browser v2.4
© 2027 fszyszkv

Tryby:
  • email            → online (LeakDB + XposedOrNot)
  • email-domains    → online (LeakDB) dla domeny e-mail
  • domain           → online (leaker + LeakDB) dla strony internetowej
  • dumps            → offline: -p (parser) lub -bc (h8mail)
  • dehash           → dehaszowanie MD5/SHA1/SHA256/SHA512/NTLM

Nowości v2.4:
  • -d = substring search (nie tylko sufiks domeny)
  • -dh dehashuje także zahashowane loginy (emaile), żeby -d je znalazł
  • --max-dehash-logins – limit dehashowania hashed logins
  • pełna obsługa kombinacji: -p/-bc + -e/-d + -dh
"""

import subprocess
import json
import sys
import gzip
import hashlib
from pathlib import Path
from typing import List, Optional
from datetime import datetime
import urllib.request
import urllib.error
import urllib.parse

import colorama
colorama.init()

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import (
    Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
)

# ---------- Ścieżki ----------
BASE = Path(__file__).parent.resolve()
LEAKDB_SCRIPT = BASE / "LeakDB" / "leakdb.py"
OUTPUT_DIR = BASE / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

AUTHOR = "fszyszkv"
COPYRIGHT = f"© 2027 {AUTHOR}"
VERSION = "2.4"

console = Console()
app = typer.Typer(
    name="leak-browser",
    help=(
        "🕵️  Przeglądarka wycieków + dehaszowanie.\n\n"
        f"[dim]{COPYRIGHT}[/dim]"
    ),
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
    epilog=f"[dim]{COPYRIGHT} · leak-browser v{VERSION}[/dim]",
)


# =========================================================
#  Helpery
# =========================================================
def run_command(cmd, timeout=300):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", f"Nie znaleziono: {cmd[0]}", -1
    except Exception as e:
        return "", str(e), -1


def save_json(data, filename):
    path = OUTPUT_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return path


def parse_json_file(path):
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return None
    return None


def parse_jsonl(text):
    items = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


# =========================================================
#  h8mail
# =========================================================
def _h8mail_prefixes():
    candidates = [
        [sys.executable, "-m", "h8mail.h8mail"],
        ["py", "-3.11", "-m", "h8mail.h8mail"],
        ["h8mail"],
    ]
    working = []
    for prefix in candidates:
        try:
            r = subprocess.run(prefix + ["--help"], capture_output=True,
                               text=True, timeout=15)
            if r.returncode == 0:
                working.append(prefix)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return working


_H8MAIL_PREFIX = None


def get_h8mail_prefix():
    global _H8MAIL_PREFIX
    if _H8MAIL_PREFIX is None:
        working = _h8mail_prefixes()
        _H8MAIL_PREFIX = working[0] if working else []
        if _H8MAIL_PREFIX:
            console.print(f"[dim]h8mail wykryty jako: {' '.join(_H8MAIL_PREFIX)}[/dim]")
    return _H8MAIL_PREFIX


def run_h8mail(target, target_type, local_breach=None, breachcomp=None):
    """target_type: 'email' (użyje -t) lub 'domain' (użyje -q)."""
    prefix = get_h8mail_prefix()
    if not prefix:
        console.print("[yellow]⚠ h8mail: nie znaleziono instalacji.[/yellow]")
        return None
    out_file = OUTPUT_DIR / f"h8mail_{target_type}_{target}.json"
    base_target_args = ["-t", target] if target_type == "email" else ["-q", target]

    def _attempt(mode_flag, path):
        args = list(mode_flag) + [str(path)] + base_target_args + ["-j", str(out_file)]
        return run_command(prefix + args, timeout=None)

    if breachcomp:
        stdout, stderr, code = _attempt(["-bc"], breachcomp)
        if code != 0 and sys.platform == "win32":
            console.print("[yellow]⚠ -bc nie zadziałał. Fallback na -lb...[/yellow]")
            stdout, stderr, code = _attempt(["-lb"], breachcomp)
    elif local_breach:
        stdout, stderr, code = _attempt(["-lb"], local_breach)
    else:
        return None
    if code != 0:
        console.print(f"[yellow]⚠ h8mail kod {code}: {(stderr or stdout)[:300]}[/yellow]")
    return parse_json_file(out_file)


# =========================================================
#  LeakDB
# =========================================================
def run_leakdb(target, target_type):
    if not LEAKDB_SCRIPT.exists():
        console.print(f"[yellow]⚠ Brak pliku: {LEAKDB_SCRIPT}[/yellow]")
        return None
    out_file = OUTPUT_DIR / f"leakdb_{target_type}_{target}.json"
    cmd = [sys.executable, str(LEAKDB_SCRIPT)]
    cmd += ["-e", target] if target_type == "email" else ["-d", target]
    cmd += ["-o", str(out_file)]
    stdout, stderr, code = run_command(cmd)
    if code != 0:
        return parse_json_file(out_file)
    data = parse_json_file(out_file)
    if data is not None:
        return data
    if stdout.strip():
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"raw_text": stdout}
    return None


# =========================================================
#  XposedOrNot
# =========================================================
def run_xposedornot(target):
    if "@" not in target:
        return None
    url = "https://api.xposedornot.com/v1/breach-analytics?email=" + urllib.request.quote(target)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"leak-browser/{VERSION}"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        save_json(data, f"xposed_{target}.json")
        return data
    except urllib.error.HTTPError as e:
        if e.code == 404:
            data = {"breaches": []}
            save_json(data, f"xposed_{target}.json")
            return data
    except Exception:
        pass
    return None


# =========================================================
#  leaker
# =========================================================
def run_leaker_domain(domain):
    try:
        r = subprocess.run(["leaker", "--version"], capture_output=True,
                           text=True, timeout=10)
        if r.returncode != 0:
            return None
    except FileNotFoundError:
        return None
    sources = "proxynova,breachdirectory,intelx"
    cmd = ["leaker", "domain", domain, "-j", "-s", sources]
    stdout, stderr, code = run_command(cmd, timeout=120)
    if code != 0:
        cmd = ["leaker", "domain", domain, "-j"]
        stdout, stderr, code = run_command(cmd, timeout=120)
        if code != 0:
            return None
    items = parse_jsonl(stdout)
    save_json({"items": items}, f"leaker_domain_{domain}.json")
    return items


# =========================================================
#  DEHASZOWANIE
# =========================================================
HASH_SIGNATURES = {
    "MD5": {"len": 32}, "SHA1": {"len": 40}, "SHA256": {"len": 64},
    "SHA512": {"len": 128}, "NTLM": {"len": 32},
}


def detect_hash_type(h: str) -> Optional[str]:
    h = h.strip()
    if not h or not all(c in "0123456789abcdefABCDEF" for c in h):
        return None
    for name, sig in HASH_SIGNATURES.items():
        if len(h) == sig["len"]:
            return name
    return None


def hash_matches(h: str, plaintext: str, algo: str) -> bool:
    algo = algo.upper()
    try:
        if algo == "MD5":
            return hashlib.md5(plaintext.encode()).hexdigest().lower() == h.lower()
        if algo == "SHA1":
            return hashlib.sha1(plaintext.encode()).hexdigest().lower() == h.lower()
        if algo == "SHA256":
            return hashlib.sha256(plaintext.encode()).hexdigest().lower() == h.lower()
        if algo == "SHA512":
            return hashlib.sha512(plaintext.encode()).hexdigest().lower() == h.lower()
        if algo == "NTLM":
            return hashlib.new('md4', plaintext.encode('utf-16le')).hexdigest().lower() == h.lower()
    except ValueError:
        return False
    return False


def crack_with_wordlist(h: str, algo: str, wordlist_path: Path) -> Optional[str]:
    if not wordlist_path or not wordlist_path.exists():
        return None
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                word = line.strip()
                if word and hash_matches(h, word, algo):
                    return word
    except Exception:
        pass
    return None


def crack_with_weakpass(h: str) -> Optional[str]:
    url = "https://weakpass.com/api?hash=" + urllib.parse.quote(h)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"leak-browser/{VERSION}"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = resp.read().decode("utf-8", errors="replace").strip()
            if not data:
                return None
            try:
                obj = json.loads(data)
                if isinstance(obj, dict):
                    for key in ("password", "plaintext", "result", "pass"):
                        if key in obj and obj[key]:
                            return str(obj[key])
                elif isinstance(obj, list) and obj:
                    return str(obj[0])
            except json.JSONDecodeError:
                return data
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
    except Exception:
        pass
    return None


def dehash_single(h: str, algo: Optional[str] = None,
                  wordlist: Optional[Path] = None,
                  use_weakpass: bool = True) -> dict:
    h = h.strip()
    if not h:
        return {"hash": h, "algo": None, "plaintext": None, "method": None}
    detected = algo or detect_hash_type(h)
    if not detected:
        return {"hash": h, "algo": "UNKNOWN", "plaintext": None, "method": None}
    if use_weakpass:
        pt = crack_with_weakpass(h)
        if pt:
            return {"hash": h, "algo": detected, "plaintext": pt, "method": "Weakpass"}
    if wordlist:
        pt = crack_with_wordlist(h, detected, wordlist)
        if pt:
            return {"hash": h, "algo": detected, "plaintext": pt,
                    "method": f"wordlist:{wordlist.name}"}
    return {"hash": h, "algo": detected, "plaintext": None, "method": None}


# =========================================================
#  Parser dumpów
# =========================================================
def collect_dump_files(paths):
    files = []
    for p in paths:
        p = Path(p)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix.lower() in (".txt", ".gz", ""):
                    files.append(f)
        else:
            console.print(f"[red]Nie istnieje: {p}[/red]")
    return files


def parse_dump_file(path: Path, limit: Optional[int] = None,
                    progress=None, task=None):
    """Strumieniowo parsuje plik. Zwraca listę dictów {email, value, kind, source}."""
    path = Path(path)
    is_gz = path.suffix.lower() == ".gz"
    creds = []

    try:
        opener = gzip.open if is_gz else open
        with opener(path, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if limit and len(creds) >= limit:
                    break
                line = line.strip()
                if not line or ":" not in line:
                    continue
                parts = line.split(":", 1)
                if len(parts) != 2:
                    continue
                login, value = parts[0].strip(), parts[1].strip()
                if not login or not value:
                    continue
                if " " in login or "\t" in login:
                    continue
                kind = "hash" if detect_hash_type(value) else "cleartext"
                login_kind = "hash" if detect_hash_type(login) else "cleartext"
                creds.append({
                    "email": login,
                    "value": value,
                    "kind": kind,
                    "login_kind": login_kind,
                    "source": path.name,
                })
                if progress and task is not None and len(creds) % 100000 == 0:
                    progress.update(task,
                                    description=f"{path.name}: {len(creds)} rekordów")
    except Exception as e:
        console.print(f"[red]Błąd parsowania {path.name}: {e}[/red]")
    return creds


# =========================================================
#  Ekstrakcja
# =========================================================
def _iter_leakdb_items(ldb):
    if isinstance(ldb, list):
        yield from ldb
        return
    if not isinstance(ldb, dict):
        return
    for key in ("results", "data", "entries", "records", "result", "matches"):
        v = ldb.get(key)
        if isinstance(v, list):
            yield from v
            return
        if isinstance(v, dict):
            for k2 in ("results", "data", "entries", "records"):
                v2 = v.get(k2)
                if isinstance(v2, list):
                    yield from v2
                    return


def extract_credentials(results):
    creds = []
    h8 = results.get("h8mail")
    if isinstance(h8, dict):
        for t in h8.get("targets") or []:
            if not isinstance(t, dict):
                continue
            email = t.get("target", "")
            for entry in t.get("data") or []:
                if not isinstance(entry, dict):
                    continue
                pwd = entry.get("password") or entry.get("pwd") or ""
                hsh = entry.get("hash") or entry.get("hash_password") or ""
                src = entry.get("source") or entry.get("db") or entry.get("breach") or "local"
                if pwd:
                    creds.append({"email": email, "value": pwd, "kind": "cleartext", "source": str(src)})
                elif hsh:
                    creds.append({"email": email, "value": hsh, "kind": "hash", "source": str(src)})

    for item in _iter_leakdb_items(results.get("leakdb")):
        if not isinstance(item, dict):
            continue
        email = item.get("email") or item.get("username") or item.get("user") or item.get("login") or ""
        pwd = item.get("password") or item.get("pwd") or item.get("pass") or item.get("cleartext") or ""
        hsh = item.get("hash") or item.get("hashed_password") or item.get("hashed") or ""
        src = item.get("source") or item.get("database") or item.get("breach") or "leakdb"
        if pwd:
            creds.append({"email": email, "value": pwd, "kind": "cleartext", "source": str(src)})
        elif hsh:
            creds.append({"email": email, "value": hsh, "kind": "hash", "source": str(src)})

    for item in results.get("leaker") or []:
        if not isinstance(item, dict):
            continue
        email = item.get("email") or item.get("username") or item.get("login") or item.get("user") or ""
        pwd = item.get("password") or item.get("pass") or item.get("cleartext") or ""
        hsh = item.get("hash") or item.get("hashed_password") or item.get("hashed") or ""
        src = item.get("source") or item.get("database") or item.get("breach") or "leaker"
        url = item.get("url") or item.get("domain") or ""
        if url and not email:
            email = url
        if pwd:
            creds.append({"email": email, "value": pwd, "kind": "cleartext", "source": str(src)})
        elif hsh:
            creds.append({"email": email, "value": hsh, "kind": "hash", "source": str(src)})

    for c in results.get("_fulldump") or []:
        creds.append(c)

    seen, out = set(), []
    for c in creds:
        key = (c["email"].lower(), c["value"])
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def extract_breaches(results):
    names = set()
    xo = results.get("xposed")
    if isinstance(xo, dict):
        eb = xo.get("ExposedBreaches")
        if isinstance(eb, dict):
            for b in eb.get("breaches_details") or []:
                if isinstance(b, dict):
                    n = b.get("breach") or b.get("name") or b.get("breach_name")
                    if n:
                        names.add(str(n))
                elif isinstance(b, str):
                    names.add(b)
        elif isinstance(eb, list):
            for b in eb:
                if isinstance(b, dict):
                    n = b.get("breach") or b.get("name")
                    if n:
                        names.add(str(n))
                elif isinstance(b, str):
                    names.add(b)
        br = xo.get("breaches")
        if isinstance(br, list):
            for b in br:
                if isinstance(b, str):
                    names.add(b)
                elif isinstance(b, dict):
                    n = b.get("breach") or b.get("name")
                    if n:
                        names.add(str(n))
    for item in results.get("leaker") or []:
        if isinstance(item, dict):
            for k in ("source", "database", "breach", "breach_name"):
                v = item.get(k)
                if v:
                    names.add(str(v))
    return sorted(names)


# =========================================================
#  Raporty czytelne
# =========================================================
def _html_escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def generate_html_report(target, target_type, mode, timestamp, creds, breaches, results):
    rows = ""
    for i, c in enumerate(creds, 1):
        value_html = _html_escape(c["value"])
        if c.get("plaintext"):
            value_html = (f"<span class='hash'>{_html_escape(c['value'])}</span> "
                          f"<span class='arrow'>→</span> "
                          f"<span class='plain'>{_html_escape(c['plaintext'])}</span>")
        kind_label = c["kind"]
        if c.get("plaintext"):
            kind_label = f"{c['kind']}→cleartext"
        email_html = _html_escape(c['email'])
        if c.get("email_was_hashed"):
            email_html = (f"<span class='plain'>{email_html}</span> "
                          f"<span class='dim'>(dehashed)</span>")
        rows += f"""
        <tr>
            <td class="num">{i}</td>
            <td class="email">{email_html}</td>
            <td class="value">{value_html}</td>
            <td class="kind">{_html_escape(kind_label)}</td>
            <td class="src">{_html_escape(c['source'])}</td>
        </tr>"""

    breaches_html = "".join(f"<li>{_html_escape(b)}</li>" for b in breaches) or "<li class='dim'>(brak)</li>"
    sources_html = "".join(
        f"<li>{_html_escape(s)}: "
        f"<b class='{'ok' if d is not None else 'err'}'>{'OK' if d is not None else 'ERROR'}</b></li>"
        for s, d in results.items() if not s.startswith("_")
    )

    return f"""<!DOCTYPE html>
<html lang="pl"><head><meta charset="utf-8">
<title>Leak-Browser — {_html_escape(target)}</title>
<style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
           background: #0d1117; color: #c9d1d9; margin: 0; padding: 30px; line-height: 1.5; }}
    h1 {{ color: #58a6ff; margin-top: 0; }}
    h2 {{ color: #79c0ff; border-bottom: 1px solid #30363d;
         padding-bottom: 8px; margin-top: 35px; }}
    .meta {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
            padding: 18px 22px; margin-bottom: 25px; }}
    .meta p {{ margin: 6px 0; }}
    .meta span {{ color: #58a6ff; font-weight: 600; display: inline-block; min-width: 90px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 12px;
            background: #161b22; border-radius: 8px; overflow: hidden; }}
    th {{ background: #21262d; padding: 12px; text-align: left;
         color: #79c0ff; font-weight: 600; border-bottom: 1px solid #30363d; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
    tr:hover td {{ background: #1c2128; }}
    td.num {{ color: #6e7681; text-align: right; width: 60px; }}
    td.email {{ color: #7ee787; font-family: ui-monospace, monospace; }}
    td.value {{ font-family: ui-monospace, monospace; }}
    td.src, td.kind {{ color: #8b949e; font-size: 0.9em; }}
    .hash {{ color: #8b949e; }}
    .arrow {{ color: #58a6ff; font-weight: bold; margin: 0 4px; }}
    .plain {{ color: #f0883e; font-weight: bold; }}
    ul {{ padding-left: 22px; }} li {{ margin: 4px 0; }}
    .ok {{ color: #3fb950; }} .err {{ color: #f85149; }} .dim {{ color: #6e7681; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px;
             font-size: 0.8em; font-weight: 600; }}
    .badge-count {{ background: #1f6feb33; color: #79c0ff; }}
    .footer {{ margin-top: 40px; text-align: center; color: #6e7681;
              font-size: 0.85em; padding-top: 20px; border-top: 1px solid #30363d; }}
</style></head><body>
<h1>🕵️ Leak-Browser — raport</h1>
<div class="meta">
    <p><span>Cel:</span> {_html_escape(target)}</p>
    <p><span>Typ:</span> {_html_escape(target_type)}</p>
    <p><span>Tryb:</span> {_html_escape(mode)}</p>
    <p><span>Data:</span> {_html_escape(timestamp)}</p>
</div>
<h2>🔑 Poświadczenia <span class="badge badge-count">{len(creds)}</span></h2>
<table><tr><th>#</th><th>Email / Login</th><th>Hasło / Hash</th>
    <th>Typ</th><th>Źródło</th></tr>
    {rows or '<tr><td colspan="5" class="dim">(nie znaleziono poświadczeń)</td></tr>'}
</table>
<h2>📋 Wycieki / źródła <span class="badge badge-count">{len(breaches)}</span></h2>
<ul>{breaches_html}</ul>
<h2>📊 Status źródeł</h2>
<ul>{sources_html}</ul>
<div class="footer">
    {COPYRIGHT} · leak-browser v{VERSION} · wygenerowano {_html_escape(timestamp)}
</div></body></html>"""


def save_readable_report(target, target_type, results, mode, creds, breaches):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    safe = target.replace("/", "_").replace("\\", "_").replace(":", "_")

    lines = []
    lines.append("=" * 72)
    lines.append(f"  LEAK-BROWSER REPORT  ·  {COPYRIGHT}")
    lines.append("=" * 72)
    lines.append(f"  Cel:    {target}")
    lines.append(f"  Typ:    {target_type}")
    lines.append(f"  Tryb:   {mode}")
    lines.append(f"  Data:   {timestamp}")
    lines.append("=" * 72)
    lines.append("")

    lines.append(f"🔑 POŚWIADCZENIA ({len(creds)})")
    lines.append("-" * 72)
    if creds:
        for i, c in enumerate(creds, 1):
            if c.get("plaintext"):
                value = f"{c['value']}  →  {c['plaintext']}"
                kind = f"{c['kind']}→cleartext"
            else:
                value = c["value"]
                kind = c["kind"]
            email_display = c["email"]
            if c.get("email_was_hashed"):
                email_display += "  (dehashed)"
            lines.append(f"{i:6}. {email_display}")
            lines.append(f"        {value}")
            lines.append(f"        Typ: {kind}  |  Źródło: {c['source']}")
    else:
        lines.append("  (nie znaleziono poświadczeń)")
    lines.append("")

    if breaches:
        lines.append(f"📋 WYCIEKI / ŹRÓDŁA ({len(breaches)})")
        lines.append("-" * 72)
        for b in breaches:
            lines.append(f"  • {b}")
        lines.append("")

    lines.append("📊 STATUS ŹRÓDEŁ")
    lines.append("-" * 72)
    for source, data in results.items():
        if source.startswith("_"):
            continue
        status = "OK" if data is not None else "ERROR / POMINIĘTE"
        lines.append(f"  {source:20s} {status}")
    lines.append("")
    lines.append("=" * 72)
    lines.append(f"  {COPYRIGHT} · leak-browser v{VERSION}")
    lines.append("=" * 72)

    txt_file = OUTPUT_DIR / f"report_{target_type}_{safe}.txt"
    txt_file.write_text("\n".join(lines), encoding="utf-8")

    html = generate_html_report(target, target_type, mode, timestamp, creds, breaches, results)
    html_file = OUTPUT_DIR / f"report_{target_type}_{safe}.html"
    html_file.write_text(html, encoding="utf-8")

    return txt_file, html_file


# =========================================================
#  Wyświetlanie
# =========================================================
def print_credentials(creds, show_hashes=True):
    if not creds:
        console.print(Panel("[yellow]🔑 Nie znaleziono poświadczeń.[/yellow]", border_style="yellow"))
        return
    visible = [c for c in creds if show_hashes or c["kind"] == "cleartext"]
    cleartext_n = sum(1 for c in visible if c["kind"] == "cleartext")
    hash_n = sum(1 for c in visible if c["kind"] == "hash")
    dehashed_n = sum(1 for c in visible if c.get("plaintext"))

    summary = (f"[bold green]✅ {len(visible)} poświadczeń[/bold green] "
               f"([green]cleartext: {cleartext_n}[/green], "
               f"[dim]hash: {hash_n}[/dim]")
    if dehashed_n:
        summary += f", [magenta]dehashed: {dehashed_n}[/magenta]"
    summary += ")"
    console.print(Panel.fit(summary, border_style="green"))

    MAX = 100
    shown = visible[:MAX]
    if len(visible) > MAX:
        console.print(f"[dim]Pokazuję pierwsze {MAX}. Pełna lista w raporcie TXT/HTML.[/dim]")

    table = Table(title="🔑 Poświadczenia", show_lines=False)
    table.add_column("#", style="dim", width=5, justify="right")
    table.add_column("Email / Login", style="cyan", overflow="fold")
    table.add_column("Hasło / Hash", style="bold yellow", overflow="fold")
    table.add_column("Typ", style="green")
    table.add_column("Źródło", style="dim")

    for i, c in enumerate(shown, 1):
        if c.get("plaintext"):
            value = f"{c['value']} [magenta]→ {c['plaintext']}[/magenta]"
            typ = f"[green]{c['kind']}[/green]→[magenta]cleartext[/magenta]"
        else:
            value = c["value"]
            typ = "[green]cleartext[/green]" if c["kind"] == "cleartext" else "[dim]hash[/dim]"
        email_display = c["email"]
        if c.get("email_was_hashed"):
            email_display += " [dim](dehashed)[/dim]"
        table.add_row(str(i), email_display, value, typ, c["source"])
    console.print(table)


def print_breaches(breaches):
    if not breaches:
        return
    console.print(f"\n[bold cyan]📋 Wykryte wycieki / źródła:[/bold cyan]")
    for name in breaches:
        console.print(f"  [red]•[/red] {name}")


def print_source_status(results):
    table = Table(title="📊 Status źródeł", show_lines=False)
    table.add_column("Źródło", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold")
    for source, data in results.items():
        if source.startswith("_"):
            continue
        if data is None:
            table.add_row(source, "[red]błąd / brak danych[/red]")
        else:
            table.add_row(source, "[green]OK[/green]")
    console.print(table)


# =========================================================
#  Dehaszowanie wsadowe
# =========================================================
def dehash_all(creds, wordlist, use_weakpass, label="hashe"):
    hash_creds = [c for c in creds if c["kind"] == "hash" and not c.get("plaintext")]
    if not hash_creds:
        return
    unique_hashes = list({c["value"] for c in hash_creds})
    console.print(f"\n[cyan]🔓 Dehaszowanie {len(unique_hashes)} unikalnych {label} "
                  f"({len(hash_creds)} rekordów)...[/cyan]")

    cache = {}
    cracked = 0
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as p:
        task = p.add_task("dehash...", total=len(unique_hashes))
        for i, h in enumerate(unique_hashes):
            res = dehash_single(h, wordlist=wordlist, use_weakpass=use_weakpass)
            cache[h] = (res.get("plaintext"), res.get("method"))
            if res.get("plaintext"):
                cracked += 1
            p.update(task, advance=1,
                     description=f"dehash: {i+1}/{len(unique_hashes)} "
                                 f"(złamano: {cracked})")

    for c in hash_creds:
        pt, method = cache.get(c["value"], (None, None))
        if pt:
            c["plaintext"] = pt
            c["dehash_method"] = method

    console.print(f"[green]✔ Złamano {cracked}/{len(unique_hashes)} unikalnych {label}[/green]")


def dehash_hashed_logins(creds, wordlist, use_weakpass, max_logins=None):
    """Dehashuje loginy (emaile) w formie hashy, żeby -d mógł je znaleźć."""
    hashed_logins = list({c["email"] for c in creds if detect_hash_type(c["email"])})
    if not hashed_logins:
        return

    total = len(hashed_logins)
    if max_logins and total > max_logins:
        console.print(f"[yellow]⚠ Wykryto {total} hashed logins. "
                      f"Dehashuję tylko pierwsze {max_logins} (limit --max-dehash-logins).[/yellow]")
        hashed_logins = hashed_logins[:max_logins]
    else:
        console.print(f"\n[cyan]🔓 Dehashowanie {len(hashed_logins)} unikalnych hashed logins "
                      f"(może być wolne)...[/cyan]")

    cache = {}
    cracked = 0
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as p:
        task = p.add_task("dehash logins...", total=len(hashed_logins))
        for i, h in enumerate(hashed_logins):
            res = dehash_single(h, wordlist=wordlist, use_weakpass=use_weakpass)
            cache[h] = res.get("plaintext")
            if res.get("plaintext"):
                cracked += 1
            p.update(task, advance=1,
                     description=f"dehash logins: {i+1}/{len(hashed_logins)} "
                                 f"(złamano: {cracked})")

    # Nadpisz email na plaintext jeśli złamano
    for c in creds:
        pt = cache.get(c["email"])
        if pt:
            c["email_was_hashed"] = True
            c["email_original_hash"] = c["email"]
            c["email"] = pt

    console.print(f"[green]✔ Złamano {cracked}/{len(hashed_logins)} hashed logins[/green]")


# =========================================================
#  Zapis + wyświetlenie
# =========================================================
def _save_and_display(target, target_type, results, mode, show_hashes=True,
                      dehash_enabled=False, wordlist=None, no_weakpass=False):
    creds = extract_credentials(results)
    breaches = extract_breaches(results)

    if dehash_enabled:
        dehash_all(creds, wordlist, not no_weakpass)

    txt_file, html_file = save_readable_report(target, target_type, results, mode, creds, breaches)

    raw_json = OUTPUT_DIR / f"raw_{target_type}_{target.replace('/', '_').replace(':', '_')}.json"
    save_json({
        "tool": "leak-browser", "version": VERSION, "copyright": COPYRIGHT,
        "target": target, "target_type": target_type, "mode": mode,
        "timestamp": datetime.now().isoformat(), "sources": results,
    }, raw_json.name)

    console.print()
    print_credentials(creds, show_hashes=show_hashes)
    print_breaches(breaches)
    console.print()
    print_source_status(results)
    console.print(f"\n[green]✔ Raport TXT:[/green]  [bold]{txt_file}[/bold]")
    console.print(f"[green]✔ Raport HTML:[/green] [bold]{html_file}[/bold]")
    console.print(f"[dim]✔ Surowe JSON:[/dim]   [bold]{raw_json}[/bold]")


# =========================================================
#  Tryby online (email / email-domains / domain)
# =========================================================
def _run_email_online(target, show_hashes=True, dehash_enabled=False,
                      wordlist=None, no_weakpass=False):
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]email[/yellow] · [magenta]online[/magenta]\n"
        f"Cel: [white]{target}[/white]  ·  [dim]{COPYRIGHT}[/dim]",
        border_style="cyan",
    ))
    results = {}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console) as p:
        t = p.add_task("LeakDB...", total=None)
        results["leakdb"] = run_leakdb(target, "email")
        p.update(t, description="XposedOrNot...")
        results["xposed"] = run_xposedornot(target)
        p.update(t, description="Gotowe.")
    _save_and_display(target, "email", results, "online", show_hashes,
                      dehash_enabled, wordlist, no_weakpass)


def _run_email_domain_online(domain, show_hashes=True, dehash_enabled=False,
                              wordlist=None, no_weakpass=False):
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]email-domains[/yellow] · [magenta]online[/magenta]\n"
        f"Domena e-mail: [white]{domain}[/white]  ·  [dim]{COPYRIGHT}[/dim]",
        border_style="cyan",
    ))
    results = {}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console) as p:
        t = p.add_task("LeakDB...", total=None)
        results["leakdb"] = run_leakdb(domain, "domain")
        p.update(t, description="Gotowe.")
    _save_and_display(domain, "domain", results, "online", show_hashes,
                      dehash_enabled, wordlist, no_weakpass)


def _run_domain_online(domain, show_hashes=True, dehash_enabled=False,
                       wordlist=None, no_weakpass=False):
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]domain[/yellow] · [magenta]online[/magenta]\n"
        f"Strona: [white]{domain}[/white]  ·  [dim]{COPYRIGHT}[/dim]",
        border_style="cyan",
    ))
    results = {}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console) as p:
        t = p.add_task("leaker...", total=None)
        results["leaker"] = run_leaker_domain(domain)
        p.update(t, description="LeakDB...")
        results["leakdb"] = run_leakdb(domain, "domain")
        p.update(t, description="Gotowe.")
    _save_and_display(domain, "domain", results, "online", show_hashes,
                      dehash_enabled, wordlist, no_weakpass)


# =========================================================
#  Tryb dumps – UNIFIED
# =========================================================
def _run_dumps_unified(paths, breachcomp, exact_email=None, search=None,
                       dehash_enabled=False, wordlist=None, no_weakpass=False,
                       limit=None, max_dehash_logins=None, show_hashes=True):
    """
    Ujednolicony handler trybu dumps.

    • exact_email (-e)  → dokładny match (case-insensitive)
    • search (-d)       → substring match w login i hasło
    • brak obu          → cały dump
    • dehash_enabled    → dodatkowo dehashuje wartości i (jeśli -d) loginy
    """
    # ---- ŚCIEŻKA -bc (przez h8mail, szybko przez bash grep) ----
    if breachcomp:
        if not (exact_email or search):
            console.print("[red]-bc wymaga -e lub -d.[/red]")
            raise typer.Exit(1)
        target = exact_email or search
        target_type = "email" if exact_email else "domain"
        console.print(Panel.fit(
            f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]dumps[/yellow] · "
            f"[magenta]-bc (h8mail)[/magenta]\n"
            f"Cel: [white]{target}[/white]  ·  [dim]{COPYRIGHT}[/dim]",
            border_style="cyan",
        ))
        results = {"h8mail": run_h8mail(target, target_type, breachcomp=breachcomp)}
        if dehash_enabled:
            creds = extract_credentials(results)
            dehash_all(creds, wordlist, not no_weakpass)
        _save_and_display(target, "dumps", results, "dumps-bc", show_hashes,
                          dehash_enabled=False, wordlist=None, no_weakpass=False)
        return

    # ---- ŚCIEŻKA -p (parser własny) ----
    files = collect_dump_files(paths)
    if not files:
        console.print("[red]Nie znaleziono plików.[/red]")
        raise typer.Exit(1)

    mode_label = "fulldump" if not (exact_email or search) else "dumps-filtered"
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]{mode_label}[/yellow] · "
        f"[magenta]parser[/magenta]\n"
        f"Plików: [white]{len(files)}[/white]"
        + (f"  ·  -e: [white]{exact_email}[/white]" if exact_email else "")
        + (f"  ·  -d: [white]{search}[/white]" if search else "")
        + f"\n[dim]{COPYRIGHT}[/dim]",
        border_style="cyan",
    ))

    # 1) Parsowanie
    all_creds = []
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console) as p:
        t = p.add_task("Czytam pliki...", total=None)
        for f in files:
            p.update(t, description=f"Czytam: {f.name}")
            all_creds.extend(parse_dump_file(f, limit=limit, progress=p, task=t))
        p.update(t, description=f"Gotowe. Rekordów: {len(all_creds)}")

    console.print(f"[green]✔ Sparsowano {len(all_creds)} rekordów[/green]")

    if not all_creds:
        console.print("[yellow]Brak rekordów.[/yellow]")
        return

    # 2) Dehash hashed logins (tylko jeśli -d i -dh)
    if dehash_enabled and search:
        dehash_hashed_logins(all_creds, wordlist, not no_weakpass,
                             max_logins=max_dehash_logins)

    # 3) Filtrowanie
    if exact_email:
        target_lower = exact_email.lower()
        matches = [c for c in all_creds if c["email"].lower() == target_lower]
    elif search:
        term = search.lower()
        matches = [
            c for c in all_creds
            if term in c["email"].lower()
            or term in c["value"].lower()
            or (c.get("email_original_hash") and term in c["email_original_hash"].lower())
        ]
    else:
        matches = all_creds

    console.print(f"[cyan]→ Po filtrze: {len(matches)} rekordów[/cyan]")

    if not matches:
        console.print("[yellow]Brak trafień.[/yellow]")
        return

    # 4) Dehash wartości w dopasowanych rekordach
    if dehash_enabled:
        dehash_all(matches, wordlist, not no_weakpass)

    # 5) Wyświetl
    target = exact_email or search or f"fulldump_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    results = {"_fulldump": matches, "dump-parser": matches}
    _save_and_display(target, "dumps", results, mode_label, show_hashes,
                      dehash_enabled=False, wordlist=None, no_weakpass=False)


# =========================================================
#  Komendy CLI
# =========================================================
@app.command()
def email(
    address: str = typer.Argument(..., help="Adres e-mail do sprawdzenia."),
    dehash: bool = typer.Option(False, "--dehash", "-dh",
        help="Automatycznie dehaszuj znalezione hashe."),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w",
        help="Lokalna lista słów do dehaszowania offline.",
        exists=True, file_okay=True, dir_okay=False),
    no_weakpass: bool = typer.Option(False, "--no-weakpass",
        help="Wyłącz Weakpass API (tylko --wordlist)."),
    show_hashes: bool = typer.Option(True, "--show-hashes/--no-show-hashes",
        help="Pokazuj hasła w formie hasha."),
):
    """🔍 [bold]Tryb online[/bold] dla adresu e-mail. LeakDB + XposedOrNot."""
    _run_email_online(address, show_hashes, dehash, wordlist, no_weakpass)


@app.command()
def email_domains(
    domain: str = typer.Argument(..., help="Domena e-mail (np. mojastrona.pl)."),
    dehash: bool = typer.Option(False, "--dehash", "-dh", help="Auto-dehash."),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w",
        exists=True, file_okay=True),
    no_weakpass: bool = typer.Option(False, "--no-weakpass"),
    show_hashes: bool = typer.Option(True, "--show-hashes/--no-show-hashes"),
):
    """📧 [bold]Tryb online[/bold] dla domeny e-mail. LeakDB."""
    _run_email_domain_online(domain, show_hashes, dehash, wordlist, no_weakpass)


@app.command()
def domain(
    domain: str = typer.Argument(..., help="Strona internetowa (np. mojastrona.pl)."),
    dehash: bool = typer.Option(False, "--dehash", "-dh", help="Auto-dehash."),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w",
        exists=True, file_okay=True),
    no_weakpass: bool = typer.Option(False, "--no-weakpass"),
    show_hashes: bool = typer.Option(True, "--show-hashes/--no-show-hashes"),
):
    """🌐 [bold]Tryb online[/bold] dla strony. leaker + LeakDB."""
    _run_domain_online(domain, show_hashes, dehash, wordlist, no_weakpass)


@app.command()
def dumps(
    path: List[str] = typer.Option([], "--path", "-p",
        help=("Plik .txt/.gz lub katalog z dumpem. Można podać wielokrotnie. "
              "SAMO -p (bez -e/-d) → przetwarza CAŁY dump. "
              "Razem z -e/-d → filtruje (parser własny, obsługuje substring)."),
        show_default=False),
    email: Optional[str] = typer.Option(None, "--email", "-e",
        help=("Dokładny adres e-mail (case-insensitive). "
              "Wymaga -p lub -bc."),
        show_default=False),
    domain: Optional[str] = typer.Option(None, "--domain", "-d",
        help=("Substring do wyszukania (case-insensitive) – szuka w loginie, "
              "haśle oraz (z -dh) w dehashed logins. "
              "Np. '-d gmail' znajdzie 'x@gmail.com'. Wymaga -p lub -bc."),
        show_default=False),
    breachcomp: Optional[str] = typer.Option(None, "--breachcomp", "-bc",
        help=("Folder Breach Compilation. Używa h8mail (szybciej, bash grep). "
              "Wymaga -e lub -d. Na Windows fallback na -lb."),
        show_default=False),
    dehash: bool = typer.Option(False, "--dehash", "-dh",
        help=("Dehashuj wszystko: hashe w hasłach ORAZ (z -d) hashed logins "
              "(żeby -d mógł je znaleźć). Używa Weakpass + opcjonalnie --wordlist."),
        show_default=False),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w",
        help="Lokalna lista słów do dehaszowania offline.",
        exists=True, file_okay=True, dir_okay=False, show_default=False),
    no_weakpass: bool = typer.Option(False, "--no-weakpass",
        help="Wyłącz Weakpass API (tryb offline, tylko --wordlist)."),
    max_dehash_logins: Optional[int] = typer.Option(None, "--max-dehash-logins",
        help=("Limit ile hashed logins dehashować (dla -d -dh). "
              "Domyślnie bez limitu."),
        show_default=False),
    limit: Optional[int] = typer.Option(None, "--limit", "-l",
        help="Maksymalna liczba rekordów z każdego pliku (do testów).",
        show_default=False),
    show_hashes: bool = typer.Option(True, "--show-hashes/--no-show-hashes"),
):
    """
    📥 [bold]Tryb offline[/bold]: przeszukaj lokalne dumpy.

    [bold cyan]Tryby:[/bold cyan]

    [yellow]1) Cały dump (bez filtra):[/yellow]
       python leak_browser.py dumps -p plik.gz
       python leak_browser.py dumps -p plik.gz -dh
       python leak_browser.py dumps -p plik.gz -dh -w rockyou.txt

    [yellow]2) Substring search (-d):[/yellow]
       python leak_browser.py dumps -p plik.gz -d gmail
       python leak_browser.py dumps -p plik.gz -d gmail.com -dh
       (z -dh dehashuje też zahashowane logins, żeby je znaleźć)

    [yellow]3) Dokładny e-mail (-e):[/yellow]
       python leak_browser.py dumps -p plik.gz -e x@gmail.com
       python leak_browser.py dumps -p plik.gz -e x@gmail.com -dh

    [yellow]4) Breach Compilation (-bc, przez h8mail):[/yellow]
       python leak_browser.py dumps -bc "D:/BC" -e x@gmail.com
       python leak_browser.py dumps -bc "D:/BC" -d gmail -dh
    """
    paths = list(path or [])
    if not paths and not breachcomp:
        default = BASE / "dumps"
        if default.exists() and default.is_dir():
            paths = [str(default)]
            console.print(f"[dim]Nie podano -p – używam domyślnego: {default}[/dim]")
        else:
            console.print("[red]Podaj -p (ścieżka do dumpa) lub -bc.[/red]")
            raise typer.Exit(1)

    for p_item in paths:
        if not Path(p_item).exists():
            console.print(f"[red]Nie istnieje ścieżka: {p_item}[/red]")
            raise typer.Exit(1)
    if breachcomp and not Path(breachcomp).exists():
        console.print(f"[red]Nie istnieje ścieżka: {breachcomp}[/red]")
        raise typer.Exit(1)

    _run_dumps_unified(
        paths=paths, breachcomp=breachcomp,
        exact_email=email, search=domain,
        dehash_enabled=dehash, wordlist=wordlist, no_weakpass=no_weakpass,
        limit=limit, max_dehash_logins=max_dehash_logins,
        show_hashes=show_hashes,
    )


@app.command()
def dehash(
    hash_value: Optional[str] = typer.Argument(None,
        help="Hash do złamania (MD5, SHA1, SHA256, SHA512, NTLM)."),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w",
        exists=True, file_okay=True, dir_okay=False),
    no_weakpass: bool = typer.Option(False, "--no-weakpass"),
    from_report: Optional[Path] = typer.Option(None, "--from-report", "-r",
        help="Wczytaj raport raw_*.json i złam wszystkie hashe.",
        exists=True, file_okay=True, show_default=False),
):
    """🔓 [bold]Dehaszowanie[/bold] MD5/SHA1/SHA256/SHA512/NTLM."""
    if not hash_value and not from_report:
        console.print("[red]Podaj hash albo --from-report.[/red]")
        raise typer.Exit(1)

    hashes_to_crack = []
    if hash_value:
        hashes_to_crack.append(hash_value.strip())
    if from_report:
        report = parse_json_file(from_report)
        if not report:
            console.print(f"[red]Nie udało się wczytać: {from_report}[/red]")
            raise typer.Exit(1)
        for c in extract_credentials(report.get("sources", {})):
            if c.get("kind") == "hash":
                hashes_to_crack.append(c["value"])

    if not hashes_to_crack:
        console.print("[yellow]Brak hashy.[/yellow]")
        return

    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · [yellow]dehash[/yellow]\n"
        f"Hashy: [white]{len(hashes_to_crack)}[/white]  ·  [dim]{COPYRIGHT}[/dim]",
        border_style="cyan",
    ))

    results = []
    for h in hashes_to_crack:
        res = dehash_single(h, wordlist=wordlist, use_weakpass=not no_weakpass)
        results.append(res)
        if res["plaintext"]:
            console.print(f"[green]✔ {h[:16]}... → {res['plaintext']} ({res['method']})[/green]")
        else:
            console.print(f"[dim]✖ {h[:16]}... nie złamano[/dim]")

    out_file = OUTPUT_DIR / f"dehash_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    save_json({
        "tool": "leak-browser", "version": VERSION, "copyright": COPYRIGHT,
        "timestamp": datetime.now().isoformat(), "results": results,
    }, out_file.name)
    console.print(f"\n[green]✔ Zapisano:[/green] [bold]{out_file}[/bold]")


@app.command()
def version():
    """Wersja, autor i informacje."""
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] v{VERSION}\n"
        f"[dim]{COPYRIGHT}[/dim]\n\n"
        "Tryby: email · email-domains · domain · dumps · dehash\n"
        "Online:  LeakDB + XposedOrNot + leaker\n"
        "Offline: h8mail (-bc) · parser dumpów (-p) · Weakpass + wordlist (dehash)",
        border_style="cyan",
    ))


if __name__ == "__main__":
    app()