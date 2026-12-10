#!/usr/bin/env python3
"""
leak-browser v1.3 — wersja BEZ venv, z obsługą lokalnych dumpów dla h8mail.
Uruchamiaj z katalogu głównego projektu:
    python leak_browser.py email user@example.com
    python leak_browser.py email user@example.com --breachcomp "D:\BreachCompilation"
    python leak_browser.py email user@example.com --local-breach "D:\dumpy\leak.txt"
"""

import subprocess
import json
import sys
from pathlib import Path
from datetime import datetime
import urllib.request
import urllib.error

import colorama
colorama.init()

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

# ---------- Ścieżki ----------
BASE = Path(__file__).parent.resolve()
LEAKDB_SCRIPT = BASE / "LeakDB" / "leakdb.py"
OUTPUT_DIR = BASE / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

console = Console()
app = typer.Typer(name="leak-browser", help="🕵️  Darmowy przegląd wycieków.", add_completion=False)


def run_command(cmd, timeout=600):
    """Uruchamia komendę. Dla lokalnych dumpów timeout jest dłuższy (600 s)."""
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


# ---------- Wykrywanie interpretera h8mail ----------
def _h8mail_prefixes():
    candidates = [
        [sys.executable, "-m", "h8mail.h8mail"],
        ["py", "-3.11", "-m", "h8mail.h8mail"],
        ["h8mail"],
    ]
    working = []
    for prefix in candidates:
        try:
            r = subprocess.run(prefix + ["--help"], capture_output=True, text=True, timeout=15)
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
        if working:
            _H8MAIL_PREFIX = working[0]
            console.print(f"[dim]h8mail wykryty jako: {' '.join(_H8MAIL_PREFIX)}[/dim]")
        else:
            _H8MAIL_PREFIX = []
    return _H8MAIL_PREFIX


# ---------- h8mail (z obsługą lokalnych dumpów) ----------
def run_h8mail(target, target_type, local_breach=None, breachcomp=None):
    prefix = get_h8mail_prefix()
    if not prefix:
        console.print("[yellow]⚠ h8mail: nie znaleziono działającej instalacji.[/yellow]")
        return None

    out_file = OUTPUT_DIR / f"h8mail_{target_type}_{target}.json"
    args = []

    # Tryb lokalny: -bc (BreachCompilation) lub -lb (pojedynczy plik/folder)
    if breachcomp:
        args += ["-bc", str(breachcomp), "-sk"]   # -sk pomija domyślne API
    elif local_breach:
        args += ["-lb", str(local_breach), "-sk"]

    # Cel
    if target_type == "email":
        args += ["-t", target]
    else:
        args += ["-q", target]

    # Wyjście JSON
    args += ["-j", str(out_file)]

    stdout, stderr, code = run_command(prefix + args)
    if code != 0:
        console.print(f"[yellow]⚠ h8mail kod {code}: {(stderr or stdout)[:300]}[/yellow]")
        # h8mail czasem zwraca niezerowy kod, ale i tak zapisuje częściowy JSON
        data = parse_json_file(out_file)
        if data is not None:
            console.print("[dim]Mimo błędu udało się odczytać częściowy wynik JSON.[/dim]")
            return data
        return None
    return parse_json_file(out_file)


# ---------- LeakDB (z zapisem pełnego błędu) ----------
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
        err_file = OUTPUT_DIR / f"leakdb_{target_type}_{target}.err.txt"
        err_file.write_text(
            "=== STDERR ===\n" + (stderr or "") +
            "\n\n=== STDOUT ===\n" + (stdout or ""),
            encoding="utf-8"
        )
        console.print(f"[yellow]⚠ LeakDB kod {code}. Pełny błąd zapisano w: {err_file.name}[/yellow]")
        # mimo błędu spróbuj odczytać wynik, jeśli został zapisany
        data = parse_json_file(out_file)
        if data is not None:
            return data
        return None

    data = parse_json_file(out_file)
    if data is not None:
        return data
    if stdout.strip():
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"raw_text": stdout}
    return None


# ---------- footprint-osint (akceptuje stdout nawet przy niezerowym kodzie) ----------
def run_footprint(target, target_type):
    out_file = OUTPUT_DIR / f"footprint_{target_type}_{target}.json"
    cmd = ["footprint", target_type, target]

    for flag in (["--json"], ["--format", "json"]):
        stdout, stderr, code = run_command(cmd + flag, timeout=120)
        if stdout.strip():
            try:
                data = json.loads(stdout)
                save_json(data, out_file.name)
                return data
            except json.JSONDecodeError:
                continue

    stdout, stderr, code = run_command(cmd, timeout=120)
    if stdout.strip():
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            data = {"raw_text": stdout}
        save_json(data, out_file.name)
        return data

    console.print(f"[red]⚠ footprint kod {code}: {(stderr or 'brak wyjścia')[:300]}[/red]")
    return None


# ---------- XposedOrNot ----------
def run_xposedornot(target):
    if "@" not in target:
        return None
    url = "https://api.xposedornot.com/v1/breach-analytics?email=" + urllib.request.quote(target)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "leak-browser/1.3"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        save_json(data, f"xposed_{target}.json")
        return data
    except urllib.error.HTTPError as e:
        if e.code == 404:
            data = {"breaches": []}
            save_json(data, f"xposed_{target}.json")
            return data
        console.print(f"[yellow]⚠ XposedOrNot HTTP {e.code}[/yellow]")
        return None
    except Exception as e:
        console.print(f"[yellow]⚠ XposedOrNot: {e}[/yellow]")
        return None


# ---------- Scalanie i podsumowanie ----------
def merge_results(target, target_type, results, mode=""):
    merged = {
        "tool": "leak-browser", "version": "1.3",
        "target": target, "target_type": target_type,
        "mode": mode or "online",
        "timestamp": datetime.now().isoformat(),
        "sources": results,
    }
    report = OUTPUT_DIR / f"combined_{target_type}_{target}.json"
    save_json(merged, report.name)
    return report


def count_hits(source, data):
    """Odporna na None wersja liczenia trafień."""
    if not data or not isinstance(data, dict):
        return 0
    if source == "xposed":
        breaches = data.get("breaches") or []
        if not breaches:
            exposed = data.get("ExposedBreaches") or {}
            if isinstance(exposed, dict):
                breaches = exposed.get("breaches_details") or []
        return len(breaches) if isinstance(breaches, list) else 0
    if source == "footprint":
        sections = data.get("sections") or {}
        accounts = sections.get("accounts") if isinstance(sections, dict) else None
        return len(accounts) if isinstance(accounts, list) else 0
    if source == "leakdb":
        if isinstance(data, list):
            return len(data)
        results = data.get("results")
        if isinstance(results, list):
            return len(results)
        return 1 if data else 0
    if source == "h8mail":
        if isinstance(data, list):
            return len(data)
        targets = data.get("targets")
        if isinstance(targets, list):
            return sum(t.get("pwn_num", 0) for t in targets if isinstance(t, dict))
        return 1 if data else 0
    return 0


def print_summary(results):
    table = Table(title="📊 Podsumowanie źródeł", show_lines=True)
    table.add_column("Źródło", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold")
    table.add_column("Trafienia", justify="right")
    table.add_column("Uwagi", style="dim")
    for source, data in results.items():
        if data is None:
            table.add_row(source, "[red]Błąd[/red]", "-", "Sprawdź instalację / klucze.")
            continue
        try:
            hits = str(count_hits(source, data))
        except Exception as e:
            hits = "?"
            console.print(f"[dim]count_hits({source}) error: {e}[/dim]")
        note = ""
        if source == "footprint" and isinstance(data, dict) and data.get("notes"):
            note = f"{len(data['notes'])} notatek (część wymaga kluczy API)"
        table.add_row(source, "[green]OK[/green]", hits, note)
    console.print(table)


# ---------- Główna funkcja _run ----------
def _run(target, target_type, local_breach=None, breachcomp=None):
    mode = "offline (BreachCompilation)" if breachcomp else ("offline (local)" if local_breach else "online")
    console.print(Panel.fit(
        f"[bold cyan]leak-browser[/bold cyan] · tryb: [yellow]{target_type}[/yellow] · [magenta]{mode}[/magenta]\n"
        f"Cel: [white]{target}[/white]",
        border_style="cyan",
    ))

    results = {}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as p:
        t = p.add_task("h8mail...", total=None)
        results["h8mail"] = run_h8mail(target, target_type, local_breach, breachcomp)

        p.update(t, description="LeakDB...")
        results["leakdb"] = run_leakdb(target, target_type)

        p.update(t, description="footprint-osint...")
        results["footprint"] = run_footprint(target, target_type)

        if target_type == "email" and not (local_breach or breachcomp):
            p.update(t, description="XposedOrNot...")
            results["xposed"] = run_xposedornot(target)

        p.update(t, description="Gotowe.")

    report = merge_results(target, target_type, results, mode)
    print_summary(results)
    console.print(f"\n[green]✔ Raport:[/green] [bold]{report}[/bold]")


# ---------- Komendy Typer ----------
@app.command()
def email(
    address: str = typer.Argument(..., help="Adres e-mail"),
    breachcomp: str = typer.Option(None, "--breachcomp", "-bc", help="Ścieżka do folderu BreachCompilation (torrent)"),
    local_breach: str = typer.Option(None, "--local-breach", "-lb", help="Ścieżka do lokalnego pliku/folderu z dumpem (txt, gz)"),
):
    """🔍 Sprawdź wycieki dla adresu e-mail."""
    _run(address, "email", local_breach=local_breach, breachcomp=breachcomp)


@app.command()
def domain(
    name: str = typer.Argument(..., help="Domena, np. example.com"),
    breachcomp: str = typer.Option(None, "--breachcomp", "-bc", help="Ścieżka do folderu BreachCompilation (torrent)"),
    local_breach: str = typer.Option(None, "--local-breach", "-lb", help="Ścieżka do lokalnego pliku/folderu z dumpem (txt, gz)"),
):
    """🌐 Sprawdź wycieki dla domeny."""
    _run(name, "domain", local_breach=local_breach, breachcomp=breachcomp)


@app.command()
def version():
    """Wersja narzędzia."""
    console.print("[bold]leak-browser[/bold] v1.3 (obsługa lokalnych dumpów)")


if __name__ == "__main__":
    app()