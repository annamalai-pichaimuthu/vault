"""
Vault Microservice — Load & Integrity Test
==========================================
Simulates 100 microservices concurrently hammering the vault with:
  - Password store + retrieve (with decryption integrity check)
  - File upload + download (with byte-level integrity check)

Usage:
    python load_test.py                         # default: 100 services, base URL from env
    python load_test.py --services 50           # custom service count
    python load_test.py --url http://localhost:8000 --api-key mykey
    python load_test.py --no-files              # skip file tests (faster)

Requirements:
    pip install httpx rich
"""

import argparse
import asyncio
import hashlib
import io
import os
import random
import string
import time
from dataclasses import dataclass, field
from typing import Optional

import httpx
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (BarColumn, MofNCompleteColumn, Progress,
                           SpinnerColumn, TaskID, TextColumn, TimeElapsedColumn)
from rich.table import Table
from rich.text import Text

# ──────────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────────
DEFAULT_BASE_URL = os.getenv("VAULT_BASE_URL", "http://localhost:8000")
DEFAULT_API_KEY  = os.getenv("VAULT_API_KEY",  "static-test-key")
DEFAULT_ORIGIN   = os.getenv("VAULT_ORIGIN",   "http://10.0.4.104:8889")

NUM_SERVICES     = 100
CONCURRENCY      = 20          # max simultaneous HTTP connections
FILE_SIZE_BYTES  = 512 * 1024  # 512 KB synthetic file per service
HTTP_TIMEOUT     = 30.0

console = Console()


# ──────────────────────────────────────────────
# RESULT TRACKING
# ──────────────────────────────────────────────
@dataclass
class ServiceResult:
    service_id: int
    service_name: str

    # password
    pw_store_ok:    bool = False
    pw_retrieve_ok: bool = False
    pw_integrity:   bool = False   # decrypted == original
    pw_latency_ms:  float = 0.0

    # file
    file_upload_ok:   bool = False
    file_download_ok: bool = False
    file_integrity:   bool = False  # sha256(downloaded) == sha256(original)
    file_latency_ms:  float = 0.0

    error: Optional[str] = None


@dataclass
class Summary:
    results: list[ServiceResult] = field(default_factory=list)
    start_time: float = field(default_factory=time.monotonic)

    # ── aggregates ──
    def pw_store_ok(self)      -> int: return sum(r.pw_store_ok    for r in self.results)
    def pw_retrieve_ok(self)   -> int: return sum(r.pw_retrieve_ok for r in self.results)
    def pw_integrity_ok(self)  -> int: return sum(r.pw_integrity   for r in self.results)
    def file_upload_ok(self)   -> int: return sum(r.file_upload_ok   for r in self.results)
    def file_download_ok(self) -> int: return sum(r.file_download_ok for r in self.results)
    def file_integrity_ok(self)-> int: return sum(r.file_integrity   for r in self.results)
    def errors(self)           -> list[ServiceResult]: return [r for r in self.results if r.error]

    def avg_pw_latency(self) -> float:
        times = [r.pw_latency_ms for r in self.results if r.pw_store_ok and r.pw_retrieve_ok]
        return sum(times) / len(times) if times else 0.0

    def avg_file_latency(self) -> float:
        times = [r.file_latency_ms for r in self.results if r.file_upload_ok and r.file_download_ok]
        return sum(times) / len(times) if times else 0.0

    def total_elapsed(self) -> float:
        return time.monotonic() - self.start_time


# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────
def random_password(length: int = 24) -> str:
    chars = string.ascii_letters + string.digits + "!@#$%^&*()"
    return "".join(random.choices(chars, k=length))


def random_file_bytes(size: int) -> bytes:
    """Generate deterministic-ish random binary content."""
    return os.urandom(size)


def make_headers(api_key: str, origin: str) -> dict:
    return {
        "x-api-key": api_key,
        "origin":    origin,
    }


# ──────────────────────────────────────────────
# CORE TEST LOGIC — one microservice lifecycle
# ──────────────────────────────────────────────
async def run_service(
    service_id: int,
    client: httpx.AsyncClient,
    base_url: str,
    api_key: str,
    origin: str,
    test_files: bool,
    semaphore: asyncio.Semaphore,
    progress: Progress,
    task_id: TaskID,
) -> ServiceResult:

    service_name = f"svc-{service_id:03d}-{''.join(random.choices(string.ascii_lowercase, k=4))}"
    result = ServiceResult(service_id=service_id, service_name=service_name)
    headers = make_headers(api_key, origin)

    async with semaphore:
        # ── 1. PASSWORD: store ──────────────────────────────
        original_password = random_password()
        pw_start = time.monotonic()

        try:
            resp = await client.post(
                f"{base_url}/vault/password",
                json={
                    "service_name": service_name,
                    "key":          "db_password",
                    "password":     original_password,
                },
                headers=headers,
            )
            if resp.status_code == 201:
                secret_id = resp.json()["id"]
                result.pw_store_ok = True
            else:
                result.error = f"[pw-store] HTTP {resp.status_code}: {resp.text[:120]}"
        except Exception as e:
            result.error = f"[pw-store] {e}"

        # ── 2. PASSWORD: retrieve + integrity ──────────────
        if result.pw_store_ok:
            try:
                resp = await client.get(
                    f"{base_url}/vault/password/{secret_id}",
                    headers=headers,
                )
                if resp.status_code == 200:
                    result.pw_retrieve_ok = True
                    body = resp.json()
                    result.pw_integrity = (body.get("password") == original_password)
                    if not result.pw_integrity:
                        result.error = (
                            f"[pw-integrity] MISMATCH: "
                            f"sent={original_password!r} got={body.get('password')!r}"
                        )
                else:
                    result.error = f"[pw-retrieve] HTTP {resp.status_code}: {resp.text[:120]}"
            except Exception as e:
                result.error = f"[pw-retrieve] {e}"

        result.pw_latency_ms = (time.monotonic() - pw_start) * 1000

        # ── 3. FILE: upload ─────────────────────────────────
        if test_files:
            original_bytes = random_file_bytes(FILE_SIZE_BYTES)
            original_sha   = hashlib.sha256(original_bytes).hexdigest()
            filename       = f"{service_name}-payload.bin"
            file_start     = time.monotonic()

            try:
                resp = await client.post(
                    f"{base_url}/vault/file",
                    data={"service_name": service_name},
                    files={"file": (filename, io.BytesIO(original_bytes), "application/octet-stream")},
                    headers=headers,
                )
                if resp.status_code == 201:
                    file_id = resp.json()["id"]
                    result.file_upload_ok = True
                else:
                    err_msg = f"[file-upload] HTTP {resp.status_code}: {resp.text[:120]}"
                    result.error = (result.error + " | " + err_msg) if result.error else err_msg
            except Exception as e:
                err_msg = f"[file-upload] {e}"
                result.error = (result.error + " | " + err_msg) if result.error else err_msg

            # ── 4. FILE: download + byte-level integrity ────
            if result.file_upload_ok:
                try:
                    resp = await client.get(
                        f"{base_url}/vault/file/{file_id}",
                        headers=headers,
                    )
                    if resp.status_code == 200:
                        result.file_download_ok = True
                        downloaded_sha = hashlib.sha256(resp.content).hexdigest()
                        result.file_integrity = (downloaded_sha == original_sha)
                        if not result.file_integrity:
                            err_msg = (
                                f"[file-integrity] SHA256 MISMATCH: "
                                f"expected={original_sha[:16]}… got={downloaded_sha[:16]}…"
                            )
                            result.error = (result.error + " | " + err_msg) if result.error else err_msg
                    else:
                        err_msg = f"[file-download] HTTP {resp.status_code}: {resp.text[:120]}"
                        result.error = (result.error + " | " + err_msg) if result.error else err_msg
                except Exception as e:
                    err_msg = f"[file-download] {e}"
                    result.error = (result.error + " | " + err_msg) if result.error else err_msg

            result.file_latency_ms = (time.monotonic() - file_start) * 1000

    progress.advance(task_id)
    return result


# ──────────────────────────────────────────────
# REPORT
# ──────────────────────────────────────────────
def print_report(summary: Summary, test_files: bool, num_services: int):
    n = num_services
    elapsed = summary.total_elapsed()

    # ── header ──
    console.print()
    console.rule("[bold cyan]Vault Load Test — Results[/bold cyan]")
    console.print()

    # ── password table ──
    pw_table = Table(title="Password Operations", show_header=True, header_style="bold magenta")
    pw_table.add_column("Metric",  style="cyan",  no_wrap=True)
    pw_table.add_column("Result",  justify="right")
    pw_table.add_column("Status",  justify="center")

    def ok_fail(val, total):
        pct  = val / total * 100
        icon = "✅" if val == total else "❌"
        return f"{val}/{total} ({pct:.0f}%)", icon

    store_str,    store_icon    = ok_fail(summary.pw_store_ok(),    n)
    retrieve_str, retrieve_icon = ok_fail(summary.pw_retrieve_ok(), n)
    integrity_str, int_icon     = ok_fail(summary.pw_integrity_ok(), n)

    pw_table.add_row("Store",               store_str,     store_icon)
    pw_table.add_row("Retrieve",            retrieve_str,  retrieve_icon)
    pw_table.add_row("Decryption Integrity",integrity_str, int_icon)
    pw_table.add_row("Avg round-trip",      f"{summary.avg_pw_latency():.1f} ms", "")
    console.print(pw_table)
    console.print()

    # ── file table ──
    if test_files:
        f_table = Table(title="File Operations", show_header=True, header_style="bold magenta")
        f_table.add_column("Metric",  style="cyan", no_wrap=True)
        f_table.add_column("Result",  justify="right")
        f_table.add_column("Status",  justify="center")

        up_str,   up_icon   = ok_fail(summary.file_upload_ok(),    n)
        down_str, down_icon = ok_fail(summary.file_download_ok(),  n)
        fint_str, fint_icon = ok_fail(summary.file_integrity_ok(), n)

        f_table.add_row("Upload",             up_str,   up_icon)
        f_table.add_row("Download",           down_str, down_icon)
        f_table.add_row("SHA-256 Integrity",  fint_str, fint_icon)
        f_table.add_row("Avg round-trip",     f"{summary.avg_file_latency():.1f} ms", "")
        console.print(f_table)
        console.print()

    # ── overall ──
    total_ops = n * (4 if test_files else 2)
    success_ops = (
        summary.pw_store_ok() + summary.pw_retrieve_ok() +
        (summary.file_upload_ok() + summary.file_download_ok() if test_files else 0)
    )

    overview = Table.grid(padding=(0, 2))
    overview.add_column(style="bold cyan")
    overview.add_column(justify="right")
    overview.add_row("Total services:",       str(n))
    overview.add_row("Total operations:",     str(total_ops))
    overview.add_row("Successful operations:",f"{success_ops}/{total_ops}")
    overview.add_row("Total elapsed:",        f"{elapsed:.2f}s")
    overview.add_row("Throughput:",           f"{total_ops / elapsed:.1f} ops/sec")
    console.print(Panel(overview, title="[bold]Overall[/bold]", border_style="cyan"))
    console.print()

    # ── errors ──
    errors = summary.errors()
    if errors:
        console.print(f"[bold red]Failures ({len(errors)}):[/bold red]")
        err_table = Table(show_header=True, header_style="bold red")
        err_table.add_column("Service",    style="yellow", no_wrap=True)
        err_table.add_column("Error",      style="red")
        for r in errors[:30]:   # cap at 30 rows
            err_table.add_row(r.service_name, r.error or "unknown")
        if len(errors) > 30:
            console.print(f"  … and {len(errors) - 30} more")
        console.print(err_table)
    else:
        console.print("[bold green]✅  No errors — all services passed.[/bold green]")

    console.print()


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
async def main(
    base_url: str,
    api_key: str,
    origin: str,
    num_services: int,
    test_files: bool,
):
    console.rule("[bold cyan]Vault Microservice — Load & Integrity Test[/bold cyan]")
    console.print(f"  Base URL  : [green]{base_url}[/green]")
    console.print(f"  Services  : [green]{num_services}[/green]")
    console.print(f"  File tests: [green]{test_files}[/green]")
    console.print(f"  File size : [green]{FILE_SIZE_BYTES // 1024} KB[/green]")
    console.print(f"  Concurrency: [green]{CONCURRENCY}[/green]")
    console.print()

    semaphore = asyncio.Semaphore(CONCURRENCY)
    summary   = Summary()

    limits  = httpx.Limits(max_connections=CONCURRENCY, max_keepalive_connections=CONCURRENCY)
    timeout = httpx.Timeout(HTTP_TIMEOUT)

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
    )

    with Live(progress, console=console, refresh_per_second=10):
        task_id = progress.add_task("Running services…", total=num_services)

        async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
            tasks = [
                run_service(
                    service_id=i,
                    client=client,
                    base_url=base_url,
                    api_key=api_key,
                    origin=origin,
                    test_files=test_files,
                    semaphore=semaphore,
                    progress=progress,
                    task_id=task_id,
                )
                for i in range(1, num_services + 1)
            ]
            results = await asyncio.gather(*tasks)

    summary.results = list(results)
    print_report(summary, test_files, num_services)

    # exit code: 1 if any integrity failure, 0 if clean
    integrity_failures = [
        r for r in summary.results
        if (r.pw_store_ok and not r.pw_integrity)
        or (test_files and r.file_upload_ok and not r.file_integrity)
    ]
    if integrity_failures:
        console.print(f"[bold red]INTEGRITY FAILURES: {len(integrity_failures)} service(s)[/bold red]")
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vault load & integrity test")
    parser.add_argument("--url",       default=DEFAULT_BASE_URL, help="Base URL of vault service")
    parser.add_argument("--api-key",   default=DEFAULT_API_KEY,  help="x-api-key header value")
    parser.add_argument("--origin",    default=DEFAULT_ORIGIN,   help="Origin header value")
    parser.add_argument("--services",  type=int, default=NUM_SERVICES, help="Number of simulated services")
    parser.add_argument("--no-files",  action="store_true", help="Skip file upload/download tests")
    args = parser.parse_args()

    asyncio.run(main(
        base_url     = args.url,
        api_key      = args.api_key,
        origin       = args.origin,
        num_services = args.services,
        test_files   = not args.no_files,
    ))