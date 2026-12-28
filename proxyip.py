"""Auto-probe Cloudflare Workers ProxyIP candidates and publish public/proxyip.{txt,json}.

Each candidate is verified end-to-end with strict TLS certificate & hostname verification
against Cloudflare-hosted targets (x.com, example.com, challenges.cloudflare.com), so
broken or cert-mismatching ProxyIPs are filtered out automatically.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

DEFAULT_CANDIDATES: tuple[str, ...] = (
    "ProxyIP.CMLiussss.net",
    "ProxyIP.SG.CMLiussss.net",
    "ProxyIP.KR.CMLiussss.net",
    "ProxyIP.JP.CMLiussss.net",
    "ProxyIP.US.CMLiussss.net",
    "ProxyIP.HK.CMLiussss.net",
    "ProxyIP.Oracle.fxxk.dedyn.io",
    "ProxyIP.JP.fxxk.dedyn.io",
    "ProxyIP.SG.fxxk.dedyn.io",
    "ProxyIP.US.fxxk.dedyn.io",
    "tw.william.us.ci",
    "kr.william.us.ci",
    "sjc.o00o.ooo",
    "pyip.ygkkk.dpdns.org",
    "bpb.yousef.isegaro.com",
)

# (target_host, allowed_http_statuses)
PROBE_TARGETS: tuple[tuple[str, frozenset[int]], ...] = (
    ("x.com", frozenset({200, 301, 302, 303, 307, 308, 403})),
    ("example.com", frozenset({200})),
    ("challenges.cloudflare.com", frozenset({200, 301, 302, 303, 307, 308, 403})),
)

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_STATUS_RE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})")
_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"


def parse_host_port(raw: str, default_port: int = 443) -> tuple[str, int] | None:
    """Parse 'host' or 'host:port' (stripping comments/whitespace); reject invalid entries."""
    text = raw.split("#", 1)[0].strip()
    if not text:
        return None
    if ":" in text:
        parts = text.rsplit(":", 1)
        if not parts[1].isdigit():
            return None
        host, port = parts[0].strip(), int(parts[1])
    else:
        host, port = text, default_port
    if not host or ".." in host or not _HOST_RE.match(host):
        return None
    if not (1 <= port <= 65535):
        return None
    return host, port


def format_entry(host: str, port: int) -> str:
    return host if port == 443 else f"{host}:{port}"


def load_candidates(
    env_candidates: str = "",
    defaults: Iterable[str] = DEFAULT_CANDIDATES,
) -> list[tuple[str, int]]:
    """Build deduplicated candidate list preserving order."""
    raw_items: list[str] = []
    if env_candidates.strip():
        raw_items.extend(re.split(r"[\r\n,]+", env_candidates))
    raw_items.extend(defaults)

    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for item in raw_items:
        parsed = parse_host_port(item)
        if not parsed:
            continue
        key = (parsed[0].lower(), parsed[1])
        if key in seen:
            continue
        seen.add(key)
        out.append(parsed)
    return out


def parse_http_status(raw_head: bytes) -> int | None:
    m = _STATUS_RE.match(raw_head)
    return int(m.group(1)) if m else None


def probe_single_target(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    timeout: float,
    ssl_ctx: ssl.SSLContext,
) -> tuple[int | None, float, str]:
    """Connect to proxy_host:proxy_port with SNI=target_host and strict cert verification."""
    t0 = time.monotonic()
    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        raw_sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        raw_sock.settimeout(timeout)
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=target_host)
        raw_sock = None  # ownership moved to tls_sock
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: {_USER_AGENT}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req)
        data = b""
        while b"\r\n" not in data and len(data) < 2048:
            chunk = tls_sock.recv(1024)
            if not chunk:
                break
            data += chunk
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        code = parse_http_status(data)
        if code is None:
            return None, elapsed_ms, "empty or invalid HTTP response"
        return code, elapsed_ms, ""
    except ssl.SSLCertVerificationError as exc:
        return None, round((time.monotonic() - t0) * 1000.0, 1), f"cert: {exc.verify_message or exc}"
    except Exception as exc:
        return None, round((time.monotonic() - t0) * 1000.0, 1), f"{type(exc).__name__}: {exc}"
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def resolve_ipv4s(host: str, port: int) -> list[str]:
    """Return sorted unique IPv4 addresses for host (handles IPv4 literals too)."""
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def probe_proxyip(
    host: str,
    port: int,
    timeout: float = 8.0,
    targets: tuple[tuple[str, frozenset[int]], ...] = PROBE_TARGETS,
    ssl_ctx: ssl.SSLContext | None = None,
    max_ips: int = 16,
) -> dict:
    """Verify every resolved IPv4 of one ProxyIP candidate against all targets."""
    ctx = ssl_ctx or ssl.create_default_context()
    statuses: dict[str, int | None] = {}
    errors: dict[str, str] = {}
    bad_ips: dict[str, str] = {}
    latencies: list[float] = []
    cert_errors = 0

    try:
        ips = resolve_ipv4s(host, port)
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        for target_host, _ in targets:
            statuses[target_host] = None
            errors[target_host] = err
        return {
            "entry": format_entry(host, port),
            "host": host,
            "port": port,
            "ok": False,
            "avg_ms": 0.0,
            "ips_total": 0,
            "ips_checked": 0,
            "ips_ok": 0,
            "cert_errors": 0,
            "statuses": statuses,
            "errors": errors,
        }

    ips_total = len(ips)
    # Huge round-robin pools (e.g. 50-100 IPs) frequently mix dead or cert-mismatching IPs.
    if ips_total > max(1, max_ips):
        msg = f"pool too large ({ips_total} > {max_ips} IPv4s)"
        for target_host, _ in targets:
            statuses[target_host] = None
            errors[target_host] = msg
        return {
            "entry": format_entry(host, port),
            "host": host,
            "port": port,
            "ok": False,
            "avg_ms": 0.0,
            "ips_total": ips_total,
            "ips_checked": 0,
            "ips_ok": 0,
            "cert_errors": 0,
            "statuses": statuses,
            "errors": errors,
        }

    ips_ok = 0
    ips_checked = 0
    for ip in ips:
        ips_checked += 1
        ip_ok = True
        for target_host, allowed in targets:
            code, ms, err = probe_single_target(ip, port, target_host, timeout, ctx)
            latencies.append(ms)
            if target_host not in statuses or statuses[target_host] is None:
                statuses[target_host] = code
            if err:
                ip_ok = False
                if err.startswith("cert:"):
                    cert_errors += 1
                err_msg = f"{ip}: {err}"
                errors.setdefault(target_host, err_msg)
                bad_ips.setdefault(ip, f"{target_host}: {err}")
                break
            if code not in allowed:
                ip_ok = False
                err_msg = f"{ip}: HTTP {code}"
                errors.setdefault(target_host, err_msg)
                bad_ips.setdefault(ip, f"{target_host}: HTTP {code}")
                break
        if ip_ok:
            ips_ok += 1
        else:
            # Stop early on first bad IP so dirty pools fail fast.
            break

    ok = ips_total > 0 and ips_ok == ips_total and cert_errors == 0 and not errors
    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    result = {
        "entry": format_entry(host, port),
        "host": host,
        "port": port,
        "ok": ok,
        "avg_ms": avg_ms,
        "ips_total": ips_total,
        "ips_checked": ips_checked,
        "ips_ok": ips_ok,
        "cert_errors": cert_errors,
        "statuses": statuses,
        "errors": errors,
    }
    if bad_ips:
        result["bad_ips"] = bad_ips
    return result


def select_best(results: Iterable[dict], top_n: int = 2) -> list[dict]:
    """Keep passing candidates sorted by x.com 200 preference, then average latency."""
    passed = [r for r in results if r.get("ok")]
    passed.sort(
        key=lambda r: (
            0 if r.get("statuses", {}).get("x.com") == 200 else 1,
            float(r.get("avg_ms", 999999.0)),
            str(r.get("entry", "")),
        )
    )
    return passed[: max(1, top_n)]


def fetch_fallback_txt(url: str, timeout: float = 10.0) -> str:
    """Fetch previous published proxyip.txt to avoid overwriting with empty content."""
    if not url:
        return ""
    import urllib.request

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "gate-proxyip/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return ""
            text = resp.read().decode("utf-8", "ignore")
    except Exception:
        return ""
    valid = [format_entry(*p) for line in text.splitlines() if (p := parse_host_port(line))]
    return ("\n".join(valid) + "\n") if valid else ""


def write_outputs(
    out_dir: Path,
    selected: list[dict],
    all_results: list[dict],
    fallback_url: str = "",
) -> tuple[bool, list[str]]:
    """Write public/proxyip.txt and public/proxyip.json; preserve previous list if empty."""
    out_dir.mkdir(parents=True, exist_ok=True)
    txt_path = out_dir / "proxyip.txt"
    json_path = out_dir / "proxyip.json"
    used_fallback = False

    if selected:
        lines = [r["entry"] for r in selected]
        txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    else:
        kept = ""
        if txt_path.is_file():
            old = txt_path.read_text(encoding="utf-8", errors="ignore")
            valid_old = [format_entry(*p) for ln in old.splitlines() if (p := parse_host_port(ln))]
            if valid_old:
                kept = "\n".join(valid_old) + "\n"
        if not kept and fallback_url:
            kept = fetch_fallback_txt(fallback_url)
        if kept:
            txt_path.write_text(kept, encoding="utf-8", newline="\n")
            lines = [ln for ln in kept.splitlines() if ln.strip()]
            used_fallback = True
        else:
            lines = []

    payload = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tested": len(all_results),
        "passed": sum(1 for r in all_results if r.get("ok")),
        "used_fallback": used_fallback,
        "selected": lines,
        "results": all_results,
    }
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return bool(lines), lines


def main() -> int:
    out_dir = Path(os.getenv("PROXYIP_OUT_DIR", "public"))
    top_n = max(1, int(os.getenv("PROXYIP_TOP_N", "2") or "2"))
    timeout = max(2.0, float(os.getenv("PROXYIP_TIMEOUT", "8.0") or "8.0"))
    workers = max(1, int(os.getenv("PROXYIP_WORKERS", "6") or "6"))
    max_ips = max(1, int(os.getenv("PROXYIP_MAX_IPS", "16") or "16"))
    fallback_url = os.getenv("PROXYIP_FALLBACK_URL", "").strip()
    candidates = load_candidates(os.getenv("PROXYIP_CANDIDATES", ""))

    if not candidates:
        print("ProxyIP: no valid candidates configured", file=sys.stderr)
        return 1

    ssl_ctx = ssl.create_default_context()
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(candidates))) as pool:
        futs = [
            pool.submit(probe_proxyip, host, port, timeout, PROBE_TARGETS, ssl_ctx, max_ips)
            for host, port in candidates
        ]
        for fut in as_completed(futs):
            res = fut.result()
            results.append(res)
            tag = "OK " if res["ok"] else "BAD"
            ip_stat = f"ips={res.get('ips_ok', 0)}/{res.get('ips_total', 0)}"
            detail = (
                f"{res['avg_ms']}ms {ip_stat} {res['statuses']}"
                if res["ok"]
                else f"{ip_stat} {res['errors']}"
            )
            print(f"[ProxyIP {tag}] {res['entry']} -> {detail}")

    results.sort(key=lambda r: (0 if r["ok"] else 1, r["avg_ms"], r["entry"]))
    selected = select_best(results, top_n=top_n)
    ok, lines = write_outputs(out_dir, selected, results, fallback_url=fallback_url)
    print(f"ProxyIP summary: tested={len(results)} passed={sum(r['ok'] for r in results)} selected={lines}")
    if not ok:
        print("ProxyIP: no valid ProxyIP available and no fallback found", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
