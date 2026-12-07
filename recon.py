#!/usr/bin/env python3
"""Cross-platform Network Reconnaissance & Risky-Service Auditor."""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

DEFAULT_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle-DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

RISK_CATALOG: dict[int, tuple[str, int, str, str]] = {
    23: ("CRITICAL", 25, "Telnet transmits credentials and commands in cleartext",
         "Disable Telnet immediately and migrate remote access to SSH."),
    445: ("CRITICAL", 25, "SMB is commonly exploited for ransomware and lateral movement",
          "Block port 445 at network boundaries and enforce SMBv3 signing."),
    5900: ("CRITICAL", 22, "VNC frequently lacks strong encryption or authentication",
           "Tunnel VNC over SSH or VPN and enforce strong passwords."),
    6379: ("CRITICAL", 25, "Exposed Redis instances often allow unauthenticated RCE/data theft",
           "Bind Redis to 127.0.0.1, enable ACLs/requirepass, and firewall port 6379."),
    27017: ("CRITICAL", 24, "Exposed MongoDB risks unauthenticated database dumps",
            "Enable SCRAM authentication, bind to localhost/private VLAN, and restrict firewall rules."),
    21: ("HIGH", 18, "FTP sends usernames, passwords, and files unencrypted",
         "Replace FTP with SFTP or FTPS and disable anonymous logins."),
    135: ("HIGH", 15, "MSRPC exposure aids internal enumeration and DCOM lateral movement",
          "Restrict RPC endpoint mapper access to trusted management subnets."),
    139: ("HIGH", 15, "Legacy NetBIOS session service leaks hostnames and shares",
          "Disable NetBIOS over TCP/IP where not strictly required."),
    1433: ("HIGH", 16, "MSSQL exposed to untrusted hosts invites brute-force and SQLi pivoting",
           "Restrict port 1433 via firewall and enforce TLS encrypted connections."),
    1521: ("HIGH", 15, "Oracle listener exposure increases credential and TNS attack surface",
           "Segment database listeners behind private networks and enable TCPS."),
    3306: ("HIGH", 16, "Direct MySQL exposure invites credential stuffing and data exfiltration",
           "Bind MySQL to localhost or private interfaces and require TLS."),
    3389: ("HIGH", 18, "RDP is a primary target for credential brute-force and RCE exploits",
           "Place RDP behind a VPN/RD Gateway, enable NLA, and enforce MFA."),
    5432: ("HIGH", 15, "Direct PostgreSQL exposure expands database attack surface",
           "Restrict pg_hba.conf ranges, enforce scram-sha-256, and require SSL."),
    25: ("MEDIUM", 8, "SMTP server may allow unencrypted relay or user enumeration",
         "Enforce STARTTLS, disable open relay, and restrict VRFY/EXPN."),
    80: ("MEDIUM", 8, "Cleartext HTTP exposes traffic to interception and tampering",
         "Redirect HTTP traffic to HTTPS with HSTS enabled."),
    110: ("MEDIUM", 9, "POP3 transmits mail credentials in cleartext without TLS",
          "Migrate users to POP3S (port 995) with TLS."),
    143: ("MEDIUM", 9, "IMAP transmits mail credentials in cleartext without StartTLS",
          "Enforce IMAPS (port 993) or mandatory STARTTLS."),
    8080: ("MEDIUM", 8, "Alternate HTTP port often hosts unhardened admin or debug consoles",
           "Restrict access, disable debug endpoints, and terminate behind HTTPS."),
    22: ("INFO", 2, "SSH administrative interface exposed",
         "Enforce key-based authentication, disable root login, and apply fail2ban."),
    53: ("LOW", 4, "DNS service exposed; verify against amplification or zone transfers",
         "Disable open recursion and restrict AXFR zone transfers."),
    443: ("INFO", 1, "HTTPS service exposed; verify TLS configuration and certificate validity",
          "Use TLS 1.2+/1.3 with strong ciphers and keep certificates renewed."),
    8443: ("LOW", 3, "Alternate HTTPS port often used by management interfaces",
           "Confirm strong authentication and restrict management UI exposure."),
}

HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888}
TLS_PORTS = {443, 465, 636, 8443, 993, 995}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
NMAP_RE = re.compile(r"^(\d+)/(tcp|udp)[ \t]+open[ \t]+(\S+)(?:[ \t]+(.*))?$", re.MULTILINE)
SERVER_HDR_RE = re.compile(r"^Server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
HTTP_STATUS_RE = re.compile(r"^(HTTP/\d\.\d\s+\d{3}[^\r\n]*)", re.MULTILINE)


@dataclass
class PortFinding:
    port: int
    protocol: str
    service: str
    banner: str = ""
    latency_ms: float = 0.0
    severity: str = "LOW"
    risk_points: int = 3
    reason: str = "Unclassified open port; verify business need"
    remediation: str = "Close port or restrict access via host/network firewall."
    tls_info: str = ""


@dataclass
class HostReport:
    target: str
    hostname: str
    ip_version: int
    scanned_at: str
    duration_sec: float
    nmap_used: bool
    risk_score: int
    risk_rating: str
    findings: list[PortFinding] = field(default_factory=list)
    diff: dict[str, list[int]] = field(default_factory=dict)


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse a comma-separated port/range specification into sorted unique ports."""
    if not port_spec:
        return sorted(DEFAULT_PORTS)
    ports: set[int] = set()
    for token in port_spec.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid port range: '{part}'")
            start, end = int(bounds[0]), int(bounds[1])
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Port range out of bounds (1-65535): '{part}'")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port number: '{part}'")
            val = int(part)
            if not (1 <= val <= 65535):
                raise ValueError(f"Port out of bounds (1-65535): '{part}'")
            ports.add(val)
    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def expand_targets(target_spec: str, max_hosts: int = 256) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Expand an IP, CIDR network, or hostname into concrete IP address objects."""
    spec = target_spec.strip()
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        if len(hosts) > max_hosts:
            raise ValueError(f"CIDR '{spec}' expands to {len(hosts)} hosts (limit: {max_hosts}).")
        return hosts
    try:
        return [ipaddress.ip_address(spec)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(spec, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target '{spec}': {exc}") from exc
    seen: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        addr_str = info[4][0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(addr_str)
        if ip_obj not in seen:
            seen.append(ip_obj)
    if not seen:
        raise ValueError(f"No IP addresses resolved for '{spec}'.")
    return seen[:1]


def reverse_dns(ip: str) -> str:
    """Resolve reverse DNS name if available, otherwise return 'unresolved'."""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except OSError:
        return "unresolved"


def clean_banner(raw: bytes) -> str:
    """Decode and collapse control characters into a single-line printable banner."""
    text = raw.decode("utf-8", errors="replace").strip()
    text = re.sub(r"[\r\n\t]+", " | ", text)
    text = "".join(ch if 32 <= ord(ch) <= 126 else "." for ch in text)
    return text[:140]


def probe_tls(ip: str, port: int, family: int, timeout: float) -> str:
    """Inspect TLS protocol version and certificate subject/expiry without blocking self-signed certs."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
            raw_sock.settimeout(timeout)
            raw_sock.connect((ip, port))
            with ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                version = tls_sock.version() or "TLS"
                cert = tls_sock.getpeercert(binary_form=False) or {}
                subj = dict(item[0] for item in cert.get("subject", ()) if item)
                cn = subj.get("commonName", "unknown")
                not_after = cert.get("notAfter", "")
                return f"{version} (CN={cn}{f', exp={not_after}' if not_after else ''})"
    except OSError:
        return ""


def probe_port(ip: str, port: int, family: int, timeout: float) -> tuple[int, float, str, str] | None:
    """Connect to a TCP port, measure latency, grab banner, and run lightweight protocol probes."""
    t0 = time.perf_counter()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) != 0:
                return None
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            banner = ""
            tls_info = ""

            if port in TLS_PORTS:
                tls_info = probe_tls(ip, port, family, timeout)

            if port in HTTP_PORTS:
                try:
                    req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: CyberRecon/2.0\r\n\r\n".encode("ascii")
                    sock.sendall(req)
                    sock.settimeout(min(timeout, 0.5))
                    resp = sock.recv(1024).decode("utf-8", errors="replace")
                    status_m = HTTP_STATUS_RE.search(resp)
                    server_m = SERVER_HDR_RE.search(resp)
                    parts = [m.group(1).strip() for m in (status_m, server_m) if m]
                    banner = " | ".join(parts)[:140]
                except OSError:
                    pass
            elif port == 6379:
                try:
                    sock.sendall(b"PING\r\n")
                    sock.settimeout(min(timeout, 0.5))
                    reply = sock.recv(128)
                    if reply:
                        banner = f"Redis reply: {clean_banner(reply)}"
                except OSError:
                    pass
            else:
                sock.settimeout(min(timeout, 0.25))
                try:
                    initial = sock.recv(512)
                    if initial:
                        banner = clean_banner(initial)
                except OSError:
                    pass

            return (port, latency_ms, banner, tls_info)
    except OSError:
        return None


def run_nmap(nmap_bin: str, ip: str, ports: list[int], is_v6: bool) -> dict[int, tuple[str, str]]:
    """Run nmap -sV on discovered ports to enrich service/version detection."""
    if not ports:
        return {}
    cmd = [nmap_bin, "-sV", "-Pn"] + (["-6"] if is_v6 else [])
    cmd += ["-p", ",".join(map(str, ports)), ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=90, check=False)
        return {int(p): (proto, f"{svc} {ver}".strip()) for p, proto, svc, ver in NMAP_RE.findall(res.stdout)}
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"Warning: Nmap scan incomplete ({exc}).", file=sys.stderr)
        return {}


def score_risk(findings: list[PortFinding]) -> tuple[int, str]:
    """Compute overall risk score (0-100) and categorical rating from open port findings."""
    total = min(100, sum(f.risk_points for f in findings))
    if any(f.severity == "CRITICAL" for f in findings) or total >= 70:
        return total, "CRITICAL"
    if any(f.severity == "HIGH" for f in findings) or total >= 40:
        return total, "HIGH"
    if any(f.severity == "MEDIUM" for f in findings) or total >= 15:
        return total, "MEDIUM"
    return total, "LOW"


def compute_baseline_diff(baseline_path: Path, current_ports: list[int], target: str) -> dict[str, list[int]]:
    """Compare current open ports against a previous JSON scan report."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    reports = data.get("hosts", [data] if "findings" in data else [])
    prev_ports: set[int] = set()
    for rep in reports:
        if rep.get("target") == target or len(reports) == 1:
            prev_ports = {int(item["port"]) for item in rep.get("findings", [])}
            break
    curr_set = set(current_ports)
    return {
        "new_open": sorted(curr_set - prev_ports),
        "closed_since_baseline": sorted(prev_ports - curr_set),
        "unchanged": sorted(curr_set & prev_ports),
    }


def scan_host(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ports: list[int],
    timeout: float,
    workers: int,
    use_nmap: bool,
    baseline_path: Path | None,
) -> HostReport:
    """Scan a single IP address and assemble a structured HostReport."""
    t_start = time.perf_counter()
    target = str(ip_obj)
    is_v6 = ip_obj.version == 6
    family = socket.AF_INET6 if is_v6 else socket.AF_INET

    hits: dict[int, tuple[float, str, str]] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        futures = [pool.submit(probe_port, target, p, family, timeout) for p in ports]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                p, lat, banner, tls_info = res
                hits[p] = (lat, banner, tls_info)

    open_ports = sorted(hits)
    nmap_bin = shutil.which("nmap") if use_nmap else None
    nmap_svcs = run_nmap(nmap_bin, target, open_ports, is_v6) if nmap_bin else {}

    findings: list[PortFinding] = []
    for port in sorted(set(open_ports) | set(nmap_svcs)):
        lat, banner, tls_info = hits.get(port, (0.0, "", ""))
        proto, svc = nmap_svcs.get(port, ("tcp", DEFAULT_PORTS.get(port, "unknown")))
        sev, pts, reason, rem = RISK_CATALOG.get(
            port,
            ("LOW", 3, "Uncommon or custom service exposed", "Verify service necessity and firewall rules."),
        )
        if port == 6379 and "+PONG" in banner:
            reason = "Redis responded +PONG without authentication"
        findings.append(
            PortFinding(
                port=port,
                protocol=proto,
                service=svc,
                banner=banner,
                latency_ms=lat,
                severity=sev,
                risk_points=pts,
                reason=reason,
                remediation=rem,
                tls_info=tls_info,
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.port))
    risk_score, risk_rating = score_risk(findings)
    diff = compute_baseline_diff(baseline_path, [f.port for f in findings], target) if baseline_path else {}

    return HostReport(
        target=target,
        hostname=reverse_dns(target),
        ip_version=ip_obj.version,
        scanned_at=datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        duration_sec=round(time.perf_counter() - t_start, 2),
        nmap_used=bool(nmap_bin),
        risk_score=risk_score,
        risk_rating=risk_rating,
        findings=findings,
        diff=diff,
    )


def format_text_report(reports: list[HostReport]) -> str:
    """Render one or more HostReports as a human-readable security audit report."""
    blocks: list[str] = []
    for rep in reports:
        lines = [
            "=" * 76,
            f"Recon Report for {rep.target} (rDNS: {rep.hostname}, IPv{rep.ip_version})",
            f"Scanned: {rep.scanned_at} | Duration: {rep.duration_sec}s | "
            f"Nmap -sV: {'enabled' if rep.nmap_used else 'not installed (socket + banner probe)'}",
            f"Overall Risk: {rep.risk_rating} ({rep.risk_score}/100) | Open Ports: {len(rep.findings)}",
            "-" * 76,
        ]
        if not rep.findings:
            lines.append("  No open ports detected in the scanned range.")
        for f in rep.findings:
            tag = "[!] RISKY" if f.severity in ("CRITICAL", "HIGH") else f"[{f.severity}]"
            lines.append(
                f"  {f'{f.port}/{f.protocol}':<10} open  {f.service:<14} "
                f"{f'{f.latency_ms:.1f}ms':<8} {tag} ({f.severity}): {f.reason}"
            )
            if f.banner:
                lines.append(f"      Banner : {f.banner}")
            if f.tls_info:
                lines.append(f"      TLS    : {f.tls_info}")
            lines.append(f"      Fix    : {f.remediation}")
        if rep.diff:
            lines.append("-" * 76)
            lines.append(
                f"Baseline Diff -> New Open: {rep.diff['new_open'] or 'None'} | "
                f"Closed: {rep.diff['closed_since_baseline'] or 'None'} | "
                f"Unchanged: {rep.diff['unchanged'] or 'None'}"
            )
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def format_html_report(reports: list[HostReport]) -> str:
    """Render a self-contained dark-themed HTML audit report."""
    badge_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#38bdf8",
        "INFO": "#94a3b8",
    }
    sections: list[str] = []
    for rep in reports:
        rows = []
        for f in rep.findings:
            color = badge_colors.get(f.severity, "#94a3b8")
            details = html.escape(f.banner or f.tls_info or "-")
            rows.append(
                "<tr>"
                f"<td><code>{f.port}/{html.escape(f.protocol)}</code></td>"
                f"<td>{html.escape(f.service)}</td>"
                f"<td><span class='badge' style='background:{color}'>{html.escape(f.severity)}</span></td>"
                f"<td>{f.latency_ms:.1f} ms</td>"
                f"<td>{details}</td>"
                f"<td>{html.escape(f.reason)}<br><small><b>Fix:</b> {html.escape(f.remediation)}</small></td>"
                "</tr>"
            )
        table_body = "\n".join(rows) or "<tr><td colspan='6'>No open ports detected.</td></tr>"
        r_color = badge_colors.get(rep.risk_rating, "#38bdf8")
        sections.append(
            f"<section class='card'>"
            f"<h2>{html.escape(rep.target)} <small>({html.escape(rep.hostname)})</small> "
            f"<span class='badge' style='background:{r_color}'>{rep.risk_rating} {rep.risk_score}/100</span></h2>"
            f"<p class='meta'>Scanned: {html.escape(rep.scanned_at)} &bull; Duration: {rep.duration_sec}s &bull; "
            f"Open Ports: {len(rep.findings)}</p>"
            f"<table><thead><tr><th>Port</th><th>Service</th><th>Severity</th><th>RTT</th>"
            f"<th>Banner / TLS</th><th>Finding &amp; Remediation</th></tr></thead>"
            f"<tbody>{table_body}</tbody></table></section>"
        )

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Network Recon &amp; Risk Audit Report</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem;}"
        "h1{color:#38bdf8;margin-bottom:1rem;} .card{background:#1e293b;border-radius:10px;padding:1.25rem;margin-bottom:1.5rem;}"
        ".meta{color:#94a3b8;font-size:.9rem;} table{width:100%;border-collapse:collapse;margin-top:.75rem;}"
        "th,td{border-bottom:1px solid #334155;padding:.6rem;text-align:left;vertical-align:top;font-size:.9rem;}"
        "th{color:#94a3b8;font-weight:600;} .badge{color:#0f172a;font-weight:700;padding:2px 8px;border-radius:999px;font-size:.75rem;}"
        "code{color:#7dd3fc;} small{color:#cbd5e1;}"
        "</style></head><body>"
        "<h1>Network Reconnaissance &amp; Risky-Service Audit</h1>"
        + "\n".join(sections)
        + "</body></html>\n"
    )


def secure_write(path: Path, content: str) -> None:
    """Write report file and restrict permissions to owner read/write (0600) on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)


def save_reports(reports: list[HostReport], target_label: str, fmt: str, out_dir: Path) -> list[Path]:
    """Persist requested report formats (txt, json, html, or all) and return paths."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", target_label).strip("_") or "target"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    formats = ["txt", "json", "html"] if fmt == "all" else [f.strip().lower() for f in fmt.split(",") if f.strip()]
    written: list[Path] = []

    for ext in formats:
        out_path = out_dir / f"recon_{slug}_{ts}.{ext}"
        if ext == "txt":
            secure_write(out_path, format_text_report(reports))
        elif ext == "json":
            payload = {"generated_at": datetime.now(timezone.utc).isoformat(), "hosts": [asdict(r) for r in reports]}
            secure_write(out_path, json.dumps(payload, indent=2) + "\n")
        elif ext == "html":
            secure_write(out_path, format_html_report(reports))
        else:
            raise ValueError(f"Unsupported format: '{ext}' (use txt, json, html, or all)")
        written.append(out_path)
    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cross-platform Network Reconnaissance & Risky-Service Auditor."
    )
    parser.add_argument("target", help="Target IPv4/IPv6 address, CIDR range (e.g. 127.0.0.1/30), or hostname.")
    parser.add_argument("-p", "--ports", help="Comma-separated ports/ranges (e.g. 21,22,80-85,3389).")
    parser.add_argument("-t", "--timeout", type=float, default=0.8, help="TCP connect timeout in seconds (default: 0.8).")
    parser.add_argument("-w", "--workers", type=int, default=32, help="Concurrent worker threads (default: 32).")
    parser.add_argument("-f", "--format", default="txt", help="Output format: txt, json, html, all, or comma list.")
    parser.add_argument("-o", "--out-dir", default=".", help="Directory to store generated reports (default: current dir).")
    parser.add_argument("-b", "--baseline", type=Path, help="Previous JSON report path to diff open port changes.")
    parser.add_argument("--no-nmap", action="store_true", help="Skip nmap -sV even if nmap is installed.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        targets = expand_targets(args.target)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.baseline and not args.baseline.is_file():
        print(f"Error: Baseline file not found: '{args.baseline}'", file=sys.stderr)
        return 1

    reports = [
        scan_host(ip_obj, ports, args.timeout, args.workers, not args.no_nmap, args.baseline)
        for ip_obj in targets
    ]
    print(format_text_report(reports), end="")

    try:
        saved = save_reports(reports, args.target, args.format, Path(args.out_dir))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    for path in saved:
        print(f"Report saved to: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
