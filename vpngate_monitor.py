#!/usr/bin/env python3
"""Fetch VPN Gate's CSV feed and verify servers with an OpenVPN handshake.

The raw feed is saved byte-for-byte. The verified feed keeps the same special
CSV marker/header layout, but includes only rows where OpenVPN reaches
"Initialization Sequence Completed".

The OpenVPN test uses `dev null` and `route-nopull`: it does not create a
network interface, install routes, or leave a VPN connection running.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import csv
import ipaddress
import io
import logging
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Iterable, Sequence
from urllib.error import URLError
from urllib.request import Request, urlopen

API_URL = "https://www.vpngate.net/api/iphone/"
USER_AGENT = "vpngate-monitor/1.0 (+https://github.com/)"
SUCCESS_MARKER = "Initialization Sequence Completed"
REQUIRED_COLUMNS = ("#HostName", "IP", "OpenVPN_ConfigData_Base64")

# Only retain directives needed to negotiate the OpenVPN session. In
# particular, do not pass through scripts, plugins, route commands, or other
# executable/configuration directives received from the feed.
SAFE_DIRECTIVES = {
    "auth",
    "auth-nocache",
    "cipher",
    "comp-lzo",
    "compress",
    "data-ciphers",
    "data-ciphers-fallback",
    "key-direction",
    "remote-cert-tls",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-version-min",
}
SAFE_INLINE_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs", "dh"}


def fetch_feed(url: str = API_URL, attempts: int = 3, timeout: int = 30) -> bytes:
    """Fetch the API response, retrying transient network errors."""
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/csv,*/*;q=0.8"})
    last_error: Exception | None = None

    for attempt in range(1, attempts + 1):
        try:
            with urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"VPN Gate returned HTTP {response.status}")
                payload = response.read()
            if not payload.strip():
                raise ValueError("VPN Gate returned an empty response")
            return payload
        except (URLError, TimeoutError, OSError, RuntimeError, ValueError) as exc:
            last_error = exc
            if attempt < attempts:
                delay = min(2 ** (attempt - 1), 8)
                logging.warning("Fetch attempt %d/%d failed: %s; retrying in %ds", attempt, attempts, exc, delay)
                time.sleep(delay)

    raise RuntimeError(f"Could not fetch VPN Gate data after {attempts} attempts: {last_error}")


def parse_feed(payload: bytes) -> tuple[list[str], list[str], list[list[str]]]:
    """Parse the API's marker row, header row, and server rows."""
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("The API response is not valid UTF-8") from exc

    records = list(csv.reader(io.StringIO(text, newline="")))
    if len(records) < 2:
        raise ValueError("The API response does not contain a marker and CSV header")
    if not records[0] or records[0][0].strip() != "*vpn_servers":
        raise ValueError("Unexpected API response: missing *vpn_servers marker")

    header = records[1]
    missing = [column for column in REQUIRED_COLUMNS if column not in header]
    if missing:
        raise ValueError("API CSV is missing required columns: " + ", ".join(missing))

    rows: list[list[str]] = []
    for row in records[2:]:
        if not row or all(not cell for cell in row):
            continue
        # Ignore non-server trailer/comment records, but reject malformed
        # records that look like server rows to avoid writing partial data.
        if len(row) != len(header):
            if row[0].startswith("*"):
                continue
            logging.debug("Skipping malformed CSV row with %d fields (expected %d)", len(row), len(header))
            continue
        if not row[header.index("IP")].strip():
            continue
        rows.append(row)

    if not rows:
        raise ValueError("The API response parsed correctly but contained no server rows")
    return records[0], header, rows


def serialize_feed(marker: Sequence[str], header: Sequence[str], rows: Iterable[Sequence[str]]) -> bytes:
    """Serialize a CSV feed using the API's marker + header + data structure."""
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(marker)
    writer.writerow(header)
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def atomic_write(path: Path, contents: bytes) -> None:
    """Replace a file atomically, so readers never see a partial output."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile("wb", dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
            temp_name = handle.name
            handle.write(contents)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def _quote_openvpn_value(value: str) -> str:
    """Quote a value for an OpenVPN config file."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_test_config(ip_text: str, encoded_config: str, auth_file: Path) -> str:
    """Build a conservative OpenVPN profile for a single VPN Gate server.

    The API-provided profile is untrusted input. Only selected crypto options
    and known inline certificate/key blocks are copied. The remote host is
    replaced with the IP from the CSV row; scripts, plugins, routes, and other
    directives are never copied.
    """
    try:
        server_ip = str(ipaddress.ip_address(ip_text.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid server IP address: {ip_text!r}") from exc

    try:
        decoded = base64.b64decode(encoded_config.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid Base64 OpenVPN profile") from exc

    remote_port: int | None = None
    global_proto: str | None = None
    remote_proto: str | None = None
    safe_options: list[str] = []
    inline_blocks: list[str] = []
    current_block: str | None = None
    block_lines: list[str] = []

    for raw_line in decoded.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if current_block is not None:
            block_lines.append(raw_line)
            if line.lower() == f"</{current_block}>":
                if current_block in SAFE_INLINE_BLOCKS:
                    inline_blocks.extend(block_lines)
                current_block = None
                block_lines = []
            continue

        if line.startswith("<") and line.endswith(">") and not line.startswith("</"):
            tag = line[1:-1].strip().lower()
            current_block = tag
            block_lines = [raw_line]
            continue

        try:
            parts = shlex.split(line, comments=True, posix=True)
        except ValueError:
            continue
        if not parts:
            continue

        directive = parts[0].lower()
        if directive == "remote" and len(parts) >= 3 and remote_port is None:
            try:
                candidate_port = int(parts[2])
            except ValueError:
                continue
            if not 1 <= candidate_port <= 65535:
                continue
            remote_port = candidate_port
            if len(parts) >= 4:
                remote_proto = parts[3].lower()
        elif directive == "proto" and len(parts) >= 2:
            global_proto = parts[1].lower()
        elif directive in SAFE_DIRECTIVES:
            # Keep the original argument text for OpenVPN's own parser.
            safe_options.append(line)

    if current_block is not None:
        raise ValueError(f"Unterminated <{current_block}> block in OpenVPN profile")
    if remote_port is None:
        raise ValueError("No valid 'remote HOST PORT' line found in OpenVPN profile")

    protocol = remote_proto or global_proto or "udp"
    if protocol.startswith("tcp"):
        protocol = "tcp-client"
    elif protocol.startswith("udp"):
        protocol = "udp"
    else:
        raise ValueError(f"Unsupported OpenVPN transport protocol: {protocol!r}")

    lines = [
        "client",
        "dev null",
        "route-nopull",
        f"proto {protocol}",
        f"remote {server_ip} {remote_port}",
        "nobind",
        "resolv-retry 1",
        "connect-retry 1 1",
        "connect-retry-max 1",
        f"auth-user-pass {_quote_openvpn_value(str(auth_file))}",
        "remote-cert-tls server",
        "verb 3",
        "mute-replay-warnings",
    ]
    lines.extend(safe_options)
    lines.extend(inline_blocks)
    return "\n".join(lines) + "\n"


def check_server(row: Sequence[str], header: Sequence[str], openvpn_path: str, timeout: int) -> bool:
    """Return True only when OpenVPN completes the connection handshake."""
    columns = {name: index for index, name in enumerate(header)}
    ip_text = row[columns["IP"]]
    encoded_config = row[columns["OpenVPN_ConfigData_Base64"]]

    try:
        with tempfile.TemporaryDirectory(prefix="vpngate-check-") as temp_dir:
            temp_path = Path(temp_dir)
            auth_file = temp_path / "auth.txt"
            auth_file.write_text("vpn\nvpn\n", encoding="utf-8")
            try:
                os.chmod(auth_file, 0o600)
            except OSError:
                pass

            config_file = temp_path / "server.ovpn"
            config_file.write_text(build_test_config(ip_text, encoded_config, auth_file), encoding="utf-8")
            log_file = temp_path / "openvpn.log"

            with log_file.open("w", encoding="utf-8", errors="replace") as log_handle:
                try:
                    process = subprocess.Popen(
                        [openvpn_path, "--config", str(config_file)],
                        stdin=subprocess.DEVNULL,
                        stdout=log_handle,
                        stderr=subprocess.STDOUT,
                    )
                except OSError as exc:
                    logging.error("Could not start OpenVPN for %s: %s", ip_text, exc)
                    return False

                deadline = time.monotonic() + timeout
                succeeded = False
                try:
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            break
                        log_handle.flush()
                        try:
                            log_text = log_file.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            log_text = ""
                        if SUCCESS_MARKER in log_text:
                            succeeded = True
                            break
                        time.sleep(0.2)

                    if not succeeded:
                        log_handle.flush()
                        try:
                            log_text = log_file.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            log_text = ""
                        succeeded = SUCCESS_MARKER in log_text
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)

            return succeeded
    except (OSError, ValueError, RuntimeError) as exc:
        logging.debug("Server %s failed its OpenVPN test: %s", ip_text, exc)
        return False


def verify_servers(
    rows: list[list[str]], header: list[str], openvpn_path: str, timeout: int, workers: int
) -> list[list[str]]:
    """Test servers concurrently; preserve the source order in the result."""
    logging.info("Testing %d servers with %d parallel OpenVPN checks", len(rows), workers)
    results: list[bool] = [False] * len(rows)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(check_server, row, header, openvpn_path, timeout): index
            for index, row in enumerate(rows)
        }
        completed = 0
        for future in concurrent.futures.as_completed(futures):
            index = futures[future]
            try:
                results[index] = future.result()
            except Exception:
                logging.exception("Unexpected error while testing %s", rows[index][header.index("IP")])
            completed += 1
            if completed % 10 == 0 or completed == len(rows):
                logging.info("Checked %d/%d servers", completed, len(rows))

    working = [row for row, passed in zip(rows, results) if passed]
    logging.info("OpenVPN handshake succeeded for %d/%d servers", len(working), len(rows))
    return working


def run_once(args: argparse.Namespace) -> None:
    payload = fetch_feed()
    marker, header, rows = parse_feed(payload)

    output_dir = Path(args.output_dir)
    all_path = output_dir / "vpngate-all.csv"
    working_path = output_dir / "vpngate-working.csv"

    # Keep the original API response byte-for-byte for the unfiltered output.
    atomic_write(all_path, payload)
    logging.info("Saved %d source servers to %s", len(rows), all_path)

    openvpn_path = args.openvpn or shutil.which("openvpn")
    if not openvpn_path:
        raise RuntimeError(
            "OpenVPN was not found. Install the OpenVPN command-line program; "
            "the raw CSV was updated, and the previous working CSV was left untouched."
        )

    working_rows = verify_servers(rows, header, openvpn_path, args.timeout, args.workers)
    atomic_write(working_path, serialize_feed(marker, header, working_rows))
    logging.info("Saved %d verified servers to %s", len(working_rows), working_path)


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Mirror and verify the VPN Gate server CSV feed.")
    parser.add_argument("--once", action="store_true", help="run once and exit; default is a repeating 15-minute loop")
    parser.add_argument("--interval", type=positive_int, default=900, help="seconds between runs (default: 900)")
    parser.add_argument("--timeout", type=positive_int, default=18, help="maximum seconds per OpenVPN check (default: 18)")
    parser.add_argument("--workers", type=positive_int, default=6, help="parallel OpenVPN checks (default: 6)")
    parser.add_argument("--output-dir", default="data", help="directory for CSV outputs (default: data)")
    parser.add_argument("--openvpn", help="path to the OpenVPN executable; auto-detected by default")
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if args.once:
        try:
            run_once(args)
            return 0
        except Exception as exc:
            logging.error("Run failed: %s", exc)
            return 1

    logging.info("Starting refresh loop (every %d seconds)", args.interval)
    while True:
        started = time.monotonic()
        try:
            run_once(args)
        except Exception as exc:
            logging.error("Refresh failed: %s", exc)
        elapsed = time.monotonic() - started
        sleep_for = max(0.0, args.interval - elapsed)
        logging.info("Next refresh in %.0f seconds", sleep_for)
        try:
            time.sleep(sleep_for)
        except KeyboardInterrupt:
            logging.info("Stopped")
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
