#!/usr/bin/env python3
"""
RS-485 Status Update Transmitter
Periodically sends system status updates over /dev/ttyUSB0 (RS-485)
at a randomly selected baudrate, with a random interval between sends.
"""

import os
import sys
import time
import random
import socket
import platform
import datetime
import subprocess
import textwrap

VERSION = "1.0.0"

try:
    import serial  # pyserial — pyserial maintainers (https://github.com/pyserial/pyserial)
except ImportError:
    print("pyserial not found. Install with: pip install pyserial")
    sys.exit(1)

# ─────────────────────────────────────────────
#  Configuration
# ─────────────────────────────────────────────

DEVICE          = "/dev/ttyUSB0"
PROTOCOL        = "RS-485"
SEND_INTERVAL   = (0.5, 5.0)   # seconds  (min, max)

RS485_BAUDRATES = [2400, 4800, 9600, 19200, 38400, 57600, 115200,
                   230400, 460800, 921600]

# Pick once at startup and hold for the entire run
BAUDRATE = random.choice(RS485_BAUDRATES)

# ─────────────────────────────────────────────
#  Helpers – system information collectors
# ─────────────────────────────────────────────

def _run(cmd: list[str], default: str = "N/A") -> str:
    """Run a shell command and return stripped stdout, or *default* on error."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=3
        )
        return result.stdout.strip() or default
    except Exception:
        return default


def get_hardware_info() -> dict:
    info = {}

    # ── CPU ──────────────────────────────────
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    info["cpu_model"] = line.split(":", 1)[1].strip()
                    break
    except Exception:
        info["cpu_model"] = platform.processor() or "N/A"

    cpu_count = os.cpu_count() or "N/A"
    info["cpu_cores"] = str(cpu_count)

    try:
        with open("/proc/loadavg") as f:
            parts = f.read().split()
        info["load_avg"] = f"{parts[0]} {parts[1]} {parts[2]}"
    except Exception:
        info["load_avg"] = "N/A"

    # ── RAM ──────────────────────────────────
    try:
        with open("/proc/meminfo") as f:
            mem = {}
            for line in f:
                key, val = line.split(":", 1)
                mem[key.strip()] = val.strip()
        total_kb  = int(mem.get("MemTotal",  "0 kB").split()[0])
        avail_kb  = int(mem.get("MemAvailable", "0 kB").split()[0])
        used_kb   = total_kb - avail_kb
        info["ram_total"]     = f"{total_kb / 1024:.1f} MB"
        info["ram_used"]      = f"{used_kb  / 1024:.1f} MB"
        info["ram_available"] = f"{avail_kb / 1024:.1f} MB"
    except Exception:
        info["ram_total"] = info["ram_used"] = info["ram_available"] = "N/A"

    # ── Disk ─────────────────────────────────
    try:
        st = os.statvfs("/")
        total_gb = (st.f_blocks * st.f_frsize) / 1e9
        free_gb  = (st.f_bfree  * st.f_frsize) / 1e9
        used_gb  = total_gb - free_gb
        info["disk_total"] = f"{total_gb:.1f} GB"
        info["disk_used"]  = f"{used_gb:.1f} GB"
        info["disk_free"]  = f"{free_gb:.1f} GB"
    except Exception:
        info["disk_total"] = info["disk_used"] = info["disk_free"] = "N/A"

    # ── CPU temperature (Linux thermal zone) ─
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            temp_mc = int(f.read().strip())
        info["cpu_temp"] = f"{temp_mc / 1000:.1f} °C"
    except Exception:
        info["cpu_temp"] = "N/A"

    # ── Uptime ───────────────────────────────
    try:
        with open("/proc/uptime") as f:
            secs = float(f.read().split()[0])
        d, rem   = divmod(int(secs), 86400)
        h, rem   = divmod(rem, 3600)
        m, s     = divmod(rem, 60)
        info["uptime"] = f"{d}d {h:02d}h {m:02d}m {s:02d}s"
    except Exception:
        info["uptime"] = "N/A"

    return info


def get_software_info() -> dict:
    info = {}

    info["os_name"]    = platform.system()
    info["os_release"] = platform.release()
    info["os_version"] = platform.version()[:80]   # trim long kernel strings
    info["os_machine"] = platform.machine()
    info["os_distro"]  = _run(["lsb_release", "-sd"])
    info["hostname"]   = platform.node()
    info["python"]     = platform.python_version()

    # Firmware / BIOS (DMI – usually needs root; graceful fallback)
    info["bios_vendor"]  = _run(["cat", "/sys/class/dmi/id/bios_vendor"])
    info["bios_version"] = _run(["cat", "/sys/class/dmi/id/bios_version"])
    info["bios_date"]    = _run(["cat", "/sys/class/dmi/id/bios_date"])
    info["board_name"]   = _run(["cat", "/sys/class/dmi/id/board_name"])
    info["product_name"] = _run(["cat", "/sys/class/dmi/id/product_name"])

    # Kernel boot parameters (first 120 chars)
    try:
        with open("/proc/cmdline") as f:
            info["kernel_cmdline"] = f.read().strip()[:120]
    except Exception:
        info["kernel_cmdline"] = "N/A"

    return info


def get_network_info() -> dict:
    info = {}

    info["fqdn"] = socket.getfqdn()

    # Collect interface data from `ip addr`
    raw = _run(["ip", "-brief", "addr"])
    ifaces = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            ifaces.append(f"{parts[0]}  {parts[1]}  {' '.join(parts[2:])}")
    info["interfaces"] = ifaces if ifaces else ["N/A"]

    # Default gateway
    info["default_gw"] = _run(["ip", "route", "show", "default"])

    # DNS resolvers
    try:
        with open("/etc/resolv.conf") as f:
            dns = [l.split()[1] for l in f if l.startswith("nameserver")]
        info["dns_servers"] = dns if dns else ["N/A"]
    except Exception:
        info["dns_servers"] = ["N/A"]

    # Active listening ports (brief)
    info["listening_ports"] = _run(["ss", "-tlnH"]) or _run(["netstat", "-tlnH"])

    return info


def get_process_info() -> dict:
    info = {}
    # Top 5 CPU-consuming processes
    raw = _run(["ps", "axo", "pid,pcpu,pmem,comm", "--sort=-pcpu", "--no-headers"])
    lines = [l.strip() for l in raw.splitlines() if l.strip()]
    info["top_processes"] = lines[:5] if lines else ["N/A"]
    return info


# ─────────────────────────────────────────────
#  Status message builder
# ─────────────────────────────────────────────

def build_status_message(seq: int) -> str:
    now = datetime.datetime.now()
    ts  = now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    hw  = get_hardware_info()
    sw  = get_software_info()
    net = get_network_info()
    ps  = get_process_info()

    lines = [
        "─" * 60,
        f"STATUS UPDATE #{seq:05d}",
        f"Timestamp : {ts}",
        f"Protocol  : {PROTOCOL}",
        f"Baudrate  : {BAUDRATE} bps",
        f"Device    : {DEVICE}",
        "",
        "[ HARDWARE ]",
        f"  CPU Model   : {hw.get('cpu_model', 'N/A')}",
        f"  CPU Cores   : {hw.get('cpu_cores', 'N/A')}",
        f"  CPU Temp    : {hw.get('cpu_temp', 'N/A')}",
        f"  Load Avg    : {hw.get('load_avg', 'N/A')}  (1m 5m 15m)",
        f"  RAM Total   : {hw.get('ram_total', 'N/A')}",
        f"  RAM Used    : {hw.get('ram_used', 'N/A')}",
        f"  RAM Free    : {hw.get('ram_available', 'N/A')}",
        f"  Disk Total  : {hw.get('disk_total', 'N/A')}",
        f"  Disk Used   : {hw.get('disk_used', 'N/A')}",
        f"  Disk Free   : {hw.get('disk_free', 'N/A')}",
        f"  Uptime      : {hw.get('uptime', 'N/A')}",
        "",
        "[ SOFTWARE ]",
        f"  Hostname    : {sw.get('hostname', 'N/A')}",
        f"  Distro      : {sw.get('os_distro', 'N/A')}",
        f"  OS          : {sw.get('os_name', 'N/A')} {sw.get('os_release', '')}",
        f"  Kernel      : {sw.get('os_version', 'N/A')}",
        f"  Arch        : {sw.get('os_machine', 'N/A')}",
        f"  Python      : {sw.get('python', 'N/A')}",
        f"  BIOS Vendor : {sw.get('bios_vendor', 'N/A')}",
        f"  BIOS Ver    : {sw.get('bios_version', 'N/A')}  ({sw.get('bios_date', 'N/A')})",
        f"  Board       : {sw.get('board_name', 'N/A')}",
        f"  Product     : {sw.get('product_name', 'N/A')}",
        f"  Kernel Args : {sw.get('kernel_cmdline', 'N/A')}",
        "",
        "[ NETWORK ]",
        f"  FQDN        : {net.get('fqdn', 'N/A')}",
        f"  Default GW  : {net.get('default_gw', 'N/A')}",
        f"  DNS Servers : {', '.join(net.get('dns_servers', ['N/A']))}",
        "  Interfaces  :",
    ]
    for iface in net.get("interfaces", ["N/A"]):
        lines.append(f"    {iface}")

    lines += [
        "  Listening   :",
    ]
    for port_line in (net.get("listening_ports") or "N/A").splitlines()[:6]:
        lines.append(f"    {port_line.strip()}")

    lines += [
        "",
        "[ TOP PROCESSES  (pid  %cpu  %mem  name) ]",
    ]
    for proc in ps.get("top_processes", ["N/A"]):
        lines.append(f"    {proc}")

    lines.append("─" * 60)
    lines.append("")   # terminal newline so receiver can detect frame end

    return "\n".join(lines)


# ─────────────────────────────────────────────
#  Serial transmitter
# ─────────────────────────────────────────────

def open_port() -> serial.Serial:
    return serial.Serial(
        port      = DEVICE,
        baudrate  = BAUDRATE,
        bytesize  = serial.EIGHTBITS,
        parity    = serial.PARITY_NONE,
        stopbits  = serial.STOPBITS_ONE,
        timeout   = 1,
        xonxoff   = False,
        rtscts    = False,
        dsrdtr    = False,
        # RS-485 half-duplex: assert RTS while transmitting
        # (pyserial handles DE/RE toggling automatically when rs485_mode is set)
    )


def configure_rs485(ser: serial.Serial):
    """Enable pyserial's built-in RS-485 half-duplex RTS toggling."""
    try:
        ser.rs485_mode = serial.rs485.RS485Settings(
            rts_level_for_tx       = True,
            rts_level_for_rx       = False,
            loopback               = False,
            delay_before_tx        = 0.0,
            delay_before_rx        = 0.0,
        )
    except Exception:
        # Kernel or adapter may not support it; RTS toggling handled in HW
        pass


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    print(f"\nRS-485 Status Update Transmitter v{VERSION}")
    print("─" * 40)
    print(f"Device   : {DEVICE}")
    print(f"Protocol : {PROTOCOL}")
    print(f"Baudrate : {BAUDRATE} bps  (randomly selected at startup)")
    print(f"Interval : {SEND_INTERVAL[0]}s – {SEND_INTERVAL[1]}s  (random per cycle)")
    print("─" * 40)
    print("Press Ctrl+C to stop.\n")

    try:
        ser = open_port()
        configure_rs485(ser)
    except serial.SerialException as exc:
        print(f"[✗] Failed to open {DEVICE}: {exc}")
        print("    Check that the device exists and you have permission.")
        sys.exit(1)

    seq = 1
    try:
        while True:
            msg      = build_status_message(seq)
            payload  = msg.encode("utf-8")
            now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

            # ── Transmit ────────────────────────────────
            try:
                ser.write(payload)
                ser.flush()
                tx_ok = True
            except serial.SerialException as exc:
                print(f"[!] Write error: {exc}")
                tx_ok = False

            # ── Console report ──────────────────────────
            border = "═" * 62
            print(border)
            print(f"  ✉  STATUS UPDATE SENT  #{seq:05d}")
            print(f"     Date/Time : {now}")
            print(f"     Protocol  : {PROTOCOL}")
            print(f"     Baudrate  : {BAUDRATE} bps")
            print(f"     Device    : {DEVICE}")
            print(f"     TX Status : {'OK' if tx_ok else 'FAILED'}")
            print(f"     Bytes     : {len(payload)}")
            print(border)
            # Print the full message indented
            for line in msg.splitlines():
                print(f"  {line}")
            print()

            # ── Wait random interval ────────────────────
            delay = random.uniform(*SEND_INTERVAL)
            next_ts = (datetime.datetime.now() +
                       datetime.timedelta(seconds=delay)).strftime("%H:%M:%S")
            print(f"  ↻  Next transmission in {delay:.2f}s  (at ~{next_ts})\n")
            time.sleep(delay)
            seq += 1

    except KeyboardInterrupt:
        print("\n[✓] Stopped by user.")
    finally:
        try:
            ser.close()
        except Exception:
            pass
        print(f"[✓] {DEVICE} closed.  Total messages sent: {seq - 1}\n")


if __name__ == "__main__":
    main()
