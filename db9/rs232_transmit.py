#!/usr/bin/env python3
"""
RS-232 Status Update Transmitter
==================================
Periodically sends system status updates over an RS-232 serial port at a
randomly selected baudrate, with a random interval between transmissions.

RS-232 vs RS-485 differences
------------------------------
• Full-duplex point-to-point – no half-duplex bus arbitration needed.
• Hardware flow control lines available: RTS/CTS and DTR/DSR.
  - RTS/CTS handshaking is enabled so the receiver can pace the sender.
  - DTR is asserted on open to signal DTE readiness to the DCE.
• Wider standard baudrate range (50 bps – 3 Mbps).
• Device node defaults to /dev/ttyS0 (first hardware UART) but can be
  overridden via the RS232_DEVICE environment variable.

Usage
-----
    python3 rs232_transmit.py
    RS232_DEVICE=/dev/ttyUSB1 python3 rs232_transmit.py
"""

import os
import sys
import time
import random
import socket
import platform
import datetime
import subprocess

VERSION = "1.0.0"

try:
    import serial          # pyserial — pyserial maintainers (https://github.com/pyserial/pyserial)
    import serial.serialutil
except ImportError:
    print("pyserial not found.  Install with:  pip install pyserial")
    sys.exit(1)


# ─────────────────────────────────────────────
#  Configuration
# ─────────────────────────────────────────────

# Device node.  Common values:
#   /dev/ttyS0   – first native UART (PC COM1)
#   /dev/ttyS1   – second native UART (PC COM2)
#   /dev/ttyUSB0 – USB-to-RS-232 adapter (FTDI, CH340, PL2303 …)
#   /dev/RS232   – symlink created by a udev rule
DEVICE = os.environ.get("RS232_DEVICE", "/dev/ttyS0")

PROTOCOL     = "RS-232"
SEND_INTERVAL = (0.5, 5.0)   # seconds (min, max) between transmissions

# All standard RS-232 baudrates (EIA-232 / TIA-232).
# Priority-ordered: most common deployments first.
RS232_BAUDRATES = [
    9600, 19200, 38400, 57600, 115200,   # most common
    4800, 2400, 1200, 600, 300,           # legacy / low-speed
    230400, 460800, 921600,               # high-speed
    50, 75, 110, 134, 150, 200,           # very slow / historic
    1_000_000, 1_152_000,                 # non-standard high-speed
    1_500_000, 2_000_000, 3_000_000,     # maximum range
]

# Pick one at startup and keep it for the entire run
BAUDRATE = random.choice(RS232_BAUDRATES)

# RS-232 serial framing (most common config; 8N1)
BYTESIZE = serial.EIGHTBITS
PARITY   = serial.PARITY_NONE
STOPBITS = serial.STOPBITS_ONE

# Hardware flow control
# RTS/CTS: enabled – the receiver de-asserts CTS to pause transmission.
# DTR:     asserted on open to signal Data Terminal Ready to the modem/DCE.
USE_RTSCTS = True
USE_DSRDTR = True   # assert DTR; monitor DSR from remote end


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

    # CPU
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    info["cpu_model"] = line.split(":", 1)[1].strip()
                    break
    except Exception:
        info["cpu_model"] = platform.processor() or "N/A"

    info["cpu_cores"] = str(os.cpu_count() or "N/A")

    try:
        with open("/proc/loadavg") as f:
            parts = f.read().split()
        info["load_avg"] = f"{parts[0]} {parts[1]} {parts[2]}"
    except Exception:
        info["load_avg"] = "N/A"

    # RAM
    try:
        with open("/proc/meminfo") as f:
            mem = {}
            for line in f:
                k, v = line.split(":", 1)
                mem[k.strip()] = v.strip()
        total_kb = int(mem.get("MemTotal",     "0 kB").split()[0])
        avail_kb = int(mem.get("MemAvailable", "0 kB").split()[0])
        used_kb  = total_kb - avail_kb
        info["ram_total"]     = f"{total_kb / 1024:.1f} MB"
        info["ram_used"]      = f"{used_kb  / 1024:.1f} MB"
        info["ram_available"] = f"{avail_kb / 1024:.1f} MB"
    except Exception:
        info["ram_total"] = info["ram_used"] = info["ram_available"] = "N/A"

    # Disk
    try:
        st = os.statvfs("/")
        total_gb = (st.f_blocks * st.f_frsize) / 1e9
        free_gb  = (st.f_bfree  * st.f_frsize) / 1e9
        info["disk_total"] = f"{total_gb:.1f} GB"
        info["disk_used"]  = f"{total_gb - free_gb:.1f} GB"
        info["disk_free"]  = f"{free_gb:.1f} GB"
    except Exception:
        info["disk_total"] = info["disk_used"] = info["disk_free"] = "N/A"

    # CPU temperature
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            info["cpu_temp"] = f"{int(f.read().strip()) / 1000:.1f} °C"
    except Exception:
        info["cpu_temp"] = "N/A"

    # Uptime
    try:
        with open("/proc/uptime") as f:
            secs = float(f.read().split()[0])
        d, rem = divmod(int(secs), 86400)
        h, rem = divmod(rem, 3600)
        m, s   = divmod(rem, 60)
        info["uptime"] = f"{d}d {h:02d}h {m:02d}m {s:02d}s"
    except Exception:
        info["uptime"] = "N/A"

    return info


def get_software_info() -> dict:
    info = {}
    info["os_name"]      = platform.system()
    info["os_release"]   = platform.release()
    info["os_version"]   = platform.version()[:80]
    info["os_machine"]   = platform.machine()
    info["os_distro"]    = _run(["lsb_release", "-sd"])
    info["hostname"]     = platform.node()
    info["python"]       = platform.python_version()
    info["bios_vendor"]  = _run(["cat", "/sys/class/dmi/id/bios_vendor"])
    info["bios_version"] = _run(["cat", "/sys/class/dmi/id/bios_version"])
    info["bios_date"]    = _run(["cat", "/sys/class/dmi/id/bios_date"])
    info["board_name"]   = _run(["cat", "/sys/class/dmi/id/board_name"])
    info["product_name"] = _run(["cat", "/sys/class/dmi/id/product_name"])
    try:
        with open("/proc/cmdline") as f:
            info["kernel_cmdline"] = f.read().strip()[:120]
    except Exception:
        info["kernel_cmdline"] = "N/A"
    return info


def get_network_info() -> dict:
    info = {}
    info["fqdn"] = socket.getfqdn()

    raw    = _run(["ip", "-brief", "addr"])
    ifaces = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            ifaces.append(f"{parts[0]}  {parts[1]}  {' '.join(parts[2:])}")
    info["interfaces"] = ifaces or ["N/A"]

    info["default_gw"]      = _run(["ip", "route", "show", "default"])
    info["listening_ports"] = _run(["ss", "-tlnH"]) or _run(["netstat", "-tlnH"])

    try:
        with open("/etc/resolv.conf") as f:
            dns = [ln.split()[1] for ln in f if ln.startswith("nameserver")]
        info["dns_servers"] = dns or ["N/A"]
    except Exception:
        info["dns_servers"] = ["N/A"]

    return info


def get_process_info() -> dict:
    raw   = _run(["ps", "axo", "pid,pcpu,pmem,comm", "--sort=-pcpu", "--no-headers"])
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    return {"top_processes": lines[:5] or ["N/A"]}


# ─────────────────────────────────────────────
#  Status message builder
# ─────────────────────────────────────────────

def build_status_message(seq: int, ser: serial.Serial) -> str:
    ts  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    hw  = get_hardware_info()
    sw  = get_software_info()
    net = get_network_info()
    ps  = get_process_info()

    # Read the live state of RS-232 modem control lines
    try:
        cts = ser.cts
        dsr = ser.dsr
        cd  = ser.cd
        ri  = ser.ri
    except Exception:
        cts = dsr = cd = ri = None

    def _bool(v):
        if v is None:
            return "N/A"
        return "HIGH" if v else "LOW"

    lines = [
        "─" * 60,
        f"RS-232 STATUS UPDATE #{seq:05d}",
        f"Timestamp   : {ts}",
        f"Protocol    : {PROTOCOL}",
        f"Device      : {DEVICE}",
        f"Baudrate    : {BAUDRATE:,} bps",
        f"Framing     : {BYTESIZE}{'N' if PARITY == serial.PARITY_NONE else PARITY}{int(STOPBITS)}",
        f"Flow Ctrl   : {'RTS/CTS' if USE_RTSCTS else 'none'}  /  {'DTR/DSR' if USE_DSRDTR else 'none'}",
        "",
        "[ RS-232 LINE STATE ]",
        f"  CTS (Clear To Send)     : {_bool(cts)}",
        f"  DSR (Data Set Ready)    : {_bool(dsr)}",
        f"  CD  (Carrier Detect)    : {_bool(cd)}",
        f"  RI  (Ring Indicator)    : {_bool(ri)}",
        "",
        "[ HARDWARE ]",
        f"  CPU Model   : {hw.get('cpu_model', 'N/A')}",
        f"  CPU Cores   : {hw.get('cpu_cores', 'N/A')}",
        f"  CPU Temp    : {hw.get('cpu_temp',  'N/A')}",
        f"  Load Avg    : {hw.get('load_avg',  'N/A')}  (1m 5m 15m)",
        f"  RAM Total   : {hw.get('ram_total', 'N/A')}",
        f"  RAM Used    : {hw.get('ram_used',  'N/A')}",
        f"  RAM Free    : {hw.get('ram_available', 'N/A')}",
        f"  Disk Total  : {hw.get('disk_total', 'N/A')}",
        f"  Disk Used   : {hw.get('disk_used',  'N/A')}",
        f"  Disk Free   : {hw.get('disk_free',  'N/A')}",
        f"  Uptime      : {hw.get('uptime', 'N/A')}",
        "",
        "[ SOFTWARE ]",
        f"  Hostname    : {sw.get('hostname',     'N/A')}",
        f"  Distro      : {sw.get('os_distro',    'N/A')}",
        f"  OS          : {sw.get('os_name', 'N/A')} {sw.get('os_release', '')}",
        f"  Kernel      : {sw.get('os_version',   'N/A')}",
        f"  Arch        : {sw.get('os_machine',   'N/A')}",
        f"  Python      : {sw.get('python',       'N/A')}",
        f"  BIOS Vendor : {sw.get('bios_vendor',  'N/A')}",
        f"  BIOS Ver    : {sw.get('bios_version', 'N/A')}  ({sw.get('bios_date', 'N/A')})",
        f"  Board       : {sw.get('board_name',   'N/A')}",
        f"  Product     : {sw.get('product_name', 'N/A')}",
        f"  Kernel Args : {sw.get('kernel_cmdline', 'N/A')}",
        "",
        "[ NETWORK ]",
        f"  FQDN        : {net.get('fqdn',       'N/A')}",
        f"  Default GW  : {net.get('default_gw', 'N/A')}",
        f"  DNS Servers : {', '.join(net.get('dns_servers', ['N/A']))}",
        "  Interfaces  :",
    ]
    for iface in net.get("interfaces", ["N/A"]):
        lines.append(f"    {iface}")

    lines += ["  Listening   :"]
    for port_line in (net.get("listening_ports") or "N/A").splitlines()[:6]:
        lines.append(f"    {port_line.strip()}")

    lines += ["", "[ TOP PROCESSES  (pid  %cpu  %mem  name) ]"]
    for proc in ps.get("top_processes", ["N/A"]):
        lines.append(f"    {proc}")

    lines += ["─" * 60, ""]
    return "\n".join(lines)


# ─────────────────────────────────────────────
#  Serial port open
# ─────────────────────────────────────────────

def open_port() -> serial.Serial:
    """
    Open DEVICE as an RS-232 port.

    Key differences from RS-485:
    • rtscts=True  – hardware RTS/CTS flow control enabled.
    • dsrdtr=True  – DTR asserted on open; DSR monitored.
    • No rs485_mode – RS-232 is full-duplex, no DE/RE toggling.
    • write_timeout – prevents hanging forever if CTS is never asserted.
    """
    return serial.Serial(
        port          = DEVICE,
        baudrate      = BAUDRATE,
        bytesize      = BYTESIZE,
        parity        = PARITY,
        stopbits      = STOPBITS,
        timeout       = 2,           # read timeout (seconds)
        write_timeout = 5,           # write timeout – respects CTS back-pressure
        xonxoff       = False,       # software flow control off (using HW instead)
        rtscts        = USE_RTSCTS,  # RTS/CTS hardware flow control
        dsrdtr        = USE_DSRDTR,  # DTR/DSR modem control lines
    )


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    print(f"\nRS-232 Status Update Transmitter v{VERSION}")
    print("─" * 44)
    print(f"  Device    : {DEVICE}")
    print(f"  Protocol  : {PROTOCOL}  (full-duplex)")
    print(f"  Baudrate  : {BAUDRATE:,} bps  (randomly selected at startup)")
    print(f"  Framing   : {BYTESIZE}{'N' if PARITY == serial.PARITY_NONE else PARITY}{int(STOPBITS)}")
    print(f"  Flow ctrl : {'RTS/CTS' if USE_RTSCTS else 'none'}  /  {'DTR/DSR' if USE_DSRDTR else 'none'}")
    print(f"  Interval  : {SEND_INTERVAL[0]}s – {SEND_INTERVAL[1]}s  (random per cycle)")
    print("─" * 44)
    print("  Press Ctrl+C to stop.\n")
    print("  Tip: override device with  RS232_DEVICE=/dev/ttyUSB0 python3 rs232_transmit.py\n")

    try:
        ser = open_port()
    except serial.SerialException as exc:
        print(f"[✗] Failed to open {DEVICE}: {exc}")
        print("    Check that the port exists and you have read/write permission.")
        print("    You may need:  sudo usermod -aG dialout $USER  (then log out/in)")
        sys.exit(1)

    print(f"[✓] Port open: {ser.name}  @  {BAUDRATE:,} bps  8N1  "
          f"RTS/CTS={'on' if USE_RTSCTS else 'off'}\n")

    seq = 1
    try:
        while True:
            msg     = build_status_message(seq, ser)
            payload = msg.encode("utf-8")
            now     = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

            # ── Transmit ──────────────────────────────────────────────
            tx_ok = True
            try:
                ser.write(payload)
                ser.flush()
            except serial.SerialTimeoutException:
                print(f"  [!] Write timeout – CTS may not be asserted by receiver.")
                tx_ok = False
            except serial.SerialException as exc:
                print(f"  [!] Write error: {exc}")
                tx_ok = False

            # ── Console report ────────────────────────────────────────
            border = "═" * 62
            print(border)
            print(f"  ✉  RS-232 STATUS UPDATE SENT  #{seq:05d}")
            print(f"     Date/Time  : {now}")
            print(f"     Protocol   : {PROTOCOL}  (full-duplex, point-to-point)")
            print(f"     Device     : {DEVICE}")
            print(f"     Baudrate   : {BAUDRATE:,} bps")
            print(f"     Framing    : 8N1")
            print(f"     Flow Ctrl  : {'RTS/CTS + DTR/DSR' if USE_RTSCTS else 'none'}")
            print(f"     TX Status  : {'OK' if tx_ok else 'FAILED'}")
            print(f"     Bytes      : {len(payload):,}")

            # Live modem-line state at time of send
            try:
                print(f"     CTS        : {'HIGH' if ser.cts else 'LOW'}"
                      f"   DSR: {'HIGH' if ser.dsr else 'LOW'}"
                      f"   CD: {'HIGH' if ser.cd else 'LOW'}")
            except Exception:
                pass

            print(border)
            for line in msg.splitlines():
                print(f"  {line}")
            print()

            # ── Wait random interval ──────────────────────────────────
            delay   = random.uniform(*SEND_INTERVAL)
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
