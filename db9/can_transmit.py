#!/usr/bin/env python3
"""
CAN Bus Burst Transmitter
===================================
Periodically transmits a burst of well-formed, single-frame CAN packets
using python-can.

Each burst contains several independent CAN frames covering common
real-world message types:

  • Heartbeat / node status        (0x700 + node-id)
  • Engine / powertrain RPM        (0x0C0)
  • Vehicle speed                  (0x0D0)
  • Battery voltage & current      (0x1A0)
  • Temperature sensors (×2)       (0x210, 0x211)
  • Digital I/O state              (0x300)
  • Fault / DTC flags              (0x7DF  — OBD-II functional request style)
  • Sequence counter / timestamp   (0x4F0)

Every frame fits within the classic CAN 8-byte DLC limit — no multi-frame
ISOTP segmentation is used or needed.  Signal values are randomised each
burst to simulate live sensor traffic.

Adapter detection (tried in order)
------------------------------------
1. SocketCAN  – existing can0/canX in /sys/class/net, configured via ip-link.
2. SLCAN/slcand – /dev/ttyUSB0 bridged to slcan0 via slcand, then socketcan.
3. SLCAN direct – python-can 'slcan' backend directly on /dev/ttyUSB0.

Requirements
------------
    pip install python-can
    sudo python3 can_transmit.py
"""

import os
import sys
import time
import errno
import struct
import random
import datetime
import subprocess
from dataclasses import dataclass
from enum        import Enum, auto

VERSION = "1.0.0"

# ── root guard ───────────────────────────────────────────────────────────────
if os.geteuid() != 0:
    print("[✗] This script requires root / sudo privileges.")
    print(f"    Re-run as:  sudo python3 {os.path.basename(sys.argv[0])}")
    sys.exit(1)

try:
    import can  # python-can — Brian Thorne @hardbyte and contributors (https://github.com/hardbyte/python-can)
except ImportError:
    print("python-can not found.  Install with:  pip install python-can")
    sys.exit(1)


# ─────────────────────────────────────────────
#  Configuration
# ─────────────────────────────────────────────

SLCAN_DEVICE  = "/dev/ttyUSB0"    # USB-to-CAN serial device (SLCAN adapters)
SLCAN_IFACE   = "slcan0"          # SocketCAN interface name created by slcand
PROTOCOL      = "CAN bus (ISO 11898)"
SEND_INTERVAL = (0.5, 5.0)        # seconds (min, max) between bursts

# Standard CAN bitrates; one is chosen randomly at startup.
CAN_BITRATES = [
    10_000, 20_000, 50_000, 100_000, 125_000,
    250_000, 500_000, 800_000, 1_000_000,
]

BITRATE = random.choice(CAN_BITRATES)

# Node ID embedded in the heartbeat arbitration ID (1–127 per CANopen).
NODE_ID = random.randint(1, 127)

# ── Buffer-safety tuning ─────────────────────────────────────────────────────
# Worst-case bits per CAN frame (11-bit ID, 8-byte data, stuffing overhead)
_FRAME_BITS   = 130
_IFG_MARGIN   = 3.0       # multiply nominal frame-time; gives FIFO drain room

SEND_MAX_RETRIES = 5
SEND_RETRY_DELAY = 0.05   # seconds, linearly scaled per attempt

# slcand speed-code map  (``-s<N>`` flag)
_SLCAND_SPEED = {
    10_000:    0,
    20_000:    1,
    50_000:    2,
    100_000:   3,
    125_000:   4,
    250_000:   5,
    500_000:   6,
    800_000:   7,
    1_000_000: 8,
}


def _inter_frame_gap() -> float:
    """Minimum safe gap between consecutive CAN frame writes (seconds)."""
    return (_FRAME_BITS / BITRATE) * _IFG_MARGIN


# ─────────────────────────────────────────────
#  Adapter detection & bus open
# ─────────────────────────────────────────────

class BusMode(Enum):
    SOCKETCAN        = auto()   # native canX via ip-link
    SOCKETCAN_SLCAND = auto()   # slcand bridges ttyUSBx → slcanX → socketcan
    SLCAN_DIRECT     = auto()   # python-can slcan backend directly on ttyUSBx


@dataclass
class BusConfig:
    mode:       BusMode
    channel:    str          # canX, slcanX, or /dev/ttyUSBx
    device_str: str          # human-readable description for console


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=5, **kw)


def _find_socketcan_ifaces() -> list[str]:
    """Return sorted list of existing canX / vcanX interface names."""
    found = []
    try:
        for entry in os.listdir("/sys/class/net"):
            low = entry.lower()
            if low.startswith("can") or low.startswith("vcan"):
                found.append(entry)
    except Exception:
        pass
    return sorted(found)


def _bring_up_socketcan(iface: str, bitrate: int) -> bool:
    """Configure and bring up a SocketCAN interface at *bitrate*."""
    _run(["ip", "link", "set", iface, "down"])
    r = _run(["ip", "link", "set", iface, "type", "can", "bitrate", str(bitrate)])
    if r.returncode != 0:
        print(f"    [!] ip link set {iface} type can bitrate {bitrate}: {r.stderr.strip()}")
        return False
    r = _run(["ip", "link", "set", iface, "up"])
    if r.returncode != 0:
        print(f"    [!] ip link set {iface} up: {r.stderr.strip()}")
        return False
    time.sleep(0.3)
    return True


def _start_slcand(serial_dev: str, bitrate: int, iface: str) -> bool:
    """
    Launch slcand to bridge *serial_dev* → SocketCAN *iface*.
    Returns True if slcand started and the interface came up.
    """
    speed_code = _SLCAND_SPEED.get(bitrate)
    if speed_code is None:
        return False

    # Kill any existing slcand on this interface/device
    _run(["pkill", "-f", f"slcand.*{os.path.basename(serial_dev)}"])
    _run(["ip", "link", "set", iface, "down"])
    time.sleep(0.2)

    r = _run([
        "slcand",
        f"-o",               # open the device
        f"-s{speed_code}",   # speed code
        "-S", "3000000",     # serial port speed (3 Mbps for most USB adapters)
        serial_dev,
        iface,
    ])
    if r.returncode != 0:
        return False

    time.sleep(0.3)   # give kernel a moment to register the interface
    return _bring_up_socketcan(iface, bitrate)


def _slcand_available() -> bool:
    r = _run(["which", "slcand"])
    return r.returncode == 0


def detect_and_open_bus() -> tuple[can.BusABC, BusConfig]:
    """
    Probe for a usable CAN interface in priority order:

      1. Existing SocketCAN interface (canX / vcanX in /sys/class/net)
      2. slcand bridging /dev/ttyUSB0 to a SocketCAN interface
      3. python-can SLCAN backend directly on /dev/ttyUSB0

    Returns (bus, BusConfig) or raises RuntimeError if nothing works.
    """
    errors: list[str] = []

    # ── 1. Native SocketCAN ──────────────────────────────────────────
    ifaces = _find_socketcan_ifaces()
    if ifaces:
        iface = ifaces[0]
        print(f"[i] Found SocketCAN interface: {iface}")
        if len(ifaces) > 1:
            print(f"    (also available: {', '.join(ifaces[1:])})")
        print(f"    Configuring {iface} @ {BITRATE:,} bps …", end=" ", flush=True)

        if _bring_up_socketcan(iface, BITRATE):
            try:
                bus = can.interface.Bus(
                    channel   = iface,
                    interface = "socketcan",
                    bitrate   = BITRATE,
                )
                print("OK")
                cfg = BusConfig(
                    mode       = BusMode.SOCKETCAN,
                    channel    = iface,
                    device_str = f"{iface}  (SocketCAN)",
                )
                return bus, cfg
            except Exception as exc:
                msg = f"socketcan/{iface}: {exc}"
                print(f"FAILED — {msg}")
                errors.append(msg)
        else:
            errors.append(f"ip-link setup failed for {iface}")

    # ── 2. slcand → SocketCAN ────────────────────────────────────────
    if os.path.exists(SLCAN_DEVICE):
        if _slcand_available():
            print(f"[i] Trying slcand: {SLCAN_DEVICE} → {SLCAN_IFACE} @ {BITRATE:,} bps …",
                  end=" ", flush=True)
            if _start_slcand(SLCAN_DEVICE, BITRATE, SLCAN_IFACE):
                try:
                    bus = can.interface.Bus(
                        channel   = SLCAN_IFACE,
                        interface = "socketcan",
                        bitrate   = BITRATE,
                    )
                    print("OK")
                    cfg = BusConfig(
                        mode       = BusMode.SOCKETCAN_SLCAND,
                        channel    = SLCAN_IFACE,
                        device_str = f"{SLCAN_IFACE}  (slcand ← {SLCAN_DEVICE})",
                    )
                    return bus, cfg
                except Exception as exc:
                    msg = f"socketcan/{SLCAN_IFACE} after slcand: {exc}"
                    print(f"FAILED — {msg}")
                    errors.append(msg)
            else:
                errors.append(f"slcand failed to bring up {SLCAN_IFACE}")
        else:
            print(f"[i] slcand not found — skipping slcand bridge attempt.")

        # ── 3. python-can SLCAN backend directly ────────────────────────
        print(f"[i] Trying python-can SLCAN backend on {SLCAN_DEVICE} @ {BITRATE:,} bps …",
              end=" ", flush=True)
        try:
            bus = can.interface.Bus(
                interface           = "slcan",
                channel             = SLCAN_DEVICE,
                bitrate             = BITRATE,
                sleep_after_opening = 0.5,
            )
            print("OK")
            cfg = BusConfig(
                mode       = BusMode.SLCAN_DIRECT,
                channel    = SLCAN_DEVICE,
                device_str = f"{SLCAN_DEVICE}  (python-can SLCAN direct)",
            )
            return bus, cfg
        except Exception as exc:
            msg = f"slcan direct/{SLCAN_DEVICE}: {exc}"
            print(f"FAILED — {msg}")
            errors.append(msg)

    raise RuntimeError(
        "No usable CAN interface found.\n"
        "  Tried:\n" +
        "".join(f"    • {e}\n" for e in errors) +
        "  Ensure a CAN adapter is connected (canX in /sys/class/net\n"
        "  or a SLCAN device at /dev/ttyUSB0) and re-run with sudo."
    )


def teardown_bus(bus: can.BusABC, cfg: BusConfig) -> None:
    """Shut down the bus and, for SocketCAN modes, bring the interface down."""
    try:
        bus.shutdown()
    except Exception:
        pass

    if cfg.mode in (BusMode.SOCKETCAN, BusMode.SOCKETCAN_SLCAND):
        _run(["ip", "link", "set", cfg.channel, "down"])

    if cfg.mode == BusMode.SOCKETCAN_SLCAND:
        _run(["pkill", "-f", f"slcand.*{os.path.basename(SLCAN_DEVICE)}"])


# ─────────────────────────────────────────────
#  CAN packet definitions
# ─────────────────────────────────────────────
# Each entry is a dict:
#   arb_id   : int   – 11-bit standard CAN arbitration ID
#   name     : str   – human-readable signal name
#   build()  : callable returning bytes (exactly 1–8 bytes)
#
# Signal encoding follows common automotive / CANopen conventions so the
# packets are recognised by standard tools (Wireshark, SavvyCAN, etc.).

def _pack_heartbeat() -> bytes:
    """
    CANopen Heartbeat (NMT Error Control).
    Byte 0: NMT state  0x00=boot, 0x04=stopped, 0x05=operational, 0x7F=pre-op
    """
    state = random.choice([0x05, 0x05, 0x05, 0x7F, 0x04])  # mostly operational
    return struct.pack("B", state)


def _pack_rpm() -> bytes:
    """
    Engine RPM – 2-byte unsigned, LSB first, scale 0.25 rpm/bit.
    Range: 0–16383.75 rpm  →  raw 0–65535
    Typical idle ~800 rpm → raw 3200; redline ~6500 rpm → raw 26000.
    """
    rpm_raw = random.randint(2800, 24000)   # ~700–6000 rpm
    return struct.pack("<HBBBBBB",
                       rpm_raw,
                       random.randint(0, 100),   # throttle %
                       random.randint(0,   5),   # gear
                       0x01,                     # engine_on flag
                       0x00, 0x00, 0x00)


def _pack_vehicle_speed() -> bytes:
    """
    Vehicle speed – 2-byte unsigned, scale 0.01 km/h per bit.
    Byte 2: direction  0x00=forward, 0x01=reverse
    Bytes 3-4: wheel pulse counter (wrapping uint16)
    """
    speed_raw = random.randint(0, 12000)         # 0–120.00 km/h
    direction = 0x00
    pulses    = random.randint(0, 65535)
    return struct.pack("<HBHBBB",
                       speed_raw, direction, pulses,
                       0x00, 0x00, 0x00)         # pad to 8 bytes


def _pack_battery() -> bytes:
    """
    Battery voltage (mV, uint16 LE) + current (signed int16 LE, mA) +
    state-of-charge (uint8, %) + temperature (int8, °C offset +40).
    """
    voltage_mv  = random.randint(11_800, 14_400)  # 11.8–14.4 V
    current_ma  = random.randint(-20_000, 20_000) # charge/discharge
    soc_pct     = random.randint(20, 100)
    temp_raw    = random.randint(0, 80) + 40      # –40–+80 °C stored as 0–120
    return struct.pack("<HhBBBB", voltage_mv, current_ma, soc_pct, temp_raw, 0x00, 0x00)


def _pack_temperature(sensor_id: int) -> bytes:
    """
    Generic temperature frame.
    Byte 0: sensor_id
    Bytes 1-2: temperature as signed int16, scale 0.1 °C/bit
    Byte 3: status  0x00=OK, 0x01=warn, 0x02=fault
    Bytes 4-7: padding
    """
    temp_raw = int(random.uniform(-20.0, 120.0) * 10)  # –20–+120 °C
    status   = 0x00 if temp_raw < 900 else 0x01         # warn above 90 °C
    return struct.pack("<BhBBBBB",
                       sensor_id & 0xFF,
                       temp_raw,
                       status,
                       0x00, 0x00, 0x00, 0x00)


def _pack_digital_io() -> bytes:
    """
    Digital I/O state word.
    Byte 0: output bitmap (8 outputs)
    Byte 1: input  bitmap (8 inputs)
    Byte 2: change-of-state bitmap since last frame
    Bytes 3-7: padding
    """
    outputs = random.randint(0, 0xFF)
    inputs  = random.randint(0, 0xFF)
    cos     = random.randint(0, 0xFF)
    return struct.pack("BBBBBBBx", outputs, inputs, cos, 0, 0, 0, 0)


def _pack_dtc_request() -> bytes:
    """
    OBD-II Mode 03 'request stored DTCs' functional broadcast.
    Standard format: [len=2, mode=0x03, padding×6]
    Sent to the functional address 0x7DF so all ECUs respond.
    """
    return bytes([0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])


def _pack_sequence(seq: int) -> bytes:
    """
    Sequence counter + Unix timestamp (truncated to 32-bit).
    Useful for the receiver to detect gaps.
    """
    ts32 = int(time.time()) & 0xFFFFFFFF
    return struct.pack("<IHH", ts32, seq & 0xFFFF, 0x0000)


# ── Burst definition ─────────────────────────────────────────────────────────
# Each tuple: (arbitration_id, label, builder_callable)
# builder_callable receives (seq: int) and returns bytes.

def _burst_packets(seq: int) -> list[tuple[int, str, bytes]]:
    """
    Build one burst of CAN frames.
    Returns list of (arb_id, label, data_bytes).
    """
    return [
        (0x700 + NODE_ID, "Heartbeat / NMT",        _pack_heartbeat()),
        (0x0C0,           "Engine RPM",              _pack_rpm()),
        (0x0D0,           "Vehicle Speed",           _pack_vehicle_speed()),
        (0x1A0,           "Battery V/I/SOC",         _pack_battery()),
        (0x210,           "Temperature – Sensor 1",  _pack_temperature(0x01)),
        (0x211,           "Temperature – Sensor 2",  _pack_temperature(0x02)),
        (0x300,           "Digital I/O State",       _pack_digital_io()),
        (0x7DF,           "OBD-II DTC Request",      _pack_dtc_request()),
        (0x4F0,           "Sequence / Timestamp",    _pack_sequence(seq)),
    ]


# ─────────────────────────────────────────────
#  Single-frame sender with retry
# ─────────────────────────────────────────────

def send_one(bus: can.BusABC, arb_id: int, data: bytes,
             label: str, burst_idx: int, burst_total: int) -> bool:
    """
    Send a single CAN frame.  Retries up to SEND_MAX_RETRIES on transient
    errors (ENOBUFS, etc.).  Returns True on success.
    """
    assert 1 <= len(data) <= 8, f"CAN frame data must be 1–8 bytes (got {len(data)})"
    msg = can.Message(
        arbitration_id = arb_id,
        data           = data,
        is_extended_id = False,
    )
    for attempt in range(1, SEND_MAX_RETRIES + 1):
        try:
            bus.send(msg)
            return True
        except can.CanOperationError as exc:
            inner     = getattr(exc, "__cause__", None) or getattr(exc, "args", [None])[0]
            is_nobufs = (isinstance(inner, OSError) and inner.errno == errno.ENOBUFS) \
                        or "no buffer space" in str(exc).lower()
            tag = "ENOBUFS" if is_nobufs else "CanOperationError"
            print(f"\n    [~] {tag} on [{burst_idx}/{burst_total}] '{label}' "
                  f"attempt {attempt}/{SEND_MAX_RETRIES} — backing off …", flush=True)
            time.sleep(SEND_RETRY_DELAY * attempt)
        except can.CanError as exc:
            print(f"\n    [!] CanError on [{burst_idx}/{burst_total}] '{label}' "
                  f"attempt {attempt}/{SEND_MAX_RETRIES}: {exc}", flush=True)
            time.sleep(SEND_RETRY_DELAY * attempt)

    print(f"    [✗] '{label}' failed after {SEND_MAX_RETRIES} retries — skipping.",
          flush=True)
    return False


def send_burst(bus: can.BusABC, seq: int) -> list[dict]:
    """
    Build and transmit one burst of CAN packets.
    Returns a list of result dicts for console reporting.
    """
    packets = _burst_packets(seq)
    total   = len(packets)
    ifg     = _inter_frame_gap()
    results = []

    for i, (arb_id, label, data) in enumerate(packets, 1):
        ok = send_one(bus, arb_id, data, label, i, total)
        results.append({
            "arb_id": arb_id,
            "label":  label,
            "data":   data,
            "ok":     ok,
            "dlc":    len(data),
        })
        if i < total:
            time.sleep(ifg)   # rate-limit between frames in burst

    return results


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    ifg = _inter_frame_gap()

    print(f"\nCAN Bus Burst Transmitter v{VERSION}")
    print("─" * 64)
    print(f"  Bitrate    : {BITRATE:,} bps  (randomly selected at startup)")
    print(f"  Node ID    : 0x{NODE_ID:02X}  ({NODE_ID})")
    print(f"  Interval   : {SEND_INTERVAL[0]}s – {SEND_INTERVAL[1]}s  (random per burst)")
    print(f"  Frames/burst: {len(_burst_packets(0))}  single-frame CAN packets")
    print(f"  IFG        : {ifg * 1000:.3f} ms  ({_IFG_MARGIN}× frame time @ {BITRATE:,} bps)")
    print(f"  Retries    : {SEND_MAX_RETRIES} per frame")
    print("─" * 64)
    print()

    print("[*] Detecting CAN interface …")
    try:
        bus, cfg = detect_and_open_bus()
    except RuntimeError as exc:
        print(f"\n[✗] {exc}")
        sys.exit(1)

    print(f"\n[✓] Bus open:")
    print(f"    Mode    : {cfg.mode.name}")
    print(f"    Channel : {cfg.channel}")
    print(f"    Device  : {cfg.device_str}")
    print(f"    Bitrate : {BITRATE:,} bps")
    print()
    print("  Press Ctrl+C to stop.\n")

    seq        = 1
    total_sent = 0

    try:
        while True:
            now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

            # ── Send burst ────────────────────────────────────────────
            results    = send_burst(bus, seq)
            ok_count   = sum(1 for r in results if r["ok"])
            all_ok     = ok_count == len(results)
            total_sent += ok_count

            # ── Console report ────────────────────────────────────────
            border = "═" * 64
            print(border)
            print(f"  ✉  BURST #{seq:05d}   {now}")
            print(f"     Channel : {cfg.channel}  ({cfg.mode.name})")
            print(f"     Bitrate : {BITRATE:,} bps    "
                  f"IFG: {ifg * 1000:.3f} ms    "
                  f"TX: {'OK' if all_ok else f'{ok_count}/{len(results)} frames OK'}")
            print()
            # Per-frame table
            print(f"  {'#':>2}  {'Arb ID':>7}  {'DLC':>3}  {'Data (hex)':24}  Label")
            print(f"  {'─'*2}  {'─'*7}  {'─'*3}  {'─'*24}  {'─'*28}")
            for i, r in enumerate(results, 1):
                hex_data = " ".join(f"{b:02X}" for b in r["data"])
                status   = "✓" if r["ok"] else "✗"
                print(f"  {status}{i:>1}  "
                      f"0x{r['arb_id']:03X}    "
                      f"{r['dlc']:>3}  "
                      f"{hex_data:<24}  "
                      f"{r['label']}")
            print(border)
            print()

            # ── Wait random interval ──────────────────────────────────
            delay   = random.uniform(*SEND_INTERVAL)
            next_ts = (datetime.datetime.now() +
                       datetime.timedelta(seconds=delay)).strftime("%H:%M:%S")
            print(f"  ↻  Next burst in {delay:.2f}s  (at ~{next_ts})  "
                  f"[total frames sent: {total_sent}]\n")
            time.sleep(delay)
            seq += 1

    except KeyboardInterrupt:
        print("\n[✓] Stopped by user.")
    finally:
        teardown_bus(bus, cfg)
        print(f"[✓] Bus closed.  "
              f"Bursts: {seq - 1}   Frames sent: {total_sent}\n")


if __name__ == "__main__":
    main()
