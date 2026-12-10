# db9/ — RS-232/RS-485/CAN active stimulus tools

These three generators are vendored from the private **pr0t31n/DB9-Tools**
repository and preserved here so Gearbox can perform active, stimulus–response
serial/CAN testing in a future step:

- `rs232_transmit.py` — realistic RS-232 traffic generator
- `rs485_transmit.py` — realistic RS-422/RS-485 traffic generator
- `can_transmit.py`   — realistic CAN bus traffic generator

The **detection** half of DB9-Tools (`serial_detect.py`, `can_detect.py`) is no
longer a separate file: it has been integrated directly into `gearbox.py`
(see the "Integrated SERIAL detection" / "Integrated CAN detection" sections)
and hardened to work out of the gate — native-vs-SLCAN (can0 vs slcan0)
discrimination, auto driver load, passive listen-only bring-up, auto-discovery
of serial ports, thorough error logging and auto-remediation.

These transmit tools are kept as standalone modules (not yet auto-invoked) and
carry DB9-Tools' original license (`db9/LICENSE`).
