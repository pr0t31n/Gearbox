#!/usr/bin/env python3
"""Reusable Gearbox smoke-test harness.
Drives module.run() against LOCAL FAKE servers using a minimal fake ctx, and
unit-tests the extracted pure detection predicates against canned data.
Grows one section per implementation cycle."""
import importlib.util, sys, tempfile, threading, socket, time, types
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import os
GB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "gearbox.py")
spec = importlib.util.spec_from_file_location("gbx", GB)
gbx = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gbx  # Py3.14: dataclasses resolves annotations via sys.modules[cls.__module__]; must be registered before exec
spec.loader.exec_module(gbx)

PASS, FAIL = [], []
def check(name, cond):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

# ── fake console (module global) ────────────────────────────────────────────
class _FakeConsole:
    def __getattr__(self, _): return lambda *a, **k: None
gbx.console = _FakeConsole()

# ── fake ctx ────────────────────────────────────────────────────────────────
class _Logger:
    def info(self, *a, **k): pass
    def warn(self, *a, **k): pass
    def error(self, *a, **k): pass
    def record_observation(self, **k): pass
class _Progress:
    def set_module_status(self, *a, **k): pass
    def get_module_status(self, *a, **k): return ""
    def mark_instance_complete(self, *a, **k): pass
class _Findings:
    def __init__(self): self.items = []
    def create(self, **k): self.items.append(k)
class _DB:
    def __init__(self, ports): self._ports = [{"port": p} for p in ports]
    def get_ports_for_host(self, ip, ctx): return self._ports
    def get_hosts(self, ctx): return ["127.0.0.1"]

def make_ctx(ports):
    d = Path(tempfile.mkdtemp(prefix="gbx_smoke_"))
    ctx = types.SimpleNamespace(
        subdevice_key="sd", interface="Ethernet", instance_key="inst",
        instance_loc="127.0.0.1", file_prefix="smoke",
        instance_dir=d, config={}, logger=_Logger(), progress=_Progress(),
        findings=_Findings(), db=_DB(ports))
    return ctx

def run_module(cls, ports, single_host="127.0.0.1"):
    ctx = make_ctx(ports)
    m = cls(ctx)
    m._single_host_ip = single_host
    m.run()
    return ctx.findings.items

def titles(items): return [i.get("title", "") for i in items]
def has(items, needle, risk=None):
    return any(needle in i.get("title", "") and (risk is None or i.get("force_risk") == risk)
               for i in items)

def free_port(candidates):
    for p in candidates:
        try:
            s = socket.socket(); s.bind(("127.0.0.1", p)); s.close(); return p
        except OSError:
            continue
    return None

# ════════════════════════════════════════════════════════════════════════════
# CYCLE 0 — medical modules
# ════════════════════════════════════════════════════════════════════════════
def cycle0_predicates():
    print("\n== Cycle 0: pure predicates ==")
    # DICOM
    check("dicom echo accepted (success output)",
          gbx._dicom_echo_accepted("I: Association Accepted\nI: Received Echo Response (Success)", 0))
    check("dicom echo rejected not accepted",
          not gbx._dicom_echo_accepted("E: Association Rejected", 1))
    check("dicom cfind PHI detected",
          gbx._dicom_cfind_has_phi("I: Find Response: 1\nI: (0010,0010) PN [DOE^JANE]"))
    check("dicom cfind no PHI (0 responses)",
          not gbx._dicom_cfind_has_phi("I: Find Response\n0 responses received"))
    # HL7
    check("hl7 MLLP reply detected",
          gbx._hl7_is_mllp(b"\x0bMSH|^~\\&|...\rMSA|AA|1\r\x1c\x0d"))
    check("hl7 non-MLLP not detected", not gbx._hl7_is_mllp(b"HTTP/1.1 400 Bad Request\r\n"))
    # FHIR
    check("fhir capability detected",
          gbx._fhir_is_capability('{"resourceType":"CapabilityStatement","fhirVersion":"4.0.1"}'))
    check("fhir phi bundle detected",
          gbx._fhir_is_phi_bundle('{"resourceType":"Bundle","entry":[{"resource":{"resourceType":"Patient"}}]}'))
    check("fhir non-fhir html not capability",
          not gbx._fhir_is_capability("<html><body>hi</body></html>"))
    check("fhir smart present",
          gbx._fhir_smart_present(200, '{"authorization_endpoint":"https://x/auth"}'))
    # ASTM
    astm = b"\x05"  # ENQ
    astm += b"\x02" + b"1H|\\^&|||ANALYZER^1\r" + b"\x03" + b"AB\r\n"
    astm += b"\x02" + b"2P|1||PID123||DOE^JANE\r" + b"\x03"
    astm += b"\x02" + b"3R|1|^^^GLU|105|mg/dL\r" + b"\x03"
    astm += b"\x04"  # EOT
    c = gbx._astm_classify(astm)
    check("astm framing detected", c["framing"] and c["looks_astm"])
    check("astm patient record detected", c["has_patient"])
    check("astm result record detected", c["has_result"])
    check("astm idle line not framed", not gbx._astm_classify(b"\x00\x00random noise")["framing"])

def cycle0_fhir_live():
    print("\n== Cycle 0: FHIR module vs local fake server ==")
    port = free_port([8080, 8181, 8443, 9443])
    if not port:
        check("fhir: free port", False); return
    CAP = b'{"resourceType":"CapabilityStatement","fhirVersion":"4.0.1"}'
    SMART = b'{"authorization_endpoint":"https://x/auth","token_endpoint":"https://x/tok"}'
    BUNDLE = b'{"resourceType":"Bundle","type":"searchset","entry":[{"resource":{"resourceType":"Patient","id":"1"}}]}'
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            p = self.path.split("?")[0]
            body = CAP if p.endswith("/metadata") else \
                   SMART if "smart-configuration" in p else \
                   BUNDLE if p.endswith("/Patient") else b'{}'
            self.send_response(200)
            self.send_header("Content-Type", "application/fhir+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        items = run_module(gbx.FhirModule, [port])
    finally:
        srv.shutdown()
    print("   findings:", titles(items))
    check("fhir: BOLA Critical finding", has(items, "Unauthenticated FHIR Patient Read", "Critical"))
    check("fhir: no-TLS Medium finding", has(items, "FHIR API Served Without TLS", "Medium"))

def cycle0_hl7_live():
    print("\n== Cycle 0: HL7/MLLP module vs local fake server ==")
    port = free_port([2575, 6661, 7777, 6000])
    if not port:
        check("hl7: free port", False); return
    ACK = b"\x0bMSH|^~\\&|RECV|FAC|GEARBOX|TEST|20260101||ACK^A19|1|P|2.5\rMSA|AA|GBX0001\r\x1c\x0d"
    stop = threading.Event()
    def serve():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port)); s.listen(5); s.settimeout(0.5)
        # Loop-accept: the module opens a reachability probe first, then the real
        # MLLP probe — two separate connections, exactly as against a real server.
        while not stop.is_set():
            try:
                conn, _ = s.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            try:
                data = conn.recv(4096)
                if data:                 # real probe sent an MLLP frame → ACK it
                    conn.sendall(ACK)
            except Exception:
                pass
            finally:
                time.sleep(0.05); conn.close()
        s.close()
    t = threading.Thread(target=serve, daemon=True); t.start()
    time.sleep(0.2)
    try:
        items = run_module(gbx.Hl7MllpModule, [port])
    finally:
        stop.set(); t.join(timeout=2)
    print("   findings:", titles(items))
    check("hl7: unauth cleartext MLLP finding (High)",
          has(items, "HL7 v2 MLLP Interface Accepts Unauthenticated", "High"))

def cycle0_dicom_mock():
    print("\n== Cycle 0: DICOM module via mocked dcmtk ==")
    import shutil, subprocess
    orig_which, orig_run = shutil.which, subprocess.run
    def fake_which(x):
        return "/usr/bin/" + x if x in ("echoscu", "findscu") else orig_which(x)
    def fake_run(cmd, *a, **k):
        prog = Path(cmd[0]).name
        if prog == "echoscu":
            out = "I: Requesting Association\nI: Association Accepted\nI: Received Echo Response (Success)\nI: Releasing Association"
        elif prog == "findscu":
            out = "I: Find Response: 1 (Pending)\nI: (0010,0010) PN [DOE^JANE]\nI: (0010,0020) LO [PID123]\nI: Find Response: 2 (Success)"
        else:
            return orig_run(cmd, *a, **k)
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")
    # a reachable local port so _confirm_target_reachable passes
    port = free_port([11112, 104, 2762])
    srv = None
    if port:
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port)); srv.listen(1)
    shutil.which, subprocess.run = fake_which, fake_run
    try:
        items = run_module(gbx.DicomModule, [port or 11112])
    finally:
        shutil.which, subprocess.run = orig_which, orig_run
        if srv: srv.close()
    print("   findings:", titles(items))
    check("dicom: unauth association High", has(items, "DICOM SCP Accepts Unauthenticated Association", "High"))
    check("dicom: C-FIND PHI Critical", has(items, "DICOM Unauthenticated Patient-Data Query", "Critical"))

def cycle1_can_enum():
    print("\n== Cycle 1: CAN arbitration-ID enumeration ==")
    log = "\n".join([
        "(1700000000.100000) can0 0C9#1A2B3C",     # changing payloads below
        "(1700000000.110000) can0 0C9#1A2B3D",
        "(1700000000.120000) can0 1F0 [8] 00 00 00 00 00 00 00 00",  # static
        "(1700000000.130000) can0 1F0 [8] 00 00 00 00 00 00 00 00",
        "(1700000000.140000) can0 0C9#1A2B3E",
        "  can0  7E8   [3]  01 02 03",              # classic format
    ])
    ids = gbx._dbcan_enumerate_ids(log)
    check("can enum: 3 distinct IDs", set(ids) == {"0C9", "1F0", "7E8"})
    check("can enum: 0C9 counted 3x", ids.get("0C9", {}).get("count") == 3)
    check("can enum: 0C9 dynamic payloads (>1)", ids.get("0C9", {}).get("distinct_payloads", 0) > 1)
    check("can enum: 1F0 static (1 payload)", ids.get("1F0", {}).get("distinct_payloads") == 1)
    check("can enum: 7E8 classic-format DLC parsed", ids.get("7E8", {}).get("dlcs") == [3])
    check("can enum: empty capture -> {}", gbx._dbcan_enumerate_ids("no can frames here") == {})

def cycle2_bt_inquiry():
    print("\n== Cycle 2: BT Classic inquiry parser ==")
    scan = ("Scanning ...\n"
            "\t00:11:22:33:44:55\tTarget Pump\n"
            "\tAA:BB:CC:DD:EE:FF\tn/a\n"
            "garbage line without mac\n")
    r = gbx._bt_parse_inquiry(scan)
    check("bt inquiry: 2 devices parsed", len(r) == 2)
    check("bt inquiry: mac+name", r[0] == {"mac": "00:11:22:33:44:55", "name": "Target Pump"})
    check("bt inquiry: n/a name blanked", r[1]["name"] == "")
    check("bt inquiry: header skipped", all(x["mac"] != "" for x in r))

def cycle3_jtag():
    print("\n== Cycle 3: JTAG chain + debug-access parsers ==")
    chain = "Info : SWD DPIDR 0x2ba01477\nInfo : target device: Cortex-M4 found\n"
    check("jtag: chain detected (Cortex-M4)", gbx._jtag_chain_detected(chain) is True)
    check("jtag: no chain on empty", gbx._jtag_chain_detected("Error: no device found") is False)
    open_dap = ("Info : AP #0 (IDR 0x24770011)\nAP #0: MEM-AP\n"
                "ROM table: ...\nInfo : cortex_m: target halted due to debug-request\n")
    check("jtag: debug access OPEN (MEM-AP + halted)", gbx._jtag_debug_access_open(open_dap) is True)
    locked = ("Info : SWD DPIDR 0x2ba01477\nError: JTAG-DP STICKY ERROR\n"
              "Warn : read-out protection is enabled, access denied\n")
    check("jtag: debug access LOCKED (RDP/sticky)", gbx._jtag_debug_access_open(locked) is False)
    check("jtag: debug access empty -> False", gbx._jtag_debug_access_open("") is False)
    # --- Raspberry Pi GPIO JTAG fallback (pure cfg builder + gating) ---
    c5 = gbx._rpi_openocd_gpio_cfg(5, transport="jtag")
    check("rpi5 cfg: linuxgpiod driver", "adapter driver linuxgpiod" in c5)
    check("rpi5 cfg: chip + tck pin", "adapter gpio tck -chip 4 11" in c5)
    check("rpi5 cfg: jtag transport", "transport select jtag" in c5)
    c4 = gbx._rpi_openocd_gpio_cfg(4, transport="jtag")
    check("rpi4 cfg: bcm2835gpio driver", "adapter driver bcm2835gpio" in c4)
    check("rpi4 cfg: peripheral_base", "0xFE000000" in c4)
    check("rpi4 cfg: tck pin (no -chip)", "adapter gpio tck 11" in c4)
    cs = gbx._rpi_openocd_gpio_cfg(5, transport="swd")
    check("rpi swd cfg: swclk + swd transport",
          "swclk" in cs and "transport select swd" in cs)
    # gating: off a Pi (CI/dev host) the fallback must NOT engage
    is_pi, gen, model = gbx._rpi_model()
    if not is_pi:
        elig, g2, m2, reason = gbx._rpi_jtag_fallback_eligible("/usr/bin/openocd")
        check("rpi gate: not eligible off-target", elig is False and "Raspberry Pi" in reason)
    # no openocd -> never eligible, even hypothetically
    el2 = gbx._rpi_jtag_fallback_eligible("")[0]
    check("rpi gate: no openocd -> not eligible", el2 is False)

def cycle4_usb_mitm():
    print("\n== Cycle 4: USB MITM usbproxy summarizer ==")
    log = ("USBProxy started\n"
           "device descriptor: idVendor=0x1050 idProduct=0x0407 bDeviceClass=0x00\n"
           "control SETUP IN GET_DESCRIPTOR\n"
           "bulk OUT host-> device 64 bytes\n"
           "bulk IN device-> host 64 bytes\n"
           "interrupt IN device-> host 8 bytes\n")
    s = gbx._usb_mitm_summarize(log)
    check("usbmitm: device descriptor seen", s["has_device_descriptor"] is True)
    check("usbmitm: vendor parsed", s["vendor"] == "1050")
    check("usbmitm: product parsed", s["product"] == "0407")
    check("usbmitm: transfers counted (>0)", s["transfers"] > 0)
    check("usbmitm: proxied True", s["proxied"] is True)
    check("usbmitm: empty log not proxied", gbx._usb_mitm_summarize("")["proxied"] is False)

def cycle5_firmware():
    print("\n== Cycle 5: firmware rootfs secret sweep ==")
    entries = [
        ("extracted_fw/squashfs-root/etc/shadow",
         "root:$6$abcd$Xyz1234567890hashvalue/here:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n"),
        ("extracted_fw/squashfs-root/etc/dropbear/dropbear_rsa_host_key",
         "-----BEGIN RSA PRIVATE KEY-----\nMIIExyz...\n-----END RSA PRIVATE KEY-----\n"),
        ("extracted_fw/squashfs-root/etc/config.conf",
         "wifi_ssid=Guest\nadmin_password=Sup3rSecret!\n"),
        ("extracted_fw/squashfs-root/root/.ssh/authorized_keys",
         "ssh-rsa AAAAB3Nz... vendor@build\n"),
        ("extracted_fw/squashfs-root/etc/benign.conf", "color=blue\ntimeout=30\n"),
    ]
    res = gbx._fw_rootfs_findings(entries)
    kinds = {r["kind"] for r in res}
    check("fw: shadow password-hash found", "password-hash" in kinds)
    check("fw: PEM private-key found", "private-key" in kinds)
    check("fw: hardcoded-cred found", "hardcoded-cred" in kinds)
    check("fw: authorized_keys found", "authorized-keys" in kinds)
    check("fw: locked daemon acct NOT flagged",
          not any("daemon" in r["detail"] for r in res if r["kind"] == "password-hash"))
    check("fw: benign file yields nothing", not any("benign.conf" in r["path"] for r in res))
    check("fw: empty entries -> []", gbx._fw_rootfs_findings([]) == [])

def cycle6_poct_tcp():
    print("\n== Cycle 6: POCT/ASTM-over-TCP detection (reuses _astm_classify) ==")
    # Analyzer broadcast over TCP: ENQ handshake then STX-framed P (patient) and
    # R (result) ASTM records — exactly what PoctTcpModule reads off the socket.
    frame = (b"\x05"                                   # ENQ establishment
             b"\x021H|\\^&|||analyzer\r\x03"            # H header frame
             b"\x022P|1||PID42||Doe^Jane\r\x03"         # P patient record (after STX+seq)
             b"\x023R|1|^^^Glucose|126|mg/dL\r\x03"     # R result record
             b"\x04")                                   # EOT
    cls = gbx._astm_classify(frame)
    # Broadcast mode (ENQ + EOT, no ACK) has no full handshake; detection rides on frames.
    check("poct: no false handshake without ACK", cls["has_handshake"] is False)
    check("poct: STX..ETX frames detected (module gate)", cls["has_frames"] is True)
    check("poct: patient (P) record detected", cls["has_patient"] is True)
    check("poct: result (R) record detected", cls["has_result"] is True)
    check("poct: looks_astm True", cls["looks_astm"] is True)
    check("poct: plain HTTP not misclassified as ASTM",
          gbx._astm_classify(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")["looks_astm"] is False)

def cycle7_nac():
    print("\n== Cycle 7: NAC / 802.1X EAPOL summary ==")
    dot1x = ("12:00:01.100000 00:11:22:33:44:55 > 01:80:c2:00:00:03, "
             "ethertype 802.1X (0x888e), length 60: EAPOL request, id\n"
             "12:00:03.200000 ... EAP, type Identity\n"
             "2 packets captured\n")
    s = gbx._eapol_summary(dot1x)
    check("nac: eapol_seen True", s["eapol_seen"] is True)
    check("nac: request_identity True", s["request_identity_seen"] is True)
    check("nac: frame count parsed", s["frame_count"] == 2)
    quiet = "0 packets captured\n"
    q = gbx._eapol_summary(quiet)
    check("nac: no eapol when quiet", q["eapol_seen"] is False)
    check("nac: no request-identity when quiet", q["request_identity_seen"] is False)
    check("nac: empty -> no eapol", gbx._eapol_summary("")["eapol_seen"] is False)

def cycle8_sdc():
    print("\n== Cycle 8: IEEE 11073 SDC WS-Discovery ProbeMatch parser ==")
    sdc_xml = (
        '<s:Envelope xmlns:s="..." xmlns:d="...discovery"><s:Body>'
        '<d:ProbeMatches><d:ProbeMatch>'
        '<d:Types>dpws:Device sdc:MedicalDevice</d:Types>'
        '<d:XAddrs>https://10.0.0.50:443/sdc http://10.0.0.50:8080/x</d:XAddrs>'
        '</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>')
    r = gbx._sdc_parse_probematch(sdc_xml)
    check("sdc: one ProbeMatch parsed", len(r) == 1)
    check("sdc: is_sdc True (MedicalDevice)", r[0]["is_sdc"] is True)
    check("sdc: xaddrs extracted (2 http urls)", len(r[0]["xaddrs"]) == 2)
    check("sdc: https xaddr present", any(u.startswith("https") for u in r[0]["xaddrs"]))
    printer_xml = (
        '<d:ProbeMatches><d:ProbeMatch><d:Types>wprt:PrintDeviceType</d:Types>'
        '<d:XAddrs>http://10.0.0.9:80/print</d:XAddrs></d:ProbeMatch></d:ProbeMatches>')
    p = gbx._sdc_parse_probematch(printer_xml)
    check("sdc: non-medical DPWS not flagged SDC", p and p[0]["is_sdc"] is False)
    check("sdc: empty xml -> []", gbx._sdc_parse_probematch("") == [])

def cycle9_os_enum():
    print("\n== Cycle 9: OS local-enumeration parser (_os_enum_findings) ==")
    sample = (
        "### UNAME\n"
        "Linux dev 3.10.0-1160.el7.x86_64 #1 SMP x86_64 GNU/Linux\n"
        "### ID\n"
        "uid=1000(svc) gid=1000(svc) groups=1000(svc)\n"
        "### SUDO\n"
        "User svc may run the following commands:\n"
        "    (ALL) NOPASSWD: /usr/bin/vim\n"
        "### SUID\n"
        "/usr/bin/vim\n"
        "/usr/bin/sudo\n"
        "/usr/bin/find\n"
        "### WORLDWRITE\n"
        "/etc/cron.d/backup\n"
        "### CREDS\n"
        "/etc/app/config.ini:db_password=SuperSecret123\n")
    r = gbx._os_enum_findings(sample)
    check("osenum: NOPASSWD sudo flagged", any("NOPASSWD" in f["title"] for f in r))
    check("osenum: SUID vim flagged (GTFOBins)", any("vim" in f["title"] for f in r))
    check("osenum: SUID find flagged (GTFOBins)", any("find" in f["title"] for f in r))
    check("osenum: sudo binary NOT flagged as GTFOBins SUID",
          not any(f["title"].endswith("— sudo") for f in r))
    check("osenum: world-writable /etc flagged", any("World-Writable" in f["title"] for f in r))
    check("osenum: cleartext secret flagged", any("Cleartext Secret" in f["title"] for f in r))
    check("osenum: EOL kernel 3.x flagged", any("End-of-Life Linux Kernel" in f["title"] for f in r))
    check("osenum: NO SHELL -> []", gbx._os_enum_findings("NO SHELL") == [])
    check("osenum: empty -> []", gbx._os_enum_findings("") == [])
    clean = ("### UNAME\nLinux x 6.6.0 #1 x86_64\n### SUDO\n(nothing)\n"
             "### SUID\n/usr/bin/passwd\n/usr/bin/su\n### WORLDWRITE\n### CREDS\n")
    check("osenum: clean host -> no findings", gbx._os_enum_findings(clean) == [])

def cycle10_openvas_parse():
    print("\n== Cycle 10: OpenVAS/GVM report parser (_openvas_parse_results) ==")
    sample = """<get_reports_response>
      <report><results>
        <result>
          <name>OpenSSL CCS Injection</name>
          <host>10.0.0.5<hostname>dev</hostname></host>
          <port>443/tcp</port>
          <threat>High</threat>
          <severity>7.4</severity>
          <qod><value>80</value><type>remote_banner</type></qod>
          <description>Host is vulnerable to CVE-2014-0224.</description>
          <nvt oid="1.3.6.1.4.1.25623.1.0.105042">
            <name>OpenSSL CCS Injection</name>
            <cvss_base>7.4</cvss_base>
            <tags>cvss_base_vector=AV:N/AC:M/Au:N/C:P/I:P/A:N|summary=CCS injection|solution=Upgrade OpenSSL.</tags>
            <refs><ref type="cve" id="CVE-2014-0224"/><ref type="url" id="http://x"/></refs>
          </nvt>
        </result>
        <result>
          <name>Low-QoD guess</name><host>10.0.0.6</host><port>80/tcp</port>
          <threat>Medium</threat><severity>5.0</severity>
          <qod><value>30</value></qod>
          <nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>x</name></nvt>
        </result>
        <result>
          <name>Just a log line</name><host>10.0.0.5</host><port>general/tcp</port>
          <threat>Log</threat><severity>0.0</severity><qod><value>98</value></qod>
          <nvt oid="1.3.6.1.4.1.25623.1.0.2"><name>x</name></nvt>
        </result>
        <result>
          <name>Informational note</name><host>10.0.0.7</host><port>22/tcp</port>
          <threat>Alarm</threat><severity>0.0</severity><qod><value>99</value></qod>
          <nvt oid="1.3.6.1.4.1.25623.1.0.3"><name>x</name></nvt>
        </result>
      </results></report>
    </get_reports_response>"""
    r = gbx._openvas_parse_results(sample)
    titles = [f["title"] for f in r]
    check("openvas: exactly 1 finding survives filters", len(r) == 1)
    check("openvas: CCS Injection kept", "OpenSSL CCS Injection" in titles)
    check("openvas: low-QoD (<70) dropped", "Low-QoD guess" not in titles)
    check("openvas: Log threat dropped", "Just a log line" not in titles)
    check("openvas: Informational (sev 0) dropped", "Informational note" not in titles)
    if r:
        f = r[0]
        check("openvas: severity 7.4 -> High", f["risk"] == "High")
        check("openvas: host parsed (children stripped)", f["host"] == "10.0.0.5")
        check("openvas: port number parsed", f["port"] == "443")
        check("openvas: CVE extracted from refs", f["cves"] == ["CVE-2014-0224"])
        check("openvas: solution from nvt tags", "Upgrade OpenSSL" in f["solution"])
        check("openvas: CVSS vector from tags", f["cvss_vector"].startswith("AV:N"))
        check("openvas: QoD captured", f["qod"] == 80)
        check("openvas: NVT oid captured", f["oid"].endswith("105042"))
    check("openvas: malformed XML -> []", gbx._openvas_parse_results("<not") == [])
    check("openvas: empty -> []", gbx._openvas_parse_results("") == [])

def cycle11_identification():
    print("\n== Cycle 11: interface identification parsers ==")
    # --- _jtag_parse_scan_chain ---
    sc = (
        "    TapName             Enabled  IdCode     Expected   IrLen\n"
        " 0 stm32f4x.cpu           Y     0x4ba00477 0x4ba00477     4\n"
        " 1 stm32f4x.bs            Y     0x06413041 0x06413041     5\n"
        "Info : JTAG tap: stm32f4x.cpu tap/device found: 0x4ba00477\n")
    j = gbx._jtag_parse_scan_chain(sc)
    check("jtag: 2 taps decoded", j["tap_count"] == 2)
    check("jtag: ARM manufacturer decoded", any(t["manufacturer"] == "ARM Ltd" for t in j["taps"]))
    check("jtag: STMicro manufacturer decoded", any(t["manufacturer"] == "STMicroelectronics" for t in j["taps"]))
    check("jtag: cpu tap name captured", any(t["name"] == "stm32f4x.cpu" for t in j["taps"]))
    check("jtag: version nibble parsed", gbx._jtag_decode_idcode(0x4ba00477)["version"] == 0x4)
    check("jtag: invalid LSB=0 rejected", gbx._jtag_parse_scan_chain("0x4ba00476")["tap_count"] == 0)
    check("jtag: all-ones rejected", gbx._jtag_parse_scan_chain("0xffffffff")["tap_count"] == 0)
    check("jtag: empty -> 0 taps", gbx._jtag_parse_scan_chain("")["tap_count"] == 0)
    # --- _usb_classify ---
    u1 = gbx._usb_classify("Bus 001 Device 004: ID 0403:6001 Future Technology Devices FT232",
                           ["/dev/ttyUSB0"])
    check("usb: FTDI bridge -> serial", u1["serial"] is True)
    check("usb: tty node in evidence", "ttyUSB0" in u1["serial_evidence"])
    u2 = gbx._usb_classify("Bus 001 Device 005: ID abcd:1234 Acme Mass Storage", [])
    check("usb: mass storage role", "USB Mass Storage" in u2["roles"])
    check("usb: mass storage not serial", u2["serial"] is False)
    u3 = gbx._usb_classify("", [])
    check("usb: empty -> no roles", u3["roles"] == [])
    # --- _rj45_link_state ---
    check("rj45: carrier=1 -> ethernet", gbx._rj45_link_state("1\n", "", "") == "ethernet-link-up")
    check("rj45: ethtool link yes -> ethernet", gbx._rj45_link_state("", "Link detected: yes", "") == "ethernet-link-up")
    check("rj45: carrier=0 -> no-carrier", gbx._rj45_link_state("0\n", "", "down") == "no-carrier")
    check("rj45: unknown when silent", gbx._rj45_link_state("", "", "") == "unknown")


def cycle12_i2c_sd():
    print("\n== Cycle 12: I2C + SD/MicroSD parsers ==")
    # --- _i2c_classify_addr ---
    check("i2c: 0x50 -> config EEPROM", gbx._i2c_classify_addr(0x50)[0].startswith("Config"))
    check("i2c: 0x68 -> RTC/IMU", gbx._i2c_classify_addr(0x68)[0] == "RTC / IMU")
    check("i2c: unknown addr labelled", gbx._i2c_classify_addr(0x0a)[0] == "Unidentified device")
    # --- _i2c_parse_detect (grid incl. UU driver-bound + hex cells) ---
    grid = (
        "     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f\n"
        "00:                         -- -- -- -- -- -- -- --\n"
        "10: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n"
        "20: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n"
        "30: -- -- -- -- -- -- -- -- -- -- -- -- UU -- -- --\n"
        "40: -- -- -- -- -- -- -- -- 48 -- -- -- -- -- -- --\n"
        "50: 50 -- -- -- -- -- -- 57 -- -- -- -- -- -- -- --\n"
        "60: -- -- -- -- -- -- -- -- 68 -- -- -- -- -- -- --\n"
        "70: -- -- -- -- -- -- -- --\n")
    addrs = gbx._i2c_parse_detect(grid)
    check("i2c: hex cells parsed (0x48/0x50/0x57/0x68)",
          all(a in addrs for a in (0x48, 0x50, 0x57, 0x68)))
    check("i2c: UU (driver-bound) parsed as 0x3c", 0x3c in addrs)
    check("i2c: reserved 0x00-0x02 excluded", 0x00 not in addrs and 0x02 not in addrs)
    check("i2c: empty grid -> no addrs", gbx._i2c_parse_detect("") == [])
    # --- _i2c_parse_buslist (tab-separated) ---
    bl = ("i2c-0\ti2c\tSynopsys DesignWare I2C adapter\tI2C adapter\n"
          "i2c-1\ti2c\ti2c-tiny-usb at bus 1\tI2C adapter")
    buses = gbx._i2c_parse_buslist(bl)
    check("i2c: buslist bus numbers", [b["bus"] for b in buses] == [0, 1])
    check("i2c: buslist name is 3rd field only",
          buses[1]["name"] == "i2c-tiny-usb at bus 1")
    # --- _sd_decode_cid ---
    check("sd: short CID rejected", gbx._sd_decode_cid("0353445355") == {})
    d = gbx._sd_decode_cid("035344535533324780a1b2c3d400e801")
    check("sd: CID manufacturer SanDisk", d.get("manufacturer") == "SanDisk")
    check("sd: CID product SU32G", d.get("product") == "SU32G")
    check("sd: CID serial decoded", d.get("serial") == "a1b2c3d4")
    # --- _sd_classify ---
    check("sd: SD is removable", gbx._sd_classify({"type": "SD"})["removable"] is True)
    check("sd: eMMC not removable",
          gbx._sd_classify({"type": "MMC", "removable": "0"})["removable"] is False)
    check("sd: SDIO is non-storage", gbx._sd_classify({"type": "SDIO"})["storage"] is False)
    # --- _sd_triage_listing ---
    tr = gbx._sd_triage_listing([
        "p1:boot/firmware.bin", "p1:etc/shadow",
        "p1:records/patient_vitals.dcm", "p1:readme.txt"])
    check("sd triage: firmware flagged", "firmware image" in tr)
    check("sd triage: credential flagged", "credential / config" in tr)
    check("sd triage: PHI flagged", "patient / PHI indicator" in tr)
    check("sd triage: benign file not flagged", "readme.txt" not in str(tr))


def cycle13_tool_selection():
    """Guided + auto tool selection: pure decision logic, data file integrity,
    and reconciliation of DETECTED_TOOL_CFG / tool_variants signatures / RF rosters."""
    print("\n== Cycle 13: tool-variant selection (guided + auto) ==")
    d = gbx._tool_decision
    check("decision: none attached, no desc -> none", d([], None) == ("none", None))
    check("decision: one attached -> auto", d(["jlink"], None) == ("auto", "jlink"))
    check("decision: several attached -> prompt",
          d(["jlink", "stlink"], None)[0] == "prompt" and
          set(d(["jlink", "stlink"], None)[1]) == {"jlink", "stlink"})
    check("decision: desc pins when <=1 attached", d([], "stlink") == ("desc", "stlink"))
    check("decision: desc ignored when several attached (operator chooses)",
          d(["jlink", "ft2232"], "jlink")[0] == "prompt")

    # data file loaded at import
    check("tool_variants data loaded", len(gbx.TOOL_VARIANTS) > 100)
    check("by_interface index loaded", len(gbx.TOOL_VARIANTS_BY_INTERFACE) > 20)

    # every signature used anywhere is a real HW_SIGNATURES key (catch typos)
    sigs = {v.get("signature") for vs in gbx.TOOL_VARIANTS.values() for v in vs
            if v.get("signature")}
    bad = [s for s in sigs if s not in gbx.HW_SIGNATURES]
    check("all tool_variant signatures are valid HW_SIGNATURES keys", not bad)

    # every DETECTED_TOOL_CFG signature is valid, and reconciles to a tool_variant
    cfg_keys = {k for kind in gbx.DETECTED_TOOL_CFG.values() for k in kind}
    check("DETECTED_TOOL_CFG keys all valid",
          all(k in gbx.HW_SIGNATURES for k in cfg_keys))
    check("DETECTED_TOOL_CFG jtag keys each have a tool_variant",
          all(k in sigs for k in gbx.DETECTED_TOOL_CFG["jtag"]))

    # the JTAG targeting path resolves: TC-060 carries jlink/stlink/ft2232/buspirate
    jtag_sigs = {v.get("signature") for v in gbx.TOOL_VARIANTS.get("TC-060", [])}
    check("TC-060 has jlink+stlink variants",
          {"jlink", "stlink"}.issubset(jtag_sigs))

    # RF-roster reconciliation (step 3): the _*_HARDWARE rosters are the RICHER
    # hardware list; HW_SIGNATURES is the auto-detect subset. We do NOT require every
    # roster id to have a signature (many tools are prompt-only by design). We DO
    # require the reverse to be sound and report the auto-detect coverage gap.
    sig_ids = {(v.lower(), p.lower())
               for s in gbx.HW_SIGNATURES.values() for (v, p) in s.get("ids", [])}
    roster_ids = covered = 0
    no_sig = []
    for roster in ("_BT_HARDWARE", "_WIFI_HARDWARE", "_SUBGHZ_HARDWARE",
                   "_ZWAVE_HARDWARE", "_LORA_HARDWARE", "_UWB_HARDWARE"):
        for h in getattr(gbx, roster, []):
            ids = h.get("usb_ids") or []
            if not ids:
                continue
            roster_ids += 1
            if any((str(v).lower(), str(p).lower()) in sig_ids for (v, p) in ids):
                covered += 1
            else:
                no_sig.append(f"{roster}:{h.get('label','?')[:22]}")
    # sanity: the rosters are non-empty and SOME are auto-detectable
    check("RF rosters present and partly auto-detectable",
          roster_ids > 0 and covered > 0)
    print(f"    auto-detect coverage: {covered}/{roster_ids} RF-roster tools have a "
          f"HW_SIGNATURES entry; {len(no_sig)} are prompt-only (expected).")


if __name__ == "__main__":
    cycle0_predicates()
    cycle0_fhir_live()
    cycle0_hl7_live()
    cycle0_dicom_mock()
    cycle1_can_enum()
    cycle2_bt_inquiry()
    cycle3_jtag()
    cycle4_usb_mitm()
    cycle5_firmware()
    cycle6_poct_tcp()
    cycle7_nac()
    cycle8_sdc()
    cycle9_os_enum()
    cycle10_openvas_parse()
    cycle11_identification()
    cycle12_i2c_sd()
    cycle13_tool_selection()
    print(f"\n==== SMOKE RESULT: {len(PASS)} passed, {len(FAIL)} failed ====")
    if FAIL:
        print("FAILURES:", FAIL); sys.exit(1)
