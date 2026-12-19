#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""acth — activation helper for legacy iDevices.

Implements section 3 of ~/Downloads/ios-kit/activation-deep-dive.md:

  probe          read-only triage of an attached device into one of five verdicts
  activate       the online activation flow (lockdown + mobileactivationd + albert.apple.com)
  capture        archive an activation record + baseband ticket, with local verification
  replay         structural analysis of a record; refuses when the nonce check will kill it
  watch-restore  post-restore enumeration watcher -> activate -> verdict
  stitch         build the activation-records tar consumed by a forked idevicerestore
  selftest       offline tests over the fixtures in tests/fixtures/
  explain        long-form text for a verdict code

Design rules (from the doc, not negotiable):

  * Every activation-state claim is read live over lockdown. Nothing is assumed.
  * Read-only by default; writes require --commit.
  * No forging of records or tickets, no TLS-pinning tricks, no hosts-file edits.
  * The device-side outcome (ActivationState + BrickState + BasebandStatus) is what
    decides the verdict, never the host's "success".

Backends:
  builtin   pure-stdlib lockdown client (usbmuxd + TLS + property-list service). No
            external binary needed. Used for probe and activate.
  pm3       pymobiledevice3, if importable, for probe/activate.
  libimd    ideviceinfo(1) subprocess, read-only fallback for probe.

Exit codes: 0 activated | 10 activatable | 11 baseband-rejected | 12 iCloud-locked
            13 nonce/SEP wall | 14 no device | 20 error
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import plistlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.0.0"

HOME = Path.home()
ACT_DIR = Path(os.environ.get("ACTH_HOME", HOME / "Downloads/ios-kit/acth"))
RECORDS_DIR = ACT_DIR / "records"
STATE_DIR = ACT_DIR / "state"
FIXTURES = ACT_DIR / "tests/fixtures"
PAIR_DIRS = [
    Path("/var/lib/lockdown"),
    HOME / ".config/libimobiledevice",
    ACT_DIR / "pairrecords",
    HOME / "ios-rescue/blobs/pairing-records",
]

ALBERT_ACTIVATION = "https://albert.apple.com/deviceservices/deviceActivation"
ALBERT_HANDSHAKE = "https://albert.apple.com/deviceservices/drmHandshake"
UA_TEMPLATE = "iOS Device Activator (MobileActivation-{ver})"

MAD_SERVICE = "com.apple.mobileactivationd"
LOCKDOWN_PORT = 62078
USB_AAPL_NORMAL = 0x12A0
USB_AAPL_RECOVERY = 0x1281
USB_AAPL_DFU = 0x1227

# Facts we care about; all read from the device, never guessed.
FACT_KEYS = [
    "ProductType", "ProductVersion", "BuildVersion", "DeviceClass",
    "ActivationState", "ActivationStateAcknowledged", "BrickState",
    "BasebandStatus", "BasebandActivationTicketVersion", "BasebandChipID",
    "BasebandMasterKeyHash", "BasebandSerialNumber", "SIMStatus",
    "InternationalMobileEquipmentIdentity", "MobileEquipmentIdentifier",
    "IntegratedCircuitCardIdentity", "InternationalMobileSubscriberIdentity",
    "SerialNumber", "UniqueDeviceID", "UniqueChipID", "ModelNumber",
    "RegionCode", "RegionInfo", "ShouldHactivate", "HasBaseband",
    "PasswordProtected", "FMiPAccountExists", "TelephonyCapability",
    "WiFiAddress",
]

EXIT = {
    "ACTIVE": 0,
    "ACTIVATABLE": 10,
    "WIFI_ONLY": 10,
    "BB_REJECT_9900": 11,
    "ICLOUD_LOCKED": 12,
    "NONCE_SEP_WALL": 13,
    "NO_DEVICE": 14,
    "UNREADABLE": 20,
    "ERROR": 20,
}


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------

def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def eprint(*a, **kw) -> None:
    kw.setdefault("file", sys.stderr)
    print(*a, **kw)


def run(cmd, timeout=60, env=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as exc:  # noqa: BLE001 - surface the reason, never raise
        return 1, f"{type(exc).__name__}: {exc}"


def libimd_env() -> dict:
    env = dict(os.environ)
    lib = str(HOME / ".local/lib")
    env["LD_LIBRARY_PATH"] = lib + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    return env


def audit(event: str, **fields) -> None:
    """Append one JSON object to the audit log. Never fails the run."""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(STATE_DIR, 0o700)
        rec = {"ts": now(), "tool": "acth", "version": __version__, "event": event}
        rec.update(fields)
        with open(STATE_DIR / "acth.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        os.chmod(STATE_DIR / "acth.jsonl", 0o600)
    except Exception:  # noqa: BLE001 - logging must never break the tool
        pass


def plist_bytes(obj) -> bytes:
    return plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=False)


def as_bytes(v) -> bytes:
    if isinstance(v, bytes):
        return v
    if isinstance(v, bytearray):
        return bytes(v)
    if isinstance(v, str):
        return v.encode()
    return b""


def pem_or_der(data: bytes, label=b"CERTIFICATE") -> bytes:
    """Return DER bytes given PEM or DER input."""
    if data.lstrip().startswith(b"-----BEGIN"):
        body = b"".join(
            line for line in data.splitlines() if not line.startswith(b"-----")
        )
        import base64
        return base64.b64decode(body)
    return data


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# OpenStep / NeXTSTEP plist parser (AccountToken is in this format on iOS <= 10)
# ---------------------------------------------------------------------------

class OpenStepParser:
    """Parse `{ key = value; ... }` plists (the format AccountToken uses)."""

    _ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "0": "\0"}

    def __init__(self, text: str):
        self.s = text
        self.i = 0

    def parse(self):
        self._ws()
        val = self._value()
        self._ws()
        return val

    def _ws(self) -> None:
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif self.s.startswith("//", self.i):
                j = self.s.find("\n", self.i)
                self.i = len(self.s) if j < 0 else j + 1
            elif self.s.startswith("/*", self.i):
                j = self.s.find("*/", self.i)
                self.i = len(self.s) if j < 0 else j + 2
            else:
                return

    def _value(self):
        self._ws()
        if self.i >= len(self.s):
            raise ValueError("unexpected end of OpenStep plist")
        c = self.s[self.i]
        if c == "{":
            return self._dict()
        if c == "(":
            return self._array()
        if c == '"':
            return self._quoted()
        if c == "<":
            j = self.s.find(">", self.i)
            if j < 0:
                raise ValueError("unterminated data")
            hexs = re.sub(r"\s+", "", self.s[self.i + 1:j])
            self.i = j + 1
            return bytes.fromhex(hexs) if hexs else b""
        return self._bare()

    def _dict(self):
        self.i += 1  # {
        out = {}
        while True:
            self._ws()
            if self.i >= len(self.s):
                raise ValueError("unterminated dict")
            if self.s[self.i] == "}":
                self.i += 1
                return out
            key = self._quoted() if self.s[self.i] == '"' else self._bare()
            self._ws()
            if self.i >= len(self.s) or self.s[self.i] != "=":
                raise ValueError(f"expected '=' at {self.i}")
            self.i += 1
            val = self._value()
            self._ws()
            if self.i < len(self.s) and self.s[self.i] == ";":
                self.i += 1
            out[key] = val

    def _array(self):
        self.i += 1  # (
        out = []
        while True:
            self._ws()
            if self.i >= len(self.s):
                raise ValueError("unterminated array")
            if self.s[self.i] == ")":
                self.i += 1
                return out
            out.append(self._value())
            self._ws()
            if self.i < len(self.s) and self.s[self.i] == ",":
                self.i += 1

    def _quoted(self) -> str:
        if self.s[self.i] != '"':
            raise ValueError("expected quote")
        self.i += 1
        buf = []
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == "\\":
                nxt = self.s[self.i + 1] if self.i + 1 < len(self.s) else ""
                if nxt in ("U", "u"):
                    hexs = self.s[self.i + 2:self.i + 6]
                    try:
                        buf.append(chr(int(hexs, 16)))
                    except ValueError:
                        buf.append(nxt)
                    self.i += 6
                    continue
                buf.append(self._ESCAPES.get(nxt, nxt))
                self.i += 2
                continue
            if c == '"':
                self.i += 1
                return "".join(buf)
            buf.append(c)
            self.i += 1
        raise ValueError("unterminated string")

    def _bare(self) -> str:
        start = self.i
        while self.i < len(self.s) and self.s[self.i] not in " \t\r\n=;,(){}":
            self.i += 1
        return self.s[start:self.i]


def parse_account_token(raw: bytes):
    """AccountToken is OpenStep text on legacy devices, XML on newer ones."""
    text = raw.decode("utf-8", "replace").strip("\x00")
    if text.lstrip().startswith("<?xml") or text.lstrip().startswith("<plist"):
        return plistlib.loads(raw)
    if text.lstrip().startswith("bplist"):
        return plistlib.loads(raw)
    return OpenStepParser(text).parse()


# ---------------------------------------------------------------------------
# minimal DER + RSA PKCS#1 v1.5 (SHA-1) verification for AccountTokenSignature
# ---------------------------------------------------------------------------

def der_tlv(buf: bytes, off: int):
    if off >= len(buf):
        raise ValueError("DER: truncated")
    tag = buf[off]
    off += 1
    ln = buf[off]
    off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    end = off + ln
    if end > len(buf):
        raise ValueError("DER: length overruns buffer")
    return tag, buf[off:end], end


def der_children(seq: bytes):
    out, off = [], 0
    while off < len(seq):
        tag, val, off = der_tlv(seq, off)
        out.append((tag, val))
    return out


def cert_rsa_pubkey(der: bytes):
    """Return (n, e) from an X.509 certificate (RSA only)."""
    tag, cert, _ = der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a certificate")
    tag, tbs, _ = der_tlv(cert, 0)
    kids = der_children(tbs)
    idx = 1 if kids and kids[0][0] == 0xA0 else 0  # skip [0] version
    # serial, sigalg, issuer, validity, subject, spki
    spki = kids[idx + 5][1]
    alg, bits = der_children(spki)[0], der_children(spki)[1]
    if alg[1] and b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in alg[1]:
        raise ValueError("certificate key is not RSA")
    bitstr = bits[1]
    if bitstr and bitstr[0] == 0:
        bitstr = bitstr[1:]
    tag, rsakey, _ = der_tlv(bitstr, 0)
    parts = der_children(rsakey)
    n = int.from_bytes(parts[0][1], "big")
    e = int.from_bytes(parts[1][1], "big")
    return n, e


_SHA1_DIGESTINFO = bytes.fromhex("3021300906052b0e03021a05000414")


def rsa_verify_sha1(cert_der: bytes, message: bytes, signature: bytes) -> bool:
    n, e = cert_rsa_pubkey(cert_der)
    k = (n.bit_length() + 7) // 8
    if len(signature) > k:
        return False
    m = pow(int.from_bytes(signature, "big"), e, n)
    em = m.to_bytes(k, "big")
    if not em.startswith(b"\x00\x01"):
        return False
    body = em[2:]
    pad_end = body.find(b"\x00")
    if pad_end < 8 or set(body[:pad_end]) != {0xFF}:
        return False
    tail = body[pad_end + 1:]
    expected = _SHA1_DIGESTINFO + hashlib.sha1(message).digest()
    return tail == expected


# ---------------------------------------------------------------------------
# usbmuxd client (unix socket, plist protocol)
# ---------------------------------------------------------------------------

class MuxError(RuntimeError):
    pass


class Usbmux:
    """usbmuxd client.

    Two framings exist in the field:
      v2     16-byte header: <len(LE, includes header), version=1, type=8, tag> + plist
             (libusbmuxd >= 2.1 / the usbmuxd shipped by ios-pwn-kit on this box)
      legacy 4-byte big-endian length + plist (classic usbmuxd, libusbmuxd 2.0.x)
    v2 is tried first and we fall back on reset/parse failure.
    """

    SOCK_CANDIDATES = ["/var/run/usbmuxd"]

    def __init__(self, timeout: float = 10.0, framing: str = "v2"):
        self.timeout = timeout
        self.framing = framing
        self.path = None
        self.tcp = None
        for cand in self.SOCK_CANDIDATES:
            if os.path.exists(cand):
                self.path = cand
                break
        if self.path is None:
            self.tcp = ("127.0.0.1", 27015)

    def _sock(self) -> socket.socket:
        if self.path:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(self.path)
        else:
            s = socket.create_connection(self.tcp, timeout=self.timeout)
        return s

    def _send(self, sock: socket.socket, obj) -> None:
        payload = plist_bytes(obj)
        if self.framing == "v2":
            sock.sendall(struct.pack("<IIII", 16 + len(payload), 1, 8, 1) + payload)
        else:
            sock.sendall(struct.pack(">I", len(payload)) + payload)

    def _recv(self, sock: socket.socket):
        if self.framing == "v2":
            hdr = _recv_exact(sock, 16)
            ln, _ver, _typ, _tag = struct.unpack("<IIII", hdr)
            body = _recv_exact(sock, max(0, ln - 16))
        else:
            hdr = _recv_exact(sock, 4)
            (ln,) = struct.unpack(">I", hdr)
            body = _recv_exact(sock, ln)
        return plistlib.loads(body)

    def request(self, obj):
        s = self._sock()
        try:
            self._send(s, obj)
            return self._recv(s)
        finally:
            s.close()

    def _list_once(self):
        resp = self.request({
            "MessageType": "ListDevices",
            "ClientVersionString": f"acth-{__version__}",
            "ProgName": "acth",
            "kLibUSBMuxVersion": 3,
        })
        out = []
        for ent in resp.get("DeviceList", []) or []:
            props = ent.get("Properties", {}) or {}
            out.append({
                "DeviceID": props.get("DeviceID", ent.get("DeviceID")),
                "SerialNumber": props.get("SerialNumber", ""),
                "ConnectionType": props.get("ConnectionType", ""),
                "ProductID": props.get("ProductID"),
                "LocationID": props.get("LocationID"),
            })
        return out

    def list_devices(self):
        try:
            return self._list_once()
        except (MuxError, ConnectionResetError, BrokenPipeError, plistlib.InvalidFileException):
            if self.framing != "v2":
                raise
            self.framing = "legacy"
            return self._list_once()

    def connect(self, device_id: int, port: int) -> socket.socket:
        s = self._sock()
        self._send(s, {
            "MessageType": "Connect",
            "ClientVersionString": f"acth-{__version__}",
            "ProgName": "acth",
            "DeviceID": int(device_id),
            "PortNumber": socket.htons(port),
        })
        resp = self._recv(s)
        if resp.get("MessageType") != "Result" or resp.get("Number") != 0:
            s.close()
            raise MuxError(f"usbmuxd Connect failed: {resp}")
        s.settimeout(self.timeout)
        return s


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise MuxError("connection closed")
        buf += chunk
    return buf


# ---------------------------------------------------------------------------
# pair records
# ---------------------------------------------------------------------------

class PairRecord:
    def __init__(self, data: dict, path: Path):
        self.data = data
        self.path = path

    @classmethod
    def load(cls, udid: str):
        for d in PAIR_DIRS:
            p = d / f"{udid}.plist"
            if p.is_file():
                try:
                    return cls(plistlib.loads(p.read_bytes()), p)
                except Exception:  # noqa: BLE001 - try the next location
                    continue
        return None

    def get(self, key, default=None):
        return self.data.get(key, default)


def _write_temp_cert(rec: PairRecord) -> tuple[Path, Path, tempfile.TemporaryDirectory]:
    td = tempfile.TemporaryDirectory(prefix="acth-tls-")
    tmp = Path(td.name)
    os.chmod(tmp, 0o700)
    cert = tmp / "host.pem"
    key = tmp / "host.key"
    cert.write_bytes(_to_pem(rec.get("HostCertificate"), b"CERTIFICATE"))
    key.write_bytes(_to_pem(rec.get("HostPrivateKey"), b"PRIVATE KEY"))
    os.chmod(cert, 0o600)
    os.chmod(key, 0o600)
    return cert, key, td


def _to_pem(data: bytes, label: bytes) -> bytes:
    import base64
    if data.lstrip().startswith(b"-----BEGIN"):
        return data
    b64 = base64.b64encode(data).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return b"-----BEGIN " + label + b"-----\n" + "\n".join(lines).encode() + b"\n-----END " + label + b"-----\n"


# ---------------------------------------------------------------------------
# lockdown client
# ---------------------------------------------------------------------------

class LockdownError(RuntimeError):
    pass


class Lockdown:
    """Property-list service over a usbmuxd tunnel, with the session TLS upgrade."""

    def __init__(self, sock: socket.socket, label="acth", debug=False):
        self.sock = sock
        self.label = label
        self.debug = debug
        self.tls = False

    # --- framing ---
    def send(self, obj) -> None:
        data = plist_bytes(obj)
        if self.debug:
            eprint(f"[lockdown] -> {len(data)} bytes")
        self.sock.sendall(struct.pack(">I", len(data)) + data)

    def recv(self):
        hdr = _recv_exact(self.sock, 4)
        (ln,) = struct.unpack(">I", hdr)
        body = _recv_exact(self.sock, ln)
        if self.debug:
            eprint(f"[lockdown] <- {ln} bytes")
        return plistlib.loads(body)

    def request(self, obj):
        msg = {"Label": self.label}
        msg.update(obj)
        self.send(msg)
        resp = self.recv()
        if isinstance(resp, dict) and resp.get("Error"):
            raise LockdownError(f"{obj.get('Request')}: {resp['Error']}")
        return resp

    # --- lockdown verbs ---
    def query_type(self) -> str:
        return self.request({"Request": "QueryType"}).get("Type", "")

    def get_value(self, key=None):
        req = {"Request": "GetValue"}
        if key:
            req["Key"] = key
        resp = self.request(req)
        if key:
            if "Value" not in resp:
                raise LockdownError(f"no value for {key}")
            return resp["Value"]
        val = resp.get("Value", resp)
        return val if isinstance(val, dict) else {}

    def set_value(self, key, value) -> None:
        self.request({"Request": "SetValue", "Key": key, "Value": value})

    def start_session(self, pair: PairRecord) -> str:
        host_id = pair.get("HostID") or str(uuid.uuid4()).upper()
        buid = pair.get("SystemBUID") or str(uuid.uuid4()).upper()
        resp = self.request({"Request": "StartSession", "HostID": host_id, "SystemBUID": buid})
        sid = resp.get("SessionID")
        if not sid:
            raise LockdownError(f"StartSession failed: {resp}")
        if resp.get("EnableSessionSSL"):
            self.enable_tls(pair)
        return sid

    def enable_tls(self, pair: PairRecord) -> None:
        cert, key, td = _write_temp_cert(pair)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # device cert is not a hostname cert
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1  # iOS 9 negotiates TLS 1.0
        except Exception:  # noqa: BLE001
            pass
        try:
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass
        ctx.load_cert_chain(str(cert), str(key))
        self.sock = ctx.wrap_socket(self.sock, server_hostname=None)
        self.tls = True
        # authenticate the device against the pair record we already trust
        der = self.sock.getpeercert(binary_form=True)
        expected = pem_or_der(as_bytes(pair.get("DeviceCertificate")))
        if der and expected and sha256_hex(der) != sha256_hex(expected):
            raise LockdownError("device certificate does not match the pair record")
        td.cleanup()

    def start_service(self, name: str):
        resp = self.request({"Request": "StartService", "Service": name})
        port = resp.get("Port")
        if not port:
            raise LockdownError(f"StartService({name}) failed: {resp}")
        return int(port), bool(resp.get("EnableServiceSSL"))


class Service:
    """A lockdownd-started service (property-list framing, optional TLS)."""

    def __init__(self, sock: socket.socket, debug=False):
        self.sock = sock
        self.debug = debug

    def send(self, obj) -> None:
        data = plist_bytes(obj)
        if self.debug:
            eprint(f"[service] -> {len(data)} bytes")
        self.sock.sendall(struct.pack(">I", len(data)) + data)

    def recv(self):
        hdr = _recv_exact(self.sock, 4)
        (ln,) = struct.unpack(">I", hdr)
        body = _recv_exact(self.sock, ln)
        if self.debug:
            eprint(f"[service] <- {ln} bytes")
        return plistlib.loads(body)

    def request(self, obj):
        self.send(obj)
        return self.recv()

    def close(self):
        try:
            self.sock.close()
        except Exception:  # noqa: BLE001
            pass


class Device:
    """One attached device, via the builtin stack."""

    def __init__(self, udid=None, debug=False, timeout=10.0):
        self.debug = debug
        self.timeout = timeout
        self.mux = Usbmux(timeout)
        devs = self.mux.list_devices()
        if not devs:
            raise MuxError("no device attached (usbmuxd reports none)")
        self.entry = devs[0]
        if udid:
            for d in devs:
                if d.get("SerialNumber") == udid or d.get("SerialNumber", "").startswith(udid):
                    self.entry = d
                    break
            else:
                raise MuxError(f"device {udid} not attached")
        self.device_id = self.entry["DeviceID"]
        self._ld = None
        self.udid = self.entry.get("SerialNumber", "")

    # --- lockdown ---
    def lockdown(self) -> Lockdown:
        if self._ld is None:
            sock = self.mux.connect(self.device_id, LOCKDOWN_PORT)
            ld = Lockdown(sock, debug=self.debug)
            ld.query_type()
            self._ld = ld
        return self._ld

    def close(self) -> None:
        if self._ld is not None:
            try:
                self._ld.sock.close()
            except Exception:  # noqa: BLE001
                pass
            self._ld = None

    def rehandshake(self) -> Lockdown:
        """Drop the cached lockdown connection and start over.

        Needed after a device is unlocked/trusted mid-run: a connection opened
        before pairing keeps returning a partial value set (protected keys come
        back as GetProhibited) even though the device is now readable.
        """
        self.close()
        return self.lockdown()

    def pair(self) -> PairRecord:
        rec = PairRecord.load(self.udid)
        if rec is None:
            raise LockdownError(
                f"no pair record for {self.udid}; run `idevicepair -u {self.udid} pair` first"
            )
        return rec

    def ensure_session(self, ld: Lockdown | None = None) -> Lockdown:
        ld = ld or self.lockdown()
        if not getattr(ld, "_session_started", False):
            ld.start_session(self.pair())
            ld._session_started = True
        return ld

    def session(self) -> Lockdown:
        return self.ensure_session(self.lockdown())

    def facts(self) -> dict:
        """Read the device's values live.

        GetValue with no key does NOT fail on a device that is merely
        untrusted/unlocked: it returns a partial dictionary without the
        protected keys, so "it answered" is not "it is readable". A session
        (StartSession, with TLS) is what unlocks ActivationState/BrickState/
        BasebandStatus, so one is always established; if the protected keys are
        still missing we reconnect once and retry before concluding anything.
        """
        notes: list[str] = []
        out: dict = {}
        for attempt in (0, 1):
            ld = self.lockdown() if attempt == 0 else self.rehandshake()
            try:
                self.ensure_session(ld)
            except Exception as exc:  # noqa: BLE001 - no pair record / locked device
                notes.append(f"session: {type(exc).__name__}: {exc}")
            try:
                vals = ld.get_value()
            except Exception as exc:  # noqa: BLE001
                vals = {}
                notes.append(f"GetValue: {type(exc).__name__}: {exc}")
            out = {k: vals.get(k) for k in FACT_KEYS if k in vals}
            for k in FACT_KEYS:  # fill gaps, including keys present-but-null
                if out.get(k) is None:
                    try:
                        v = ld.get_value(k)
                    except Exception:  # noqa: BLE001 - protected key, try the next
                        continue
                    if v is not None:
                        out[k] = v
            if out.get("ActivationState"):
                break
            if self.debug and attempt == 0:
                eprint("[facts] protected keys missing after session; re-handshaking")
        self.udid = out.get("UniqueDeviceID") or self.udid
        if not out.get("ActivationState"):
            out["_state_error"] = (
                notes[-1] if notes
                else "GetProhibited: passcode set / host not trusted "
                     "(unlock the device, tap Trust, or run `idevicepair pair`)")
        return out

    def activation_service(self) -> Service:
        ld = self.session()
        port, need_ssl = ld.start_service(MAD_SERVICE)
        sock = self.mux.connect(self.device_id, port)
        if need_ssl:
            # service connections reuse the same host certificate
            cert, key, td = _write_temp_cert(self.pair())
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            except Exception:  # noqa: BLE001
                pass
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.load_cert_chain(str(cert), str(key))
            sock = ctx.wrap_socket(sock, server_hostname=None)
            td.cleanup()
        return Service(sock, debug=self.debug)


# ---------------------------------------------------------------------------
# facts backends
# ---------------------------------------------------------------------------

def facts_libimd() -> dict:
    """Read-only fallback: `ideviceinfo -s`, then per-key for anything missing.

    `-s` happily returns a partial set (no ActivationState) on a device that is
    merely locked or newly trusted, so gaps are re-read one key at a time before
    the backend is allowed to give up.
    """
    rc, out = run(["ideviceinfo", "-s"], timeout=30, env=libimd_env())
    if rc != 0:
        rc2, out2 = run(["ideviceinfo"], timeout=30, env=libimd_env())
        if rc2 != 0:
            raise RuntimeError(f"ideviceinfo failed: {out.strip() or out2.strip()}")
        out = out2
    facts = {}
    for line in out.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            facts[k.strip()] = v.strip()
    if not facts:
        raise RuntimeError("ideviceinfo returned no values")
    for k in FACT_KEYS:
        if facts.get(k):
            continue
        rc, val = run(["ideviceinfo", "-k", k], timeout=15, env=libimd_env())
        if rc == 0 and val.strip() and not val.startswith("ERROR:"):
            facts[k] = val.strip().splitlines()[-1]
    if not facts.get("ActivationState"):
        raise RuntimeError("ActivationState not readable (passcode set / host not trusted)")
    return {k: facts.get(k) for k in FACT_KEYS if k in facts}


def facts_builtin(debug=False, udid=None) -> tuple[dict, Device]:
    dev = Device(udid=udid, debug=debug)
    return dev.facts(), dev


def facts_pm3():
    """Facts via pymobiledevice3 (sync in old releases, async since 11.x)."""
    import asyncio  # noqa: PLC0415
    import inspect  # noqa: PLC0415

    from pymobiledevice3.lockdown import create_using_usbmux  # noqa: PLC0415

    async def _read():
        client = create_using_usbmux()
        if inspect.isawaitable(client):
            client = await client
        try:
            return dict(getattr(client, "all_values", {}) or {})
        finally:
            close = getattr(client, "close", None)
            if close:
                res = close()
                if inspect.isawaitable(res):
                    await res

    vals = asyncio.run(_read())
    if not vals.get("ActivationState"):
        raise RuntimeError("pymobiledevice3 returned no ActivationState (locked/untrusted?)")
    return {k: vals.get(k) for k in FACT_KEYS if k in vals}


def collect_facts(backend="auto", debug=False, udid=None):
    """Return (facts, device_or_None, backend_used). Never invents values."""
    order = ["builtin", "libimd"] if backend == "auto" else [backend]
    errors = []
    for name in order:
        try:
            if name == "builtin":
                f, dev = facts_builtin(debug=debug, udid=udid)
                return f, dev, name
            if name == "libimd":
                return facts_libimd(), None, name
            if name == "pm3":
                return facts_pm3(), None, name
        except MuxError as exc:
            # both backends go through usbmuxd; "no device" is conclusive
            if "no device" in str(exc).lower():
                raise RuntimeError(str(exc)) from exc
            errors.append(f"{name}: {exc}")
            if debug:
                eprint(f"[facts] {name}: {exc}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            if debug:
                eprint(f"[facts] {name}: {type(exc).__name__}: {exc}")
    raise RuntimeError("; ".join(errors) or "no facts backend available")


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------

def _s(facts, key) -> str:
    v = facts.get(key)
    if isinstance(v, bytes):
        return v.hex()
    return "" if v is None else str(v)


def _truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    return str(v).strip().lower() in ("true", "1", "yes")


def is_9900_imei(facts) -> bool:
    return _s(facts, "InternationalMobileEquipmentIdentity").startswith("9900")


def triage(facts: dict) -> dict:
    """Map live device facts to one verdict. Facts are never synthesised."""
    if facts is None:
        return _verdict("NO_DEVICE")

    state = _s(facts, "ActivationState")
    if not state:
        # An attached device whose state cannot be read (passcode-locked host,
        # untrusted pair, or a daemon that refused GetValue) is not a verdict.
        return _verdict("UNREADABLE",
                        detail=facts.get("_state_error") or "ActivationState not readable")

    brick = _truthy(facts.get("BrickState"))
    bb = _s(facts, "BasebandStatus")
    imei = _s(facts, "InternationalMobileEquipmentIdentity")
    has_bb = facts.get("HasBaseband")
    has_bb = _truthy(has_bb) if has_bb is not None else bool(imei or _s(facts, "MobileEquipmentIdentifier"))
    sim = _s(facts, "SIMStatus")

    if state == "Activated" and not brick:
        return _verdict("ACTIVE", evidence={"ActivationState": state, "BrickState": brick})

    if is_9900_imei(facts) and bb == "BBRejectedTicket":
        return _verdict("BB_REJECT_9900", evidence={
            "IMEI": imei, "BasebandStatus": bb, "BrickState": brick, "SIMStatus": sim,
        })

    if not has_bb and (_s(facts, "ProductType").startswith(("iPod", "iPad"))
                       or _s(facts, "DeviceClass") == "iPod"
                       or _truthy(facts.get("TelephonyCapability")) is False):
        return _verdict("WIFI_ONLY", evidence={"HasBaseband": False, "ActivationState": state})

    if is_9900_imei(facts):
        return _verdict("BB_REJECT_9900", evidence={
            "IMEI": imei, "BasebandStatus": bb or "(not reported)",
            "BrickState": brick, "SIMStatus": sim,
            "note": "9900 IMEI without BBRejectedTicket yet; treat as the baseband class",
        })

    return _verdict("ACTIVATABLE", evidence={
        "ActivationState": state, "BrickState": brick,
        "BasebandStatus": bb, "IMEI": imei, "SIMStatus": sim,
    })


NEXT_STEP = {
    "ACTIVE": "archive it now: acth capture",
    "ACTIVATABLE": "acth activate --commit",
    "WIFI_ONLY": "acth activate --commit (no baseband ticket in the path)",
    "BB_REJECT_9900": "insert any live SIM and retry; otherwise acth stitch / Setup.app bypass. Do not keep retrying the server.",
    "ICLOUD_LOCKED": "server-side lock: Apple ID, or a Setup.app bypass. Nothing host-side unlocks it.",
    "NONCE_SEP_WALL": "26.2+ nonce/SEP wall: no local path. Stop.",
    "NO_DEVICE": "attach a device (usbmuxd must see it) and run acth probe again",
    "UNREADABLE": ("the device is attached but its activation state cannot be read: unlock it, "
                   "tap Trust, or run `idevicepair pair`, then probe again"),
}


def _verdict(code: str, evidence=None, detail=None) -> dict:
    return {"verdict": code, "next": NEXT_STEP.get(code, ""), "evidence": evidence or {},
            "detail": detail or "", "exit": EXIT.get(code, 20)}


EXPLAIN = {
    "ACTIVE": (
        "The device reports ActivationState=Activated and BrickState=false, read live over "
        "lockdown. The only valuable action now is archiving the record and baseband ticket "
        "(`acth capture`): on 9900-IMEI hardware the state is recomputed from baseband status at "
        "every boot, so an archive is what survives a wipe."),
    "ACTIVATABLE": (
        "Unactivated, but no evidence of a baseband ticket rejection and no iCloud lock signal. "
        "Run the online flow with `acth activate --commit`."),
    "WIFI_ONLY": (
        "No baseband, so no activation ticket is required from the modem: the record alone decides "
        "the state. This is the easy class (iPod touch, Wi-Fi iPads)."),
    "BB_REJECT_9900": (
        "The 9900 IMEI class. Apple's server answers HTTP 200 with a complete, correctly signed "
        "record that contains a V2 baseband ticket; the modem then rejects that ticket "
        "(BasebandStatus=BBRejectedTicket, BrickState=true) and ActivationState stays Unactivated. "
        "The rejection is device-side, not a server error field. A live SIM changes the modem's "
        "provisioning context and usually flips the state to Activated for that boot only."),
    "ICLOUD_LOCKED": (
        "The activation endpoint answered with application/x-buddyml (an Apple-ID page) instead of "
        "a record: the device is Find My/Activation locked server-side. No host-side tool can "
        "change that answer."),
    "NONCE_SEP_WALL": (
        "The daemon refused the record with a nonce/factory-certificate error. On 26.2+ the "
        "activation nonce is produced by the FairPlay engine and the activation state is bound to "
        "the SEP, so a replayed or constructed record cannot pass."),
    "NO_DEVICE": "usbmuxd reports no attached device. Nothing is probed, nothing is written.",
    "UNREADABLE": (
        "A device is attached and lockdownd answers QueryType, but the value set is not readable: "
        "the passcode is set and this host has not been trusted (or no pair record exists). This is "
        "an operational state, not one of the five activation outcomes — nothing can be concluded "
        "about activation until the device is unlocked and trusted."),
}


# ---------------------------------------------------------------------------
# activation client
# ---------------------------------------------------------------------------

class ActivationError(RuntimeError):
    pass


def http_post(url: str, body: bytes, content_type: str, ua: str, timeout=45):
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", content_type)
    req.add_header("Accept", "application/xml")
    req.add_header("User-Agent", ua)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()


def ua_for(facts: dict) -> str:
    """MobileActivation build string: keep the device's own where we can guess it."""
    ver = _s(facts, "ProductVersion")
    # The UA is cosmetic for the server; use a known-good build per era.
    if ver.startswith(("9.", "10.")):
        return UA_TEMPLATE.format(ver="96.60.1")
    if ver.startswith(("11.", "12.")):
        return UA_TEMPLATE.format(ver="286.30.34")
    return UA_TEMPLATE.format(ver="592.103.2")


class ActivationClient:
    def __init__(self, dev: Device, debug=False):
        self.dev = dev
        self.debug = debug
        self.svc = dev.activation_service()

    def close(self):
        self.svc.close()

    def command(self, name: str, value=None, options=None, extra=None):
        msg = {"Command": name}
        if value is not None:
            msg["Value"] = value
        if options is not None:
            msg["Options"] = options
        if extra:
            msg.update(extra)
        resp = self.svc.request(msg)
        if isinstance(resp, dict) and resp.get("Error"):
            raise ActivationError(f"{name}: {resp.get('Error')}")
        return resp

    def try_command(self, name: str, **kw):
        try:
            return self.command(name, **kw)
        except Exception as exc:  # noqa: BLE001 - unknown command on this build
            if self.debug:
                eprint(f"[mad] {name} unsupported: {exc}")
            return None

    # --- steps ---
    def session_info(self):
        resp = self.try_command("CreateTunnel1SessionInfoRequest")
        if not resp:
            return None
        return resp.get("Value")

    def activation_info(self, handshake_response=None, session_mode=False):
        if session_mode and handshake_response is not None:
            resp = self.try_command("CreateTunnel1ActivationInfoRequest",
                                    value=handshake_response,
                                    options={"BasebandWaitCount": 90})
            if resp and isinstance(resp.get("Value"), dict):
                return resp["Value"]
        # legacy path: the real capture shows exactly {"Command": ...} and nothing else
        resp = self.command("CreateActivationInfoRequest")
        val = resp.get("Value")
        if not isinstance(val, dict):
            raise ActivationError("CreateActivationInfoRequest returned no Value dict")
        return val

    def submit(self, record: dict, raw: bytes, headers: dict) -> dict:
        """Deprecated single-shot submit; kept for callers that do their own verify."""
        attempts, _state = submit_and_verify(self.dev, self, record, raw, headers)
        return {"attempts": attempts}


def _flat_headers(headers: dict) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        if isinstance(v, (list, tuple)) and v:
            out[k] = v[-1]
        else:
            out[k] = v
    return out


def read_state(dev: Device) -> dict:
    """Read the activation state live. A missing key is data, not a crash."""
    ld = dev.session()
    out = {}
    for key in ("ActivationState", "BrickState", "BasebandStatus", "ActivationStateAcknowledged"):
        try:
            out[key] = ld.get_value(key)
        except Exception:  # noqa: BLE001
            out[key] = None
    return out


def verdict_from_state(state: dict, facts: dict) -> dict:
    """Device-side outcome wins. Used after every activation attempt."""
    merged = dict(facts or {})
    for k, v in (state or {}).items():
        if v is not None:
            merged[k] = v
    return triage(merged)


def submit_and_verify(dev: Device, client: "ActivationClient", node: dict,
                      raw: bytes, headers: dict):
    """Try each submit verb, re-reading the device between attempts.

    A verb that is accepted but changes nothing is not a success — the doc's
    whole point is that only ActivationState/BrickState/BasebandStatus count.
    """
    attempts = []
    state = read_state(dev)
    for verb in ("session", "legacy", "lockdown"):
        if state.get("ActivationState") == "Activated":
            break
        name = {"session": "HandleActivationInfoWithSessionRequest",
                "legacy": "HandleActivationInfoRequest",
                "lockdown": "lockdownd Activate"}[verb]
        try:
            if verb == "session":
                r = client.try_command(name, value=raw,
                                       extra={"ActivationResponseHeaders": _flat_headers(headers)})
            elif verb == "legacy":
                r = client.try_command(name, value=node)
            else:
                dev.session().request({"Request": "Activate", "ActivationRecord": node})
                r = {"ok": True}
        except Exception as exc:  # noqa: BLE001
            r = {"error": str(exc)}
        attempts.append((name, "ok" if r else "unsupported"))
        time.sleep(0.5)
        state = read_state(dev)
    return attempts, state


def run_activation(dev: Device, facts: dict, commit=False, debug=False, legacy=False):
    """The flow from section 3.5. Returns (result dict, raw response bytes)."""
    client = ActivationClient(dev, debug=debug)
    result = {"steps": [], "raw": None, "record": None, "headers": None,
              "submit": None, "session_mode": False}
    try:
        sess = None
        if not legacy:
            sess = client.session_info()
        result["steps"].append(("CreateTunnel1SessionInfoRequest",
                                "ok" if sess else ("skipped" if legacy else "unsupported")))

        handshake = None
        if sess:
            status, headers, body = http_post(
                ALBERT_HANDSHAKE, plist_bytes(sess), "application/x-apple-plist", ua_for(facts))
            result["steps"].append(("drmHandshake", f"HTTP {status}, {len(body)} bytes"))
            if status == 200:
                try:
                    handshake = plistlib.loads(body)
                except Exception:  # noqa: BLE001 - fall back to the legacy flow
                    handshake = None
            else:
                eprint(f"acth: drmHandshake HTTP {status}; falling back to the legacy flow")

        info = None
        if handshake is not None:
            resp = client.try_command("CreateTunnel1ActivationInfoRequest",
                                      value=handshake, options={"BasebandWaitCount": 90})
            if resp and isinstance(resp.get("Value"), dict):
                info = resp["Value"]
                result["session_mode"] = True
        if info is None:
            info = client.activation_info()
        result["steps"].append(("activation-info",
                                f"{len(info)} keys, session={result['session_mode']}"))

        body = urllib.parse.urlencode({"activation-info": plist_bytes(info)}).encode()
        status, headers, raw = http_post(ALBERT_ACTIVATION, body,
                                        "application/x-www-form-urlencoded", ua_for(facts))
        result["steps"].append(("deviceActivation", f"HTTP {status}, {len(raw)} bytes"))
        result["raw"], result["headers"] = raw, headers
        ctype = (headers.get("Content-Type") or headers.get("content-type") or "").lower()

        if "buddyml" in ctype:
            return {**result, "verdict": _verdict("ICLOUD_LOCKED",
                                                  evidence={"Content-Type": ctype})}, raw
        if status != 200:
            raise ActivationError(f"deviceActivation HTTP {status}: {raw[:200]!r}")

        record = plistlib.loads(raw)
        node = record.get("iphone-activation") or record.get("device-activation")
        if node is None:
            raise ActivationError("response contains no activation node")
        result["record"] = node

        if not commit:
            result["submit"] = "skipped (dry run: pass --commit to write to the device)"
            return {**result, "verdict": triage(facts)}, raw

        # Submit, then read the device back. If a verb is accepted but nothing
        # changes, try the next one; the device's own state is the only truth.
        attempts, state = submit_and_verify(dev, client, node, raw, headers)
        if state.get("ActivationState") == "Activated":
            try:
                dev.session().set_value("ActivationStateAcknowledged", True)
            except Exception:  # noqa: BLE001 - cosmetic, never fatal
                pass
        result["submit"] = attempts
        result["state"] = state
        return {**result, "verdict": verdict_from_state(state, facts)}, raw
    finally:
        client.close()


# ---------------------------------------------------------------------------
# records: archive / verify / analyse
# ---------------------------------------------------------------------------

def record_summary(record_plist) -> dict:
    node = record_plist.get("iphone-activation") or record_plist.get("device-activation") or {}
    rec = node.get("activation-record") or node.get("ActivationRecord") or {}
    token_raw = as_bytes(rec.get("AccountToken"))
    token = {}
    token_err = None
    if token_raw:
        try:
            token = parse_account_token(token_raw)
        except Exception as exc:  # noqa: BLE001
            token_err = f"{type(exc).__name__}: {exc}"
    ticket_raw = token.get("ActivationTicket") if isinstance(token, dict) else None
    ticket = b""
    if isinstance(ticket_raw, str):
        try:
            ticket = base64.b64decode(ticket_raw)
        except Exception:  # noqa: BLE001 - keep the raw text if it is not base64
            ticket = ticket_raw.encode()
    elif isinstance(ticket_raw, (bytes, bytearray)):
        ticket = bytes(ticket_raw)
    return {
        "node_keys": sorted(node.keys()),
        "record_keys": sorted(rec.keys()),
        "token": token if isinstance(token, dict) else {},
        "token_error": token_err,
        "token_bytes": len(token_raw),
        "ticket": ticket,
        "signature": as_bytes(rec.get("AccountTokenSignature")),
        "account_cert": pem_or_der(as_bytes(rec.get("AccountTokenCertificate"))),
        "device_cert": pem_or_der(as_bytes(rec.get("DeviceCertificate"))),
        "fairplay": as_bytes(rec.get("FairPlayKeyData")),
        "unbrick": node.get("unbrick"),
    }


def verify_record(summary: dict) -> dict:
    out = {"sig_ok": False, "sig_error": None, "token_imei": None,
           "ticket_len": len(summary["ticket"]), "ticket_ver": None}
    token = summary.get("token") or {}
    out["token_imei"] = token.get("InternationalMobileEquipmentIdentity") or token.get("IMEI")
    if not summary["signature"] or not summary["account_cert"]:
        out["sig_error"] = "missing signature or certificate"
        return out
    # the signature covers the AccountToken bytes exactly as delivered
    raw_token = summary.get("token_bytes_raw")
    if raw_token is None:
        out["sig_error"] = "raw AccountToken not available"
        return out
    try:
        out["sig_ok"] = rsa_verify_sha1(summary["account_cert"], raw_token, summary["signature"])
        if not out["sig_ok"]:
            out["sig_error"] = "RSA/SHA-1 verification failed"
    except Exception as exc:  # noqa: BLE001
        out["sig_error"] = f"{type(exc).__name__}: {exc}"
    if summary["ticket"]:
        out["ticket_ver"] = der_ticket_version(summary["ticket"])
    return out


def der_ticket_version(ticket: bytes):
    """Best-effort: the ticket's outer SEQUENCE starts with INTEGER version (0x02 0x01 xx)."""
    try:
        tag, body, _ = der_tlv(ticket, 0)
        if tag != 0x30:
            return None
        t2, v2, _ = der_tlv(body, 0)
        if t2 == 0x02:
            return {0: "V1", 1: "V2"}.get(v2[0] if len(v2) == 1 else None, v2.hex())
    except Exception:  # noqa: BLE001
        return None
    return None


def archive(record_plist, facts: dict, outdir: Path, source: str) -> Path:
    udid = _s(facts or {}, "UniqueDeviceID") or "unknown"
    d = outdir / udid
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    s = record_summary(record_plist)
    s["token_bytes_raw"] = as_bytes((record_plist.get("iphone-activation") or
                                     record_plist.get("device-activation") or {})
                                    .get("activation-record", {}).get("AccountToken"))
    ver = verify_record(s)

    (d / "activation-record.plist").write_bytes(plistlib.dumps(record_plist, fmt=plistlib.FMT_XML))
    token = s["token"] or {}
    (d / "account-token.txt").write_text(_openstep_dump(token), encoding="utf-8")
    try:
        (d / "account-token.xml").write_bytes(plistlib.dumps(token, fmt=plistlib.FMT_XML))
    except Exception:  # noqa: BLE001 - token may contain non-plist values
        pass
    if s["ticket"]:
        (d / "ticket.der").write_bytes(s["ticket"])
    if s["account_cert"]:
        (d / "account-token-cert.pem").write_bytes(_to_pem(s["account_cert"], b"CERTIFICATE"))
    if s["device_cert"]:
        (d / "device-cert.pem").write_bytes(_to_pem(s["device_cert"], b"CERTIFICATE"))
    if s["fairplay"]:
        (d / "fairplay-key.pem").write_bytes(s["fairplay"])
    if s["signature"]:
        (d / "signature.bin").write_bytes(s["signature"])

    meta = {
        "captured_at": now(),
        "tool": f"acth {__version__}",
        "source": source,
        "udid": udid,
        "facts": {k: _jsonable(v) for k, v in (facts or {}).items()},
        "record_keys": s["record_keys"],
        "node_keys": s["node_keys"],
        "unbrick": s["unbrick"],
        "token_keys": sorted(token.keys()) if isinstance(token, dict) else [],
        "verify": ver,
        "files": {},
    }
    for f in sorted(d.iterdir()):
        if f.is_file() and f.name != "meta.json":
            meta["files"][f.name] = {"sha256": sha256_hex(f.read_bytes()), "size": f.stat().st_size}
    (d / "meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    for f in d.iterdir():
        if f.is_file():
            os.chmod(f, 0o600)
    audit("capture", udid=udid, dir=str(d), source=source, **{k: ver[k] for k in ("sig_ok", "ticket_len")})
    return d


def _jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        return {"bytes": len(v)}
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)


def _openstep_dump(obj, depth=0) -> str:
    ind = "\t" * depth
    if isinstance(obj, dict):
        lines = [f'{ind}\t"{k}" = {_openstep_dump(v, depth + 1).lstrip()};'
                 if not isinstance(v, (dict, list)) else
                 f'{ind}\t"{k}" = {_openstep_dump(v, depth + 1).lstrip()};'
                 for k, v in obj.items()]
        return ind + "{\n" + "\n".join(lines) + "\n" + ind + "}\n"
    if isinstance(obj, list):
        return ind + "(\n" + ",\n".join(_openstep_dump(v, depth + 1) for v in obj) + "\n" + ind + ")\n"
    if isinstance(obj, bytes):
        return ind + "<" + obj.hex() + ">"
    return f'{ind}"{obj}"'


def load_record_file(path: Path):
    data = path.read_bytes()
    if data.lstrip().startswith(b"bplist") or data.lstrip().startswith(b"<?xml") or b"<plist" in data[:200]:
        obj = plistlib.loads(data)
    else:
        obj = OpenStepParser(data.decode("utf-8", "replace")).parse()
    node = obj.get("iphone-activation") or obj.get("device-activation")
    if node is None and "activation-record" in obj:
        node = obj
    if node is None:
        raise ValueError("file contains no iphone-activation / device-activation node")
    return obj, node


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def verdict_for_error(detail: str) -> dict:
    """Classify a facts-collection failure without pretending we probed anything."""
    low = detail.lower()
    if "no device" in low or "no device found" in low or "not attached" in low:
        v = _verdict("NO_DEVICE", detail=detail)
    else:
        v = _verdict("UNREADABLE", detail=detail)
    if "pair record" in low:
        v["next"] = ("pair first: idevicepair pair (or `idevicepair -u <udid> pair`), "
                     "then run acth probe again")
    return v


def cmd_probe(args) -> int:
    try:
        facts, dev, backend = collect_facts(args.backend, args.debug, args.udid)
    except Exception as exc:  # noqa: BLE001
        v = verdict_for_error(f"{type(exc).__name__}: {exc}")
        _emit(args, v, None)
        return v["exit"]

    v = triage(facts)
    v["backend"] = backend
    _emit(args, v, facts)
    if dev is not None:
        try:
            dev.lockdown().sock.close()
        except Exception:  # noqa: BLE001
            pass
    return v["exit"]


def _json_default(o):
    if isinstance(o, (bytes, bytearray)):
        return {"hex": bytes(o).hex()}
    return str(o)


def _emit(args, verdict: dict, facts):
    if getattr(args, "json", False):
        print(json.dumps({"ts": now(), "verdict": verdict, "facts": facts},
                         default=_json_default, indent=2))
        return
    if facts is None:
        print(f"verdict:  {verdict['verdict']}")
        if verdict.get("detail"):
            print(f"detail:   {verdict['detail']}")
        print(f"next:     {verdict['next']}")
        return
    print(f"device:   {facts.get('ProductType')} {facts.get('ProductVersion')} "
          f"({facts.get('BuildVersion')})  udid {facts.get('UniqueDeviceID')}")
    print(f"serial:   {facts.get('SerialNumber')}   imei {facts.get('InternationalMobileEquipmentIdentity') or '-'}"
          f"   meid {facts.get('MobileEquipmentIdentifier') or '-'}")
    print(f"state:    ActivationState={facts.get('ActivationState')}  BrickState={facts.get('BrickState')}"
          f"  BasebandStatus={facts.get('BasebandStatus') or '-'}  SIM={facts.get('SIMStatus') or '-'}")
    print(f"verdict:  {verdict['verdict']}   (backend {verdict.get('backend', 'n/a')})")
    if verdict.get("evidence"):
        print("evidence: " + ", ".join(f"{k}={v}" for k, v in verdict["evidence"].items()))
    if verdict.get("detail"):
        print(f"detail:   {verdict['detail']}")
    print(f"next:     {verdict['next']}")


def cmd_activate(args) -> int:
    try:
        facts, dev, backend = collect_facts(args.backend, args.debug, args.udid)
    except Exception as exc:  # noqa: BLE001
        eprint(f"acth: {type(exc).__name__}: {exc}")
        return verdict_for_error(str(exc))["exit"]
    if dev is None:
        eprint("acth: activate needs the builtin backend (lockdown + mobileactivationd)")
        return EXIT["ERROR"]

    v = triage(facts)
    if v["verdict"] == "ACTIVE":
        print("already activated — nothing to do")
        _emit(args, v, facts)
        if args.capture:
            return cmd_capture(argparse.Namespace(record=None, udid=args.udid, json=False,
                                                  debug=args.debug, backend=args.backend))
        return 0
    if v["verdict"] == "ICLOUD_LOCKED" and not args.commit:
        _emit(args, v, facts)
        return v["exit"]

    print(f"state before: {facts.get('ActivationState')} brick={facts.get('BrickState')} "
          f"bb={facts.get('BasebandStatus')}")
    try:
        result, raw = run_activation(dev, facts, commit=args.commit, debug=args.debug,
                                     legacy=args.legacy)
    except Exception as exc:  # noqa: BLE001
        eprint(f"acth: activation failed: {type(exc).__name__}: {exc}")
        audit("activate_error", error=str(exc), udid=facts.get("UniqueDeviceID"))
        return EXIT["ERROR"]

    for step, status in result.get("steps", []):
        print(f"  {step:<28} {status}")
    if result.get("submit"):
        print(f"  submit: {result['submit']}")
    if result.get("state"):
        print("state after:  " + "  ".join(f"{k}={v}" for k, v in result["state"].items()))

    verdict = result["verdict"]
    verdict["backend"] = backend
    _emit(args, verdict, facts)

    if args.capture and result.get("record") and raw:
        try:
            d = archive(plistlib.loads(raw), facts, RECORDS_DIR, source="activate")
            print(f"archived: {d}")
        except Exception as exc:  # noqa: BLE001
            eprint(f"acth: archive failed: {exc}")
    audit("activate", verdict=verdict["verdict"], udid=facts.get("UniqueDeviceID"),
          commit=bool(args.commit))
    return verdict["exit"]


def cmd_capture(args) -> int:
    """Archive a record. Live (needs device) or offline from --record."""
    if args.record:
        path = Path(args.record).expanduser()
        obj, _node = load_record_file(path)
        facts = {}
        token = (record_summary(obj).get("token") or {})
        udid = args.udid or token.get("UniqueDeviceID")
        if udid:
            facts["UniqueDeviceID"] = udid
        if token.get("InternationalMobileEquipmentIdentity"):
            facts["InternationalMobileEquipmentIdentity"] = token["InternationalMobileEquipmentIdentity"]
        if token.get("ProductType"):
            facts["ProductType"] = token["ProductType"]
        d = archive(obj, facts, RECORDS_DIR, source=f"file:{path.name}")
        meta = json.loads((d / "meta.json").read_text())
        print(f"archived: {d}")
        print(f"verify:   sig_ok={meta['verify']['sig_ok']} ticket={meta['verify']['ticket_len']}B "
              f"imei={meta['verify']['token_imei']}")
        if meta["verify"].get("sig_error"):
            print(f"          sig_error={meta['verify']['sig_error']}")
        return 0

    try:
        facts, dev, _backend = collect_facts(args.backend, args.debug, args.udid)
    except Exception as exc:  # noqa: BLE001
        eprint(f"acth: {type(exc).__name__}: {exc}")
        return EXIT["NO_DEVICE"]
    if dev is None:
        eprint("acth: capture needs the builtin backend, or use --record FILE")
        return EXIT["ERROR"]

    state = read_state(dev)
    print("state: " + "  ".join(f"{k}={v}" for k, v in state.items()))
    if state.get("ActivationState") != "Activated":
        eprint("acth: refusing to capture from an unactivated device — the record would be a "
               "rejected ticket, not a reusable one. Insert a SIM / activate first.")
        return EXIT["BB_REJECT_9900"]
    try:
        result, raw = run_activation(dev, facts, commit=False, debug=args.debug)
    except Exception as exc:  # noqa: BLE001
        eprint(f"acth: fetch failed: {type(exc).__name__}: {exc}")
        return EXIT["ERROR"]
    if not raw:
        eprint("acth: no response body to archive")
        return EXIT["ERROR"]
    d = archive(plistlib.loads(raw), facts, RECORDS_DIR, source="capture")
    meta = json.loads((d / "meta.json").read_text())
    print(f"archived: {d}")
    print(f"verify:   sig_ok={meta['verify']['sig_ok']} ticket={meta['verify']['ticket_len']}B "
          f"imei={meta['verify']['token_imei']}")
    return 0


def cmd_replay(args) -> int:
    path = Path(args.record).expanduser()
    obj, node = load_record_file(path)
    s = record_summary(obj)
    s["token_bytes_raw"] = as_bytes(node.get("activation-record", {}).get("AccountToken"))
    ver = verify_record(s)
    token = s["token"] or {}
    print(f"record:   {path}")
    print(f"node:     keys={s['node_keys']} unbrick={s['unbrick']}")
    print(f"record:   keys={s['record_keys']}")
    print(f"token:    {len(token)} keys, imei={ver['token_imei']} meid={token.get('MobileEquipmentIdentifier')}")
    print(f"ticket:   {ver['ticket_len']} bytes, version={ver['ticket_ver']}")
    print(f"randomness: {token.get('ActivationRandomness')}")
    print(f"signature: sig_ok={ver['sig_ok']}" + (f" ({ver['sig_error']})" if ver.get("sig_error") else ""))

    checks = []
    checks.append(("structure", bool(node.get("activation-record")), "present" if node.get("activation-record") else "missing"))

    live_randomness = None
    dev = None
    if not args.offline:
        try:
            facts, dev, _ = collect_facts(args.backend, args.debug, args.udid)
            client = ActivationClient(dev, debug=args.debug)
            try:
                info = client.activation_info()
                live_randomness = (info.get("ActivationRequestInfo") or {}).get("ActivationRandomness")
                if live_randomness is None:
                    ai = info.get("ActivationInfoXML")
                    if ai:
                        inner = plistlib.loads(as_bytes(ai))
                        live_randomness = inner.get("ActivationRandomness")
            finally:
                client.close()
        except Exception as exc:  # noqa: BLE001
            checks.append(("live", False, f"no device: {type(exc).__name__}: {exc}"))

    if live_randomness:
        same = str(live_randomness).upper() == str(token.get("ActivationRandomness", "")).upper()
        checks.append(("randomness", same,
                       f"device={live_randomness} record={token.get('ActivationRandomness')}"))
    elif dev is None:
        checks.append(("randomness", None, "not checked (no device / --offline)"))

    for name, ok, detail in checks:
        mark = "PASS" if ok is True else ("FAIL" if ok is False else "SKIP")
        print(f"check {name:<10} {mark}  {detail}")

    blocked = any(ok is False for _n, ok, _d in checks)
    if blocked:
        print("result: replay would fail — a fresh device only accepts a record bound to the nonce "
              "it generated this boot. Use `acth stitch` (record captured while activated) instead.")
        return EXIT["ACTIVATABLE"]

    if not args.commit:
        print("result: would submit (dry run). Re-run with --commit to push it to the device.")
        return EXIT["ACTIVATABLE"]

    if dev is None:
        eprint("acth: --commit needs an attached device")
        return EXIT["NO_DEVICE"]
    client = ActivationClient(dev, debug=args.debug)
    try:
        before = read_state(dev)
        attempts, after = submit_and_verify(dev, client, node, path.read_bytes(), {})
        print("submit: " + ", ".join(f"{n}={s}" for n, s in attempts))
        print("before: " + "  ".join(f"{k}={v}" for k, v in before.items()))
        print("after:  " + "  ".join(f"{k}={v}" for k, v in after.items()))
        v = verdict_from_state(after, {})
        print(f"verdict: {v['verdict']}")
        return v["exit"]
    finally:
        client.close()


def cmd_watch_restore(args) -> int:
    """Wait for the first Normal-mode enumeration after a restore, then activate."""
    deadline = time.time() + args.timeout
    seen = False
    last = None
    print("watching for post-restore enumeration "
          f"(timeout {args.timeout}s, poll {args.interval}s)")
    while time.time() < deadline:
        try:
            mux = Usbmux(timeout=3)
            devs = mux.list_devices()
        except Exception as exc:  # noqa: BLE001
            if args.debug:
                eprint(f"[watch] usbmuxd: {exc}")
            time.sleep(args.interval)
            continue
        if not devs:
            if seen:
                print(f"[{now()}] device disappeared (restore in progress)")
                seen = False
            last = "none"
            time.sleep(args.interval)
            continue
        if not seen:
            print(f"[{now()}] device enumerated: {devs[0].get('SerialNumber')}")
            seen = True
        # Normal mode only: lockdownd answers with a full value set
        try:
            facts, dev, _ = collect_facts("builtin", args.debug)
        except Exception as exc:  # noqa: BLE001
            if last != "not-ready":
                print(f"[{now()}] enumerated but not activation-ready yet ({type(exc).__name__})")
                last = "not-ready"
            time.sleep(args.interval)
            continue
        if not facts.get("ProductVersion"):
            time.sleep(args.interval)
            continue
        print(f"[{now()}] {facts.get('ProductType')} {facts.get('ProductVersion')} — probing")
        v = triage(facts)
        print(f"[{now()}] verdict {v['verdict']}")
        if v["verdict"] in ("ACTIVE", "ICLOUD_LOCKED", "NONCE_SEP_WALL"):
            print(f"[{now()}] stop: {v['next']}")
            audit("watch_restore", verdict=v["verdict"], udid=facts.get("UniqueDeviceID"))
            return v["exit"]
        if not args.commit:
            print("dry run: re-run with --commit to activate on enumeration")
            return v["exit"]
        rc = cmd_activate(argparse.Namespace(
            backend="builtin", debug=args.debug, udid=args.udid, commit=True,
            capture=args.capture, json=False))
        audit("watch_restore", verdict="activated" if rc == 0 else "failed", rc=rc)
        return rc
    print("timeout: no activation-ready device appeared")
    return EXIT["NO_DEVICE"]


def cmd_stitch(args) -> int:
    """Build the activation-records tar a forked idevicerestore consumes."""
    path = Path(args.record).expanduser()
    obj, node = load_record_file(path)
    rec = node.get("activation-record")
    if not rec:
        eprint("acth: record has no activation-record node")
        return EXIT["ERROR"]
    ecid = args.ecid or "unknown"
    out = Path(args.output or (ACT_DIR / f"activation-{ecid}.tar"))
    work = Path(tempfile.mkdtemp(prefix="acth-stitch-"))
    try:
        base = work / "activation_records"
        base.mkdir(parents=True)
        # the fork renames *_record.plist to activation_record.plist inside the ramdisk
        (base / f"{ecid}_record.plist").write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML))
        (base / "activation_record.plist").write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML))
        with tarfile.open(out, "w") as tf:
            for f in base.iterdir():
                tf.add(f, arcname=f"activation_records/{f.name}")
        os.chmod(out, 0o600)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"wrote: {out}")
    with tarfile.open(out) as tf:
        for name in tf.getnames():
            print(f"  {name}")
    print("note: this layout matches Legacy-iOS-Kit's dump/stitch convention "
          "(activation_records/*_record.plist). Verify against your idevicerestore fork "
          "before restoring; the stock 1.0.1 binary has no activation payload support.")
    audit("stitch", out=str(out), ecid=ecid)
    return 0


def cmd_explain(args) -> int:
    print(EXPLAIN.get(args.verdict.upper(), f"unknown verdict {args.verdict!r}"))
    print(f"\nnext: {NEXT_STEP.get(args.verdict.upper(), '')}")
    return 0


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------

def _fake_facts(**kw) -> dict:
    base = {
        "ProductType": "iPhone4,1", "ProductVersion": "9.3.6", "BuildVersion": "13G37",
        "ActivationState": "Unactivated", "BrickState": True,
        "BasebandStatus": "BBRejectedTicket", "SIMStatus": "kCTSIMSupportSIMStatusNotInserted",
        "InternationalMobileEquipmentIdentity": "990000000000001",
        "MobileEquipmentIdentifier": "99000000000000",
        "UniqueDeviceID": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
        "SerialNumber": "C8PGWGX0DTC1",
    }
    base.update(kw)
    return base


def cmd_selftest(args) -> int:
    results = []

    def check(name, fn):
        try:
            fn()
            results.append((name, True, ""))
            print(f"  PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            results.append((name, False, f"{type(exc).__name__}: {exc}"))
            print(f"  FAIL  {name}: {type(exc).__name__}: {exc}")

    print(f"acth {__version__} selftest — offline paths only")

    # 1. OpenStep parser
    def t_openstep():
        txt = '{ "A" = "1"; "B" = { "C" = "x\\"y"; }; "D" = <0a0b>; "E" = ( "p", "q" ); }'
        d = OpenStepParser(txt).parse()
        assert d["A"] == "1" and d["B"]["C"] == 'x"y' and d["D"] == b"\x0a\x0b" and d["E"] == ["p", "q"], d
    check("openstep parser", t_openstep)

    # 2. fixture record parses
    rec_path = FIXTURES / "device-activation-response.plist"
    if not rec_path.is_file():
        print(f"  SKIP  fixtures missing at {FIXTURES}")
        return 20

    def t_record():
        obj, node = load_record_file(rec_path)
        s = record_summary(obj)
        assert node.get("unbrick") is True
        assert "AccountTokenCertificate" in s["record_keys"]
        assert s["ticket"], "no ticket parsed"
        assert s["token"]["InternationalMobileEquipmentIdentity"].startswith("9900")
    check("fixture record parse", t_record)

    # 3. DER / RSA verification of the captured signature
    def t_sig():
        obj, node = load_record_file(rec_path)
        s = record_summary(obj)
        s["token_bytes_raw"] = as_bytes(node["activation-record"]["AccountToken"])
        ver = verify_record(s)
        assert ver["sig_ok"], ver
        assert ver["ticket_len"] > 100, ver
        assert ver["ticket_ver"] in ("V1", "V2"), ver
    check("account-token RSA/SHA-1 signature", t_sig)

    # 4. triage table
    def t_triage():
        cases = [
            (_fake_facts(ActivationState="Activated", BrickState=False), "ACTIVE"),
            (_fake_facts(), "BB_REJECT_9900"),
            (_fake_facts(InternationalMobileEquipmentIdentity="356622100389197",
                         BasebandStatus="BBNotReady", SIMStatus="kCTSIMSupportSIMStatusReady"),
             "ACTIVATABLE"),
            (_fake_facts(InternationalMobileEquipmentIdentity=None, BasebandStatus=None,
                         MobileEquipmentIdentifier=None, HasBaseband=False,
                         ProductType="iPod4,1"), "WIFI_ONLY"),
        ]
        for facts, want in cases:
            got = triage(facts)["verdict"]
            assert got == want, f"{facts.get('ProductType')} -> {got}, want {want}"
        assert triage(None)["verdict"] == "NO_DEVICE"
    check("triage table", t_triage)

    # 5. archive round-trip into a temp dir
    def t_archive():
        obj, _ = load_record_file(rec_path)
        td = Path(tempfile.mkdtemp(prefix="acth-test-"))
        try:
            d = archive(obj, _fake_facts(), td, source="selftest")
            meta = json.loads((d / "meta.json").read_text())
            assert meta["verify"]["sig_ok"] is True
            assert (d / "ticket.der").is_file()
            assert (d / "account-token.txt").is_file()
            assert meta["files"]["ticket.der"]["sha256"]
        finally:
            shutil.rmtree(td, ignore_errors=True)
    check("archive + verify + meta", t_archive)

    # 6. replay analysis (offline)
    def t_replay():
        obj, node = load_record_file(rec_path)
        s = record_summary(obj)
        s["token_bytes_raw"] = as_bytes(node["activation-record"]["AccountToken"])
        ver = verify_record(s)
        assert ver["sig_ok"] and ver["ticket_ver"] == "V2"
        assert (s["token"].get("ActivationRandomness") or "").count("-") == 4
    check("replay analysis", t_replay)

    # 7. stitch tar
    def t_stitch():
        rc = cmd_stitch(argparse.Namespace(record=str(rec_path), ecid="000001020304050F",
                                           output=str(Path(tempfile.gettempdir()) / "acth-test.tar")))
        assert rc == 0
        with tarfile.open(Path(tempfile.gettempdir()) / "acth-test.tar") as tf:
            names = tf.getnames()
        assert "activation_records/activation_record.plist" in names, names
        os.unlink(Path(tempfile.gettempdir()) / "acth-test.tar")
    check("stitch tarball", t_stitch)

    # 8. activation-info fixture parses and has the 9900 IMEI
    def t_info():
        p = FIXTURES / "activation-info.xml"
        if not p.is_file():
            raise AssertionError("activation-info.xml fixture missing")
        d = plistlib.loads(p.read_bytes())
        assert d["ActivationState"] == "Unactivated"
        assert d["InternationalMobileEquipmentIdentity"].startswith("9900")
        assert d["ActivationRandomness"]
    check("activation-info fixture", t_info)

    # 9. pair record -> PEM -> TLS context (the material the lockdown TLS step needs)
    def t_pair_tls():
        recs = [p for d in PAIR_DIRS if d.is_dir() for p in d.glob("*.plist") if len(p.stem) == 40]
        if not recs:
            raise AssertionError(f"no pair record found in {[str(d) for d in PAIR_DIRS]}")
        pr = PairRecord(plistlib.loads(recs[0].read_bytes()), recs[0])
        assert pr.get("HostCertificate") and pr.get("HostPrivateKey"), "incomplete pair record"
        cert, key, td = _write_temp_cert(pr)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_cert_chain(str(cert), str(key))
        finally:
            td.cleanup()
    check("pair record -> PEM -> TLS context", t_pair_tls)

    # 10. lockdown framing round-trip (fake peer over a socketpair)
    def t_lockdown_frame():
        a, b = socket.socketpair()

        def peer():
            hdr = _recv_exact(b, 4)
            (ln,) = struct.unpack(">I", hdr)
            msg = plistlib.loads(_recv_exact(b, ln))
            out = plistlib.dumps({"Request": msg.get("Request"), "Type": "com.apple.mobile.lockdown",
                                  "Echo": msg.get("Label")})
            b.sendall(struct.pack(">I", len(out)) + out)

        th = threading.Thread(target=peer, daemon=True)
        th.start()
        ld = Lockdown(a)
        got = ld.request({"Request": "QueryType"})
        th.join(5)
        a.close()
        b.close()
        assert got["Type"] == "com.apple.mobile.lockdown" and got["Echo"] == "acth", got
    check("lockdown framing", t_lockdown_frame)

    # 11. mobileactivationd service framing round-trip
    def t_service_frame():
        a, b = socket.socketpair()

        def peer():
            hdr = _recv_exact(b, 4)
            (ln,) = struct.unpack(">I", hdr)
            msg = plistlib.loads(_recv_exact(b, ln))
            out = plistlib.dumps({"Command": msg.get("Command"), "Value": {"ActivationState": "Unactivated"}})
            b.sendall(struct.pack(">I", len(out)) + out)

        th = threading.Thread(target=peer, daemon=True)
        th.start()
        svc = Service(a)
        got = svc.request({"Command": "GetActivationStateRequest"})
        th.join(5)
        a.close()
        b.close()
        assert got["Value"]["ActivationState"] == "Unactivated", got
    check("service framing", t_service_frame)

    # 12. unreadable-state handling (attached but locked/untrusted)
    def t_unreadable():
        v = triage({"ProductType": "iPad13,19", "ProductVersion": "27.3"})
        assert v["verdict"] == "UNREADABLE" and v["exit"] == 20, v
        assert verdict_for_error("MuxError: no device attached (usbmuxd reports none)")["verdict"] == "NO_DEVICE"
        e = verdict_for_error("LockdownError: no pair record for 00000001-00001234ABCDEFFF")
        assert e["verdict"] == "UNREADABLE" and "pair" in e["next"], e
    check("unreadable / error classification", t_unreadable)

    # 13. regression: GetValue(all) answers but hides the protected keys.
    # A pre-session connection returns a partial dict (no ActivationState) and
    # per-key reads raise GetProhibited; the device is only readable after
    # StartSession, and a session opened before pairing needs a fresh connection.
    def t_partial_getvalue():
        FULL = {"ProductType": "iPad13,19", "ProductVersion": "27.3", "BuildVersion": "24C69",
                "ActivationState": "Activated", "BrickState": False, "SerialNumber": "C02X1A2BJKLM",
                "UniqueDeviceID": "00000001-00001234ABCDEFFF", "BasebandStatus": "BBInfoAvailable",
                "SIMStatus": "kCTSIMSupportSIMStatusReady", "PasswordProtected": True}
        PARTIAL = {k: FULL[k] for k in ("ProductType", "ProductVersion", "BuildVersion")}
        state = {"conns": 0}

        def serve(sock, mode):
            while True:
                try:
                    hdr = _recv_exact(sock, 4)
                except Exception:  # noqa: BLE001
                    return
                (ln,) = struct.unpack(">I", hdr)
                try:
                    msg = plistlib.loads(_recv_exact(sock, ln))
                except Exception:  # noqa: BLE001
                    return
                req = msg.get("Request")
                if req == "QueryType":
                    resp = {"Type": "com.apple.mobile.lockdown"}
                elif req == "StartSession":
                    resp = {"SessionID": "TEST-SESSION", "EnableSessionSSL": False}
                elif req == "GetValue" and "Key" in msg:
                    if mode == "partial":
                        resp = {"Error": "GetProhibited"}
                    else:
                        resp = {"Key": msg["Key"], "Value": FULL.get(msg["Key"], "")}
                elif req == "GetValue":
                    resp = {"Value": dict(PARTIAL if mode == "partial" else FULL)}
                else:
                    resp = {"Error": "UnknownRequest"}
                try:
                    out = plistlib.dumps(resp)
                    sock.sendall(struct.pack(">I", len(out)) + out)
                except Exception:  # noqa: BLE001 - the test peer must never crash loudly
                    return

        class FakeMux:
            def connect(self, device_id, port):
                state["conns"] += 1
                a, b = socket.socketpair()
                mode = "partial" if state["conns"] == 1 else "full"
                threading.Thread(target=serve, args=(b, mode), daemon=True).start()
                return a

        dev = Device.__new__(Device)
        dev.debug = False
        dev.timeout = 2
        dev.mux = FakeMux()
        dev.entry = {"DeviceID": 1, "SerialNumber": "00000001-00001234ABCDEFFF"}
        dev.device_id = 1
        dev._ld = None
        dev.udid = "00000001-00001234ABCDEFFF"
        dev.pair = lambda: PairRecord({"HostID": "H", "SystemBUID": "B"}, Path("/dev/null"))

        facts = dev.facts()
        assert facts.get("ActivationState") == "Activated", facts
        assert state["conns"] == 2, f"expected a re-handshake, got {state['conns']} connection(s)"
        dev.close()
    check("partial GetValue -> session + rehandshake", t_partial_getvalue)

    ok = sum(1 for _n, good, _d in results if good)
    print(f"\n{ok}/{len(results)} checks passed")
    audit("selftest", passed=ok, total=len(results))
    return 0 if ok == len(results) else 20


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="acth", description="activation helper for legacy iDevices",
        epilog="exit: 0 activated | 10 activatable | 11 baseband-rejected | "
               "12 iCloud-locked | 13 nonce/SEP wall | 14 no device | 20 error")
    p.add_argument("--version", action="version", version=f"acth {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("--backend", default="auto", choices=["auto", "builtin", "pm3", "libimd"])
        sp.add_argument("--udid", default=None)
        sp.add_argument("--debug", action="store_true")
        sp.add_argument("--json", action="store_true")

    sp = sub.add_parser("probe", help="read-only triage of the attached device")
    add_common(sp)
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("activate", help="run the online activation flow")
    add_common(sp)
    sp.add_argument("--commit", action="store_true",
                    help="actually submit the record (a dry run still asks the device for a "
                         "fresh activation-info, i.e. it consumes one nonce)")
    sp.add_argument("--capture", action="store_true", help="archive the record on success")
    sp.add_argument("--legacy", action="store_true",
                    help="skip the DRM session handshake and use CreateActivationInfoRequest")
    sp.set_defaults(func=cmd_activate)

    sp = sub.add_parser("capture", help="archive a record (live, or --record FILE)")
    add_common(sp)
    sp.add_argument("--record", default=None)
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("replay", help="analyse (and optionally submit) a record")
    add_common(sp)
    sp.add_argument("record")
    sp.add_argument("--offline", action="store_true", help="do not touch a device")
    sp.add_argument("--commit", action="store_true")
    sp.set_defaults(func=cmd_replay)

    sp = sub.add_parser("watch-restore", help="wait for post-restore enumeration, then activate")
    add_common(sp)
    sp.add_argument("--timeout", type=int, default=900)
    sp.add_argument("--interval", type=float, default=2.0)
    sp.add_argument("--commit", action="store_true")
    sp.add_argument("--capture", action="store_true")
    sp.set_defaults(func=cmd_watch_restore)

    sp = sub.add_parser("stitch", help="build activation_records tar for a forked idevicerestore")
    sp.add_argument("record")
    sp.add_argument("--ecid", default=None)
    sp.add_argument("-o", "--output", default=None)
    sp.set_defaults(func=cmd_stitch)

    sp = sub.add_parser("explain", help="long-form text for a verdict")
    sp.add_argument("verdict")
    sp.set_defaults(func=cmd_explain)

    sp = sub.add_parser("selftest", help="offline tests over tests/fixtures")
    sp.set_defaults(func=cmd_selftest)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    os.umask(0o077)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        eprint("\ninterrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
