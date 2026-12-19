#!/usr/bin/env python3
"""Offline tests for the authorized-STB provisioning tool.

The fixture is synthetic.  It never contacts an operator service and it is
not a real account or credential.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "iptv-provision.py"

try:
    from Crypto.Cipher import DES
except ImportError:
    try:
        from Cryptodome.Cipher import DES
    except ImportError:
        print("SKIP: pycryptodome is not installed")
        raise SystemExit(77)


spec = importlib.util.spec_from_file_location("iptv_provision", TOOL)
provision = importlib.util.module_from_spec(spec)
sys.modules["iptv_provision"] = provision
spec.loader.exec_module(provision)

UID = "100000000001"
STBID = "0123456789ABCDEF0123456789ABCDEF"
LAN = "192.0.2.10"
MAC_HEX = "020000000001"
STB_IP = "198.51.100.47"
EASIP = "203.0.113.86"
NETWORKID = "TEST-NET-47"
SERIAL = "TEST-SERIAL-47"
KEY = "13572468"
EQUIVALENT = "02462468"
EPG_IP = "192.0.2.20"
EPG_PORT = 33200
SOURCE_IP = "192.0.2.10"
SOURCE_PORT = 40000
CHALLENGE = "@@000000020261204120000123456789"
RANDOM = "48271056"
STBTYPE = "DEMO-BOX 47"
STB_UA = "ExampleTV/1.0 (Linux; Android 7.1; DEMO-BOX 47 Build/EXAMPLE) ExampleBrowser/1.0"
REFERER = (
    f"http://{EPG_IP}:8082/iptvepg/platform/getencrypttoken.jsp"
    f"?UserID={UID}&Action=Login&TerminalFlag=1&TerminalOsType=0"
    f"&STBID={STBID}&stbtype=DEMO-BOX%2047"
)


def authenticator() -> str:
    mac = ":".join(MAC_HEX[i : i + 2] for i in range(0, 12, 2))
    payload = "$".join((RANDOM, CHALLENGE, UID, STBID, LAN, mac, "", "CTC")).encode()
    pad = 8 - len(payload) % 8
    sealed = payload + bytes([pad]) * pad
    return DES.new(KEY.encode(), DES.MODE_ECB).encrypt(sealed).hex().upper()


def http_request() -> bytes:
    query = f"easip={EASIP}&ipVersion=4&networkid={NETWORKID}&serterminalno={SERIAL}"
    body = f"UserID={UID}&Authenticator={authenticator()}&StbIP={STB_IP}"
    head = (
        f"POST /iptvepg/platform/auth.jsp?{query} HTTP/1.1\r\n"
        f"Host: {EPG_IP}:{EPG_PORT}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"User-Agent: {STB_UA}\r\n"
        f"Referer: {REFERER}\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode()
    return head + body.encode()


def ipv4(value: str) -> bytes:
    return socket.inet_aton(value)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame(seq: int, flags: int, payload: bytes) -> bytes:
    src_mac = bytes.fromhex("020000000001")
    dst_mac = bytes.fromhex("020000000002")
    ethernet = dst_mac + src_mac + struct.pack("!H", 0x0800)
    tcp = struct.pack("!HHIIBBHHH", SOURCE_PORT, EPG_PORT, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = (
        bytes([0x45, 0])
        + struct.pack("!HHH", total, 1, 0x4000)
        + bytes([64, 6, 0, 0])
        + ipv4(SOURCE_IP)
        + ipv4(EPG_IP)
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ethernet + ip + tcp


def pcap_bytes() -> bytes:
    request = http_request()
    # Deliberately deliver the last TCP segment before the middle one and
    # after the first one.  The capture must reassemble by sequence number.
    first = request[:20]
    middle = request[20:120]
    last = request[120:]
    frames = [
        frame(1000, 0x02, b""),
        frame(1001, 0x18, first),
        frame(1001 + len(first) + len(middle), 0x18, last),
        frame(1001 + len(first), 0x18, middle),
    ]
    pcap = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, packet in enumerate(frames):
        pcap += struct.pack("<IIII", 1700000000 + index, 0, len(packet), len(packet))
        pcap += packet
    return bytes(pcap)


def values_from_config(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        assert sep, line
        assert key not in values, key
        values[key] = value
    return values


def invoke(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
        check=False,
    )


def test_interface_parsers() -> None:
    tcpdump = provision.parse_tcpdump_interfaces(
        "1.en0 [Up, Running, Connected]\n"
        "2.lo0 [Up, Running, Loopback]\n"
    )
    assert [item.name for item in tcpdump] == ["en0", "lo0"]
    assert tcpdump[0].flags == "Up, Running, Connected"
    windows = provision.parse_dumpcap_interfaces(
        "1. \\Device\\NPF_{00000000-0000-0000-0000-000000000000} (Ethernet)\n"
        "2. \\Device\\NPF_{11111111-1111-1111-1111-111111111111} "
        "(Intel(R) Ethernet Connection (2) I219-V)\n"
    )
    assert windows[0].number == 1 and windows[0].description == "Ethernet"
    assert windows[1].description == "Intel(R) Ethernet Connection (2) I219-V"
    assert provision.resolve_interface(tcpdump, "2").name == "lo0"
    assert provision.resolve_interface(tcpdump, "en0").name == "en0"

    # BSD loopback (DLT_NULL) and one 802.1Q tag must reach the same IPv4/TCP
    # parser as a normal Ethernet frame.
    ethernet = frame(7, 0x18, b"payload")
    inner = ethernet[14:]
    info = provision.frame_ipv4_tcp(struct.pack("<I", 2) + inner, 0)
    assert info is not None and info[4] == 7 and info[6] == b"payload"
    tagged = ethernet[:12] + struct.pack("!HH", 0x8100, 1) + ethernet[12:]
    info = provision.frame_ipv4_tcp(tagged, 1)
    assert info is not None and info[6] == b"payload"


def test_profile_validation() -> None:
    parsed = provision._message_from_buffer(bytearray(http_request()))
    assert parsed is not None
    headers, method, target, body, _ = parsed

    def rejected(new_headers: dict[str, str], new_target: str, fragment: str) -> None:
        try:
            provision._auth_request_from_http(
                new_headers, method, new_target, body
            )
        except provision.ProvisionError as exc:
            assert fragment in str(exc), (fragment, str(exc))
        else:
            raise AssertionError(f"accepted invalid profile: {fragment}")

    missing_ua = dict(headers)
    missing_ua.pop("user-agent")
    rejected(missing_ua, target, "User-Agent")

    missing_model = dict(headers)
    missing_model["referer"] = REFERER.replace("&stbtype=DEMO-BOX%2047", "")
    rejected(missing_model, target, "stbtype")

    # The Referer is not an authentication parameter.  Values copied into it
    # must not be used to reject an otherwise valid captured auth request.
    for old, new in (
        ("Action=Login", "Action=Other"),
        ("TerminalFlag=1", "TerminalFlag=0"),
        ("TerminalOsType=0", "TerminalOsType=1"),
    ):
        changed = dict(headers)
        changed["referer"] = REFERER.replace(old, new)
        accepted = provision._auth_request_from_http(changed, method, target, body)
        assert accepted is not None and accepted.stbtype == STBTYPE

    injected_ua = dict(headers)
    injected_ua["user-agent"] = "ExampleTV/1.0\r\nInjected: yes"
    rejected(injected_ua, target, "stb_ua")

    # ipVersion is not an authentication criterion; a different value must
    # not reject an otherwise valid captured auth request.
    other_version = provision._auth_request_from_http(
        headers, method, target.replace("ipVersion=4", "ipVersion=6"), body
    )
    assert other_version is not None


def test_end_to_end(pcap: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="iptv-provision-test-") as temporary:
        base = Path(temporary)
        config_dir = base / "config"
        config_dir.mkdir(mode=0o700)

        result = invoke(
            "--pcap",
            str(pcap),
            "--epg",
            f"{EPG_IP}:{EPG_PORT}",
            "--out-dir",
            str(config_dir),
            cwd=ROOT,
        )
        assert result.returncode == 0, result.stderr
        output = result.stdout + result.stderr
        for secret in (KEY, EQUIVALENT, UID, STBID, STBTYPE, STB_UA):
            assert secret not in output, secret

        target = config_dir / "user.conf"
        assert target.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(target.stat().st_mode) == 0o600
        values = values_from_config(target)
        assert values == {
            "user_id": UID,
            "stbid": STBID,
            "stbtype": STBTYPE,
            "stb_ua": STB_UA,
            "lan_ip": LAN,
            "mac": MAC_HEX,
            "stb_ip": STB_IP,
            "serterminalno": SERIAL,
            "easip": EASIP,
            "networkid": NETWORKID,
            "des_key": EQUIVALENT,
        }

        original = target.read_bytes()
        again = invoke(
            "--pcap",
            str(pcap),
            "--epg",
            f"{EPG_IP}:{EPG_PORT}",
            "--out-dir",
            str(config_dir),
            cwd=ROOT,
        )
        assert again.returncode != 0
        assert "已有非空 user.conf" in again.stderr
        assert target.read_bytes() == original

        other = base / "other"
        other.mkdir(mode=0o700)
        wrong_user = invoke(
            "--pcap",
            str(pcap),
            "--epg",
            f"{EPG_IP}:{EPG_PORT}",
            "--out-dir",
            str(other),
            "--user-id",
            "100000000002",
            cwd=ROOT,
        )
        assert wrong_user.returncode != 0
        assert "未找到目标账号" in wrong_user.stderr
        assert not (other / "user.conf").exists()


def test_file_permissions() -> None:
    if os.name != "posix":
        return
    with tempfile.TemporaryDirectory(prefix="iptv-provision-test-") as temporary:
        base = Path(temporary)
        config_dir = base / "config"
        config_dir.mkdir(mode=0o755)
        config_dir.chmod(0o755)
        pcap = base / "auth.pcap"
        pcap.write_bytes(pcap_bytes())
        result = invoke(
            "--pcap",
            str(pcap),
            "--epg",
            f"{EPG_IP}:{EPG_PORT}",
            "--out-dir",
            str(config_dir),
            cwd=ROOT,
        )
        assert result.returncode != 0
        assert "输出目录权限过宽" in result.stderr


def test_output_path_expansion() -> None:
    with tempfile.TemporaryDirectory(prefix="iptv-provision-home-") as temporary:
        fake_home = Path(temporary)
        with mock.patch.object(Path, "home", return_value=fake_home):
            assert provision._expand_output_path("~/aaa/") == fake_home / "aaa"
            assert provision._expand_output_path("~") == fake_home

    with mock.patch.object(
        Path, "expanduser", side_effect=RuntimeError("Could not determine home directory.")
    ):
        try:
            provision._expand_output_path("~someone/else")
        except provision.ProvisionError as exc:
            assert "绝对路径" in str(exc)
        else:
            raise AssertionError("expected a ProvisionError for an unresolvable ~ path")


def main() -> int:
    assert provision.recover_key(
        bytes.fromhex("00" * 8) + DES.new(KEY.encode(), DES.MODE_ECB).encrypt(provision.KNOWN_PLAINTEXT_BLOCK)
    ) == EQUIVALENT
    test_interface_parsers()
    test_profile_validation()
    with tempfile.TemporaryDirectory(prefix="iptv-provision-test-") as temporary:
        pcap = Path(temporary) / "auth.pcap"
        pcap.write_bytes(pcap_bytes())
        test_end_to_end(pcap)
    test_file_permissions()
    test_output_path_expansion()
    print("PASS: provisioning capture, key recovery, config output and guards")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
