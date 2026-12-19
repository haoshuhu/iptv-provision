#!/usr/bin/env python3
"""Generate this household's user.conf from an authorized STB auth flow.

The tool listens for the STB's HTTP POST to /iptvepg/platform/auth.jsp on one
selected capture interface, reassembles the TCP stream, reads the fields that
are sent in clear text, and recovers an 8-digit DES key from the Authenticator.
It never saves the captured traffic and never prints the recovered key.

DES ignores the low bit of every key byte.  The recovered value is therefore a
functionally equivalent 8-digit key, not necessarily the literal password
written in the STB.  The gateway uses it only as a DES key, so it produces the
same Authenticator.
"""

from __future__ import annotations

import argparse
import ctypes
import ipaddress
import itertools
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

try:
    from Crypto.Cipher import DES
except ImportError:  # Reported lazily so --help and --list still work.
    try:
        from Cryptodome.Cipher import DES
    except ImportError:
        DES = None

try:
    import resource
except ImportError:  # pragma: no cover - not available on Windows
    resource = None


DEFAULT_EPG = "10.2.36.20:33200"
AUTH_PATH = "/iptvepg/platform/auth.jsp"
GET_TOKEN_PATH = "/iptvepg/platform/getencrypttoken.jsp"
CHALLENGE_PREFIX = b"@@00000002"
# The second plaintext block is "$" plus the first seven challenge characters.
KNOWN_PLAINTEXT_BLOCK = b"$@@00000"
MAX_REQUEST = 64 * 1024
MAX_PENDING_SEGMENTS = 16
MAX_PENDING_BYTES = 64 * 1024
MAX_FLOWS = 128
CAPTURE_BUFSIZE = 65536

CONFIG_FIELDS = (
    "user_id",
    "stbid",
    "stbtype",
    "stb_ua",
    "lan_ip",
    "mac",
    "stb_ip",
    "serterminalno",
    "easip",
    "networkid",
    "des_key",
)


class ProvisionError(Exception):
    """An expected failure that is safe to show to the operator."""


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: int

    @property
    def packed(self) -> bytes:
        return socket.inet_pton(socket.AF_INET, self.address)

    def __str__(self) -> str:
        return f"{self.address}:{self.port}"


@dataclass(frozen=True)
class CaptureInterface:
    number: int
    name: str
    description: str = ""
    flags: str = ""
    addresses: tuple[str, ...] = ()

    def label(self) -> str:
        parts = [f"[{self.number}] {self.name}"]
        if self.description:
            parts.append(f"({self.description})")
        if self.addresses:
            parts.append("IPv4 " + ", ".join(self.addresses))
        if self.flags:
            parts.append(f"[{self.flags}]")
        return " ".join(parts)


@dataclass(frozen=True)
class CaptureBackend:
    kind: str
    executable: str

    @property
    def label(self) -> str:
        return Path(self.executable).name


@dataclass
class AuthRequest:
    user_id: str
    authenticator: bytes
    stb_ip: str
    easip: str
    networkid: str
    serterminalno: str
    stbtype: str
    stb_ua: str
    referer_user_id: Optional[str] = None
    referer_stbid: Optional[str] = None


@dataclass
class RecoveredProfile:
    values: dict[str, str]
    equivalent_key: bool = True


# ---------------------------------------------------------------------------
# Command-line helpers


def parse_endpoint(value: str) -> Endpoint:
    match = re.fullmatch(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})", value)
    if not match:
        raise ProvisionError("--epg 必须是 IPv4:端口，例如 10.2.36.20:33200")
    try:
        address = str(ipaddress.IPv4Address(match.group(1)))
    except ValueError as exc:
        raise ProvisionError("--epg 的 IPv4 地址无效") from exc
    port = int(match.group(2))
    if not 0 < port < 65536:
        raise ProvisionError("--epg 的端口无效")
    return Endpoint(address, port)


def validate_text(value: str, name: str, limit: int) -> str:
    if not value:
        raise ProvisionError(f"缺少 {name}")
    if len(value) >= limit:
        raise ProvisionError(f"{name} 过长")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise ProvisionError(f"{name} 只能包含不含空白的可打印 ASCII 字符")
    if "$" in value:
        raise ProvisionError(f"{name} 含协议分隔符")
    return value


def validate_profile_text(value: str, name: str, limit: int) -> str:
    """Validate a value replayed in an HTTP header or an encoded parameter."""
    if not value:
        raise ProvisionError(f"缺少 {name}")
    if len(value) >= limit:
        raise ProvisionError(f"{name} 过长")
    if value != value.strip():
        raise ProvisionError(f"{name} 不能有首尾空白")
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        raise ProvisionError(f"{name} 只能包含可打印 ASCII 字符")
    return value


def validate_ipv4(value: str, name: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ProvisionError(f"{name} 不是 IPv4 地址") from exc


def validate_mac(value: str) -> str:
    parts = value.split(":")
    if len(parts) != 6 or any(
        len(part) != 2 or any(c not in "0123456789abcdefABCDEF" for c in part)
        for part in parts
    ):
        raise ProvisionError("签名原文中的 MAC 格式无效")
    return "".join(parts).upper()


def validate_hex(value: str, name: str) -> bytes:
    if len(value) % 2 or not value:
        raise ProvisionError(f"{name} 不是有效的十六进制数据")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ProvisionError(f"{name} 不是有效的十六进制数据") from exc


def mask_id(value: str, keep: int = 4) -> str:
    if len(value) <= keep + 2:
        return "*" * len(value)
    return value[:keep] + "****" + value[-2:]


# ---------------------------------------------------------------------------
# DES recovery


def require_des() -> None:
    if DES is None:
        raise ProvisionError(
            "缺少 pycryptodome。请运行："
            f"{sys.executable} -m pip install pycryptodome"
        )


def iter_equivalent_keys() -> Iterator[str]:
    """Yield one representative of every decimal 8-byte DES key class.

    Every DES key byte loses its least-significant (parity) bit, so any digit
    pair (0,1), (2,3), (4,5), (6,7), (8,9) gives the same DES key.  The
    representatives below use only the even digit from each pair and cover the
    whole 10^8 password space with 5^8 = 390625 effective keys.
    """

    table = "02468"
    for digits in itertools.product(table, repeat=8):
        yield "".join(digits)


def recover_key(authenticator: bytes) -> str:
    require_des()
    if len(authenticator) < 16 or len(authenticator) % 8:
        raise ProvisionError("Authenticator 长度不符合 DES 分组要求")
    target_block = authenticator[8:16]
    for candidate in iter_equivalent_keys():
        if DES.new(candidate.encode("ascii"), DES.MODE_ECB).encrypt(
            KNOWN_PLAINTEXT_BLOCK
        ) == target_block:
            return candidate
    raise ProvisionError("没有匹配到 8 位十进制业务密钥")


def decrypt_authenticator(authenticator: bytes, key: str) -> str:
    require_des()
    cipher = DES.new(key.encode("ascii"), DES.MODE_ECB)
    padded = cipher.decrypt(authenticator)
    if not padded:
        raise ProvisionError("Authenticator 解密结果为空")
    pad = padded[-1]
    if not 1 <= pad <= 8 or padded[-pad:] != bytes([pad]) * pad:
        raise ProvisionError("Authenticator 填充无效，密钥不匹配")
    plain = padded[:-pad]
    try:
        text = plain.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProvisionError("Authenticator 解密后的内容不是 ASCII") from exc
    # Re-encrypt to verify the whole payload, not just the known block.
    if cipher.encrypt(plain + bytes([pad]) * pad) != authenticator:
        raise ProvisionError("Authenticator 复核失败")
    return text


# ---------------------------------------------------------------------------
# Interface discovery


def _find_executable(names: Iterable[str], extras: Iterable[str] = ()) -> Optional[str]:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for extra in extras:
        path = Path(extra)
        if path.is_file():
            return str(path)
    return None


def find_capture_backend() -> CaptureBackend:
    if os.name == "nt":
        program_files = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ]
        extras = []
        for root in program_files:
            if root:
                extras.append(str(Path(root) / "Wireshark" / "dumpcap.exe"))
        tshark = shutil.which("tshark")
        if tshark:
            extras.append(str(Path(tshark).with_name("dumpcap.exe")))
        found = _find_executable(("dumpcap",), extras)
        if not found:
            raise ProvisionError(
                "未找到 dumpcap。Windows 需要安装 Wireshark（含 Npcap），"
                "并以管理员身份运行 cmd"
            )
        return CaptureBackend("dumpcap", found)

    # On Unix tcpdump is the smallest dependency and is preinstalled on macOS.
    tcpdump = _find_executable(
        ("tcpdump",), ("/usr/sbin/tcpdump", "/usr/bin/tcpdump", "/sbin/tcpdump")
    )
    if tcpdump:
        return CaptureBackend("tcpdump", tcpdump)
    dumpcap = _find_executable(
        ("dumpcap",),
        (
            "/usr/bin/dumpcap",
            "/usr/sbin/dumpcap",
            "/opt/homebrew/bin/dumpcap",
            "/Applications/Wireshark.app/Contents/MacOS/dumpcap",
        ),
    )
    if dumpcap:
        return CaptureBackend("dumpcap", dumpcap)
    raise ProvisionError("未找到 tcpdump 或 dumpcap，无法抓包")


def _run_text(
    argv: list[str],
    timeout: float = 15,
    *,
    encoding: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ProvisionError("抓包工具不存在") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProvisionError("抓包工具列出接口超时") from exc


def parse_tcpdump_interfaces(text: str) -> list[CaptureInterface]:
    interfaces: list[CaptureInterface] = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+)\.(\S+)(?:\s+\[([^\]]*)\])?", line)
        if not match:
            continue
        interfaces.append(
            CaptureInterface(
                number=int(match.group(1)),
                name=match.group(2),
                flags=(match.group(3) or "").strip(),
            )
        )
    return interfaces


def parse_dumpcap_interfaces(text: str) -> list[CaptureInterface]:
    interfaces: list[CaptureInterface] = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if not match:
            continue
        rest = match.group(2)
        name, description = rest, ""
        if " (" in rest and rest.endswith(")"):
            name, description = rest.split(" (", 1)
            description = description[:-1]
        interfaces.append(
            CaptureInterface(
                number=int(match.group(1)),
                name=name.strip(),
                description=description.strip(),
            )
        )
    return interfaces


def _ifconfig_ipv4() -> dict[str, list[str]]:
    tool = shutil.which("ifconfig") or shutil.which("/sbin/ifconfig")
    if not tool:
        return {}
    proc = _run_text([tool, "-a"])
    if proc.returncode:
        return {}
    result: dict[str, list[str]] = {}
    current: Optional[str] = None
    for line in proc.stdout.splitlines():
        if line and not line[0].isspace() and ":" in line:
            current = line.split(":", 1)[0].strip()
            result.setdefault(current, [])
            continue
        if current:
            match = re.match(r"\s*inet\s+(\d+\.\d+\.\d+\.\d+)\b", line)
            if match:
                result[current].append(match.group(1))
    return result


def _macos_hardware_ports() -> dict[str, str]:
    if sys.platform != "darwin":
        return {}
    tool = shutil.which("networksetup")
    if not tool:
        return {}
    proc = _run_text([tool, "-listallhardwareports"])
    if proc.returncode:
        return {}
    result: dict[str, str] = {}
    port: Optional[str] = None
    for line in proc.stdout.splitlines():
        if line.startswith("Hardware Port:"):
            port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and port:
            device = line.split(":", 1)[1].strip()
            result[device] = port
            port = None
    return result


def list_interfaces(backend: CaptureBackend) -> list[CaptureInterface]:
    # dumpcap emits UTF-8 even when Python's locale encoding is a legacy
    # Windows code page (for example cp936).  Decode it explicitly so
    # non-ASCII adapter names such as "以太网" are usable for --iface.
    proc = _run_text(
        [backend.executable, "-D"],
        encoding="utf-8" if backend.kind == "dumpcap" else None,
    )
    if proc.returncode:
        message = (proc.stderr or proc.stdout).strip()
        raise ProvisionError(f"{backend.label} 无法列出接口：{message}")
    if backend.kind == "tcpdump":
        interfaces = parse_tcpdump_interfaces(proc.stdout)
    else:
        interfaces = parse_dumpcap_interfaces(proc.stdout)
    if not interfaces:
        raise ProvisionError(f"{backend.label} 没有返回可用的抓包接口")

    addresses = _ifconfig_ipv4()
    hardware = _macos_hardware_ports()
    enriched: list[CaptureInterface] = []
    for iface in interfaces:
        description = iface.description or hardware.get(iface.name, "")
        enriched.append(
            CaptureInterface(
                number=iface.number,
                name=iface.name,
                description=description,
                flags=iface.flags,
                addresses=tuple(addresses.get(iface.name, ())),
            )
        )
    return enriched


def print_interfaces(interfaces: Iterable[CaptureInterface], backend: CaptureBackend) -> None:
    print(f"抓包方式：{backend.label}")
    for iface in interfaces:
        print("  " + iface.label())


def resolve_interface(
    interfaces: list[CaptureInterface], value: str
) -> CaptureInterface:
    value = value.strip()
    if not value:
        raise ProvisionError("未选择抓包接口")
    if value.isdigit():
        wanted = int(value)
        for iface in interfaces:
            if iface.number == wanted:
                return iface
        raise ProvisionError("所选接口编号不在列表中")
    for iface in interfaces:
        if iface.name == value:
            return iface
    lowered = value.casefold()
    exact_description = [
        iface for iface in interfaces if iface.description.casefold() == lowered
    ]
    if len(exact_description) == 1:
        return exact_description[0]
    raise ProvisionError("找不到所选接口，请使用列表中的编号或名称")


def choose_interface(
    args: argparse.Namespace, backend: CaptureBackend
) -> CaptureInterface:
    interfaces = list_interfaces(backend)
    if args.iface:
        return resolve_interface(interfaces, args.iface)
    if not sys.stdin.isatty():
        raise ProvisionError("存在多个可能的网卡，请用 --iface 指定（可先 --list）")
    print_interfaces(interfaces, backend)
    for _ in range(3):
        try:
            answer = input("请选择抓包网卡编号或名称：").strip()
        except EOFError as exc:
            raise ProvisionError("未选择抓包网卡") from exc
        try:
            return resolve_interface(interfaces, answer)
        except ProvisionError as exc:
            print(str(exc), file=sys.stderr)
    raise ProvisionError("没有选择有效的抓包网卡")


# ---------------------------------------------------------------------------
# Packet capture input


class PcapStream:
    """Incremental classic-pcap parser.

    It accepts the byte stream written by `tcpdump -w -` and
    `dumpcap -F pcap -w -` and yields complete link-layer frames.
    """

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._endian: Optional[str] = None
        self._linktype: Optional[int] = None

    @property
    def linktype(self) -> Optional[int]:
        return self._linktype

    def feed(self, chunk: bytes) -> Iterator[bytes]:
        if not chunk:
            return
        self._buffer.extend(chunk)
        while True:
            if self._endian is None:
                if len(self._buffer) < 4:
                    return
                magic = bytes(self._buffer[:4])
                magics = {
                    b"\xd4\xc3\xb2\xa1": "<",
                    b"\xa1\xb2\xc3\xd4": ">",
                    b"\x4d\x3c\xb2\xa1": "<",
                    b"\xa1\xb2\x3c\x4d": ">",
                }
                if magic == b"\x0a\x0d\x0d\x0a":
                    raise ProvisionError(
                        "这是 pcapng 文件。请用 Wireshark 或 editcap 转为 pcap 后再试"
                    )
                self._endian = magics.get(magic)
                if self._endian is None:
                    raise ProvisionError("无法识别抓包文件格式")
                if len(self._buffer) < 24:
                    return
                _, _, _, _, _, _, network = struct.unpack_from(
                    self._endian + "IHHIIII", self._buffer, 0
                )
                self._linktype = network
                if network not in (0, 1, 12, 101, 113, 228, 276):
                    raise ProvisionError(
                        f"不支持的抓包链路类型 {network}；请选择 Ethernet 或回环网卡"
                    )
                del self._buffer[:24]
            if len(self._buffer) < 16:
                return
            _, _, captured, _ = struct.unpack_from(
                self._endian + "IIII", self._buffer, 0
            )
            if captured > 16 * 1024 * 1024:
                raise ProvisionError("抓包文件中的帧长度异常")
            if len(self._buffer) < 16 + captured:
                return
            frame = bytes(self._buffer[16 : 16 + captured])
            del self._buffer[: 16 + captured]
            yield frame


def pcap_link_offset(linktype: int, frame: bytes) -> Optional[int]:
    """Return the offset of the IPv4 header in a captured frame, if known."""

    if linktype in (12, 101, 228):  # RAW / raw IPv4 / IPv4
        return 0
    if linktype == 0:  # BSD loopback
        if len(frame) >= 4 and (frame[4] >> 4) == 4:
            return 4
        return None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        offset = 12
        ethertype = struct.unpack_from("!H", frame, offset)[0]
        pos = 14
        for _ in range(2):
            if ethertype in (0x8100, 0x88A8, 0x9100):
                if len(frame) < pos + 4:
                    return None
                ethertype = struct.unpack_from("!H", frame, pos + 2)[0]
                pos += 4
            else:
                break
        return pos if ethertype == 0x0800 else None
    if linktype == 113:  # Linux cooked (SLL)
        if len(frame) < 16:
            return None
        protocol = struct.unpack_from("!H", frame, 14)[0]
        return 16 if protocol == 0x0800 else None
    if linktype == 276:  # Linux cooked v2 (SLL2)
        if len(frame) < 20:
            return None
        protocol = struct.unpack_from("!H", frame, 0)[0]
        return 20 if protocol == 0x0800 else None
    return None


def frame_ipv4_tcp(
    frame: bytes, linktype: int
) -> Optional[tuple[str, str, int, int, int, int, bytes]]:
    """Return (src_ip, dst_ip, src_port, dst_port, seq, flags, payload)."""

    offset = pcap_link_offset(linktype, frame)
    if offset is None or len(frame) < offset + 20:
        return None
    ip = frame[offset:]
    version_ihl = ip[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl:
        return None
    total = struct.unpack_from("!H", ip, 2)[0]
    if total < ihl + 20 or total > len(ip):
        return None
    frag = struct.unpack_from("!H", ip, 6)[0]
    if frag & 0x3FFF:
        return None
    if ip[9] != 6:
        return None
    src_ip = socket.inet_ntoa(ip[12:16])
    dst_ip = socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:total]
    src_port, dst_port, seq = struct.unpack_from("!HHI", tcp, 0)
    doff = (tcp[12] >> 4) * 4
    if doff < 20 or len(tcp) < doff:
        return None
    payload = bytes(tcp[doff:])
    return src_ip, dst_ip, src_port, dst_port, seq, tcp[13], payload


# ---------------------------------------------------------------------------
# HTTP and TCP reassembly


def _ensure_bytes(value: str) -> bytes:
    return value.encode("ascii", "strict")


def _parse_form(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for pair in text.split("&"):
        if not pair:
            continue
        name, sep, value = pair.partition("=")
        if not sep:
            raise ProvisionError("表单参数格式无效")
        try:
            name = _unquote(name)
            value = _unquote(value)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProvisionError("表单参数编码无效") from exc
        if name in result:
            raise ProvisionError("表单参数重复")
        result[name] = value
    return result


def _unquote(value: str) -> str:
    # urllib is used only for standards-compliant percent decoding.  Reject
    # embedded NUL bytes so a value cannot silently shorten a config line.
    from urllib.parse import unquote_plus

    decoded = unquote_plus(value)
    if "\x00" in decoded:
        raise ValueError("NUL in form value")
    return decoded


def _parse_http_target(target: str) -> tuple[str, dict[str, str]]:
    from urllib.parse import urlsplit

    parsed = urlsplit(target)
    if not parsed.path.startswith("/"):
        raise ProvisionError("HTTP 请求目标格式无效")
    query = _parse_form(parsed.query) if parsed.query else {}
    return parsed.path, query


def _message_from_buffer(buffer: bytearray) -> Optional[tuple[dict[str, str], str, str, bytes, int]]:
    """Parse one complete request.

    Returns (headers, method, target, body, consumed) or None when more bytes
    are needed.  Raises ProvisionError when framing is malformed.
    """

    marker = buffer.find(b"\r\n\r\n")
    marker_len = 4
    if marker < 0:
        marker = buffer.find(b"\n\n")
        marker_len = 2
    if marker < 0:
        if len(buffer) > 32 * 1024:
            raise ProvisionError("HTTP 请求头过大")
        return None
    header_end = marker + marker_len
    try:
        head = bytes(buffer[:marker]).decode("latin-1")
    except UnicodeDecodeError as exc:  # latin-1 never fails, kept for clarity
        raise ProvisionError("HTTP 请求头无效") from exc
    lines = head.split("\r\n") if "\r\n" in head else head.split("\n")
    if not lines:
        raise ProvisionError("HTTP 请求为空")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        raise ProvisionError("HTTP 请求行无效")
    method, target = parts[0], parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise ProvisionError("HTTP 请求头无效")
        name = name.strip().lower()
        value = value.strip()
        if name in headers:
            if name == "content-length" and headers[name] != value:
                raise ProvisionError("HTTP Content-Length 重复且不一致")
            headers[name] = value
        else:
            headers[name] = value
    if "transfer-encoding" in headers:
        raise ProvisionError("不支持分块传输的 HTTP 请求")
    content_length = headers.get("content-length")
    if content_length is None:
        if method.upper() not in ("GET", "HEAD", "OPTIONS"):
            raise ProvisionError("HTTP 请求缺少 Content-Length")
        length = 0
    else:
        if not content_length.isdigit():
            raise ProvisionError("HTTP Content-Length 无效")
        length = int(content_length)
    if length > MAX_REQUEST:
        raise ProvisionError("HTTP 请求体过大")
    total = header_end + length
    if len(buffer) < total:
        return None
    body = bytes(buffer[total - length : total]) if length else b""
    return headers, method, target, body, total


def _auth_request_from_http(
    headers: dict[str, str], method: str, target: str, body: bytes
) -> Optional[AuthRequest]:
    path, query_fields = _parse_http_target(target)
    if path != AUTH_PATH or method.upper() != "POST":
        return None
    try:
        body_text = body.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProvisionError("auth.jsp 请求体不是 ASCII") from exc
    fields = _parse_form(body_text)
    for name in ("UserID", "Authenticator", "StbIP"):
        if not fields.get(name):
            raise ProvisionError(f"auth.jsp 缺少 {name}")
    user_id = validate_text(fields["UserID"], "UserID", 128)
    authenticator = validate_hex(fields["Authenticator"], "Authenticator")
    stb_ip = validate_ipv4(fields["StbIP"], "StbIP")
    for name in ("easip", "networkid", "serterminalno"):
        if not query_fields.get(name):
            raise ProvisionError(f"auth.jsp 缺少 {name}")
    easip = validate_ipv4(query_fields["easip"], "easip")
    networkid = validate_text(query_fields["networkid"], "networkid", 32)
    serterminalno = validate_text(
        query_fields["serterminalno"], "serterminalno", 32
    )
    user_agent = headers.get("user-agent")
    if not user_agent:
        raise ProvisionError("auth.jsp 缺少 User-Agent，无法生成机顶盒 UA")
    stb_ua = validate_profile_text(user_agent, "stb_ua", 512)

    referer_user_id: Optional[str] = None
    referer_stbid: Optional[str] = None
    referer = headers.get("referer")
    if not referer:
        raise ProvisionError("auth.jsp 缺少 Referer，无法读取机顶盒型号")
    from urllib.parse import urlsplit

    ref = urlsplit(referer)
    if ref.path != GET_TOKEN_PATH:
        raise ProvisionError("Referer 不是挑战请求地址")
    ref_fields = _parse_form(ref.query) if ref.query else {}
    if ref_fields.get("UserID"):
        referer_user_id = validate_text(ref_fields["UserID"], "Referer UserID", 128)
        if referer_user_id != user_id:
            raise ProvisionError("Referer 中的 UserID 与鉴权表单不一致")
    if ref_fields.get("STBID"):
        referer_stbid = validate_text(ref_fields["STBID"], "Referer STBID", 128)
    stbtype = ref_fields.get("stbtype")
    if not stbtype:
        raise ProvisionError("Referer 中缺少 stbtype，无法生成机顶盒型号")
    stbtype = validate_profile_text(stbtype, "stbtype", 128)

    return AuthRequest(
        user_id=user_id,
        authenticator=authenticator,
        stb_ip=stb_ip,
        easip=easip,
        networkid=networkid,
        serterminalno=serterminalno,
        stbtype=stbtype,
        stb_ua=stb_ua,
        referer_user_id=referer_user_id,
        referer_stbid=referer_stbid,
    )


def _seq_delta(a: int, b: int) -> int:
    delta = (a - b) & 0xFFFFFFFF
    return delta - 0x100000000 if delta >= 0x80000000 else delta


class TcpFlow:
    def __init__(self) -> None:
        self.next_seq: Optional[int] = None
        self.buffer = bytearray()
        self.pending: list[tuple[int, bytes]] = []
        self.failed = False

    def syn(self, seq: int) -> None:
        self.next_seq = (seq + 1) & 0xFFFFFFFF
        self.buffer.clear()
        self.pending.clear()
        self.failed = False

    def _append(self, data: bytes) -> None:
        if not data:
            return
        if len(self.buffer) + len(data) > MAX_REQUEST:
            raise ProvisionError("TCP 流超过单个鉴权请求上限")
        self.buffer.extend(data)
        assert self.next_seq is not None
        self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF

    def _consume(self) -> Optional[AuthRequest]:
        while True:
            parsed = _message_from_buffer(self.buffer)
            if parsed is None:
                return None
            headers, method, target, body, consumed = parsed
            del self.buffer[:consumed]
            request = _auth_request_from_http(headers, method, target, body)
            if request is not None:
                return request

    def add(self, seq: int, payload: bytes) -> Optional[AuthRequest]:
        if self.failed:
            return None
        if self.next_seq is None:
            self.next_seq = seq
        delta = _seq_delta(seq, self.next_seq)
        if delta < 0:
            overlap = -delta
            if overlap >= len(payload):
                return None
            payload = payload[overlap:]
            delta = 0
        if delta > 0:
            if len(payload) > MAX_PENDING_BYTES or len(self.pending) >= MAX_PENDING_SEGMENTS:
                # A gap that cannot be represented means this flow cannot be
                # trusted.  It may simply be an unrelated connection on the
                # platform port, so discard this flow rather than the session.
                self.failed = True
                return None
            self.pending.append((seq, payload))
            self.pending.sort(key=lambda item: _seq_delta(item[0], self.next_seq or 0))
            return None
        self._append(payload)
        self._flush_pending()
        return self._consume()

    def _flush_pending(self) -> None:
        if self.next_seq is None:
            return
        progressed = True
        while progressed and self.pending:
            progressed = False
            self.pending.sort(key=lambda item: _seq_delta(item[0], self.next_seq))
            for index, (seq, payload) in enumerate(self.pending):
                delta = _seq_delta(seq, self.next_seq)
                if delta > 0:
                    break
                overlap = -delta
                if overlap < len(payload):
                    self._append(payload[overlap:])
                    progressed = True
                self.pending.pop(index)
                break


class AuthSession:
    def __init__(self, endpoint: Endpoint, target_user: Optional[str]) -> None:
        self.endpoint = endpoint
        self.target_user = target_user
        self.flows: dict[tuple[str, int, str, int], TcpFlow] = {}
        self.request: Optional[AuthRequest] = None

    def feed(self, frame: bytes, linktype: int) -> Optional[AuthRequest]:
        if self.request is not None:
            return self.request
        packet = frame_ipv4_tcp(frame, linktype)
        if packet is None:
            return None
        src_ip, dst_ip, src_port, dst_port, seq, flags, payload = packet
        if dst_ip != self.endpoint.address or dst_port != self.endpoint.port:
            return None
        key = (src_ip, src_port, dst_ip, dst_port)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= MAX_FLOWS:
                # Drop the oldest unrelated flow.  Only the current selected
                # platform port is eligible, so this list stays small.
                self.flows.pop(next(iter(self.flows)))
            flow = TcpFlow()
            self.flows[key] = flow
        if flags & 0x02:  # SYN
            flow.syn(seq)
            return None
        if not payload:
            return None
        request = flow.add(seq, payload)
        if request is None:
            return None
        if self.target_user is not None and request.user_id != self.target_user:
            # A valid auth request for another account was seen; it is not
            # this tool's target and must not be used to generate config.
            return None
        self.request = request
        return request


# ---------------------------------------------------------------------------
# Profile validation and file output


def recover_profile(request: AuthRequest) -> RecoveredProfile:
    key = recover_key(request.authenticator)
    plain = decrypt_authenticator(request.authenticator, key)
    fields = plain.split("$")
    if len(fields) != 8:
        raise ProvisionError("Authenticator 明文字段数量不正确")
    rnd, challenge, user_id, stbid, lan_ip, mac, empty, suffix = fields
    if not (len(rnd) == 8 and rnd.isdigit()):
        raise ProvisionError("签名原文中的随机数格式不正确")
    if (
        len(challenge) != 32
        or not challenge.startswith(CHALLENGE_PREFIX.decode("ascii"))
    ):
        raise ProvisionError("签名原文中的挑战格式不正确")
    if suffix != "CTC" or empty != "":
        raise ProvisionError("签名原文的固定后缀不正确")
    if user_id != request.user_id:
        raise ProvisionError("签名中的 UserID 与明文 UserID 不一致，拒绝生成配置")
    if request.referer_stbid is not None and request.referer_stbid != stbid:
        raise ProvisionError("签名中的 STBID 与 Referer 不一致，拒绝生成配置")
    validate_text(user_id, "user_id", 128)
    validate_text(stbid, "stbid", 128)
    stbtype = validate_profile_text(request.stbtype, "stbtype", 128)
    stb_ua = validate_profile_text(request.stb_ua, "stb_ua", 512)
    lan_ip = validate_ipv4(lan_ip, "lan_ip")
    mac_hex = validate_mac(mac)
    if request.referer_stbid is not None:
        validate_text(request.referer_stbid, "STBID", 128)
    values = {
        "user_id": user_id,
        "stbid": stbid,
        "stbtype": stbtype,
        "stb_ua": stb_ua,
        "lan_ip": lan_ip,
        "mac": mac_hex,
        "stb_ip": validate_ipv4(request.stb_ip, "stb_ip"),
        "serterminalno": validate_text(
            request.serterminalno, "serterminalno", 32
        ),
        "easip": validate_ipv4(request.easip, "easip"),
        "networkid": validate_text(request.networkid, "networkid", 32),
        "des_key": key,
    }
    return RecoveredProfile(values=values)


def _render_config(values: dict[str, str]) -> bytes:
    lines = [
        "# 天津联通 IPTV 本机私有配置",
        "# 由 iptv-provision 从本户获授权机顶盒的首次鉴权请求生成。",
        "# 含业务密钥、机顶盒型号和 UA，仅限本机使用；不要上传、转发或提交到版本库。",
        "# DES 会忽略密钥每字节的最低位；des_key 是可完成同一鉴权的等价 8 位密钥。",
    ]
    for name in CONFIG_FIELDS:
        lines.append(f"{name}={values[name]}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _is_pristine_config(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            return False
        _, value = line.split("=", 1)
        if value.strip():
            return False
    return True


def _check_unix_directory(path: Path) -> int:
    st = path.lstat()
    if not os.path.isdir(path) or path.is_symlink():
        raise ProvisionError("输出路径不是普通目录")
    if os.name == "posix" and st.st_mode & 0o077:
        raise ProvisionError("输出目录权限过宽，请先执行 chmod 0700 输出目录")
    if os.name == "posix" and st.st_uid not in (os.geteuid(), 0):
        raise ProvisionError("输出目录不属于当前用户")
    if os.name == "posix" and os.geteuid() != 0 and st.st_uid != os.geteuid():
        raise ProvisionError("输出目录不属于当前用户")
    return st.st_uid


def _expand_output_path(raw: str) -> Path:
    """Expand ~/... ourselves so a failed stdin lookup cannot crash the run."""
    if raw == "~" or (len(raw) > 1 and raw[0] == "~" and raw[1] in "/\\"):
        try:
            home = Path.home()
        except RuntimeError as exc:
            raise ProvisionError(
                "无法确定用户主目录，请直接输入绝对路径作为输出目录"
            ) from exc
        rest = raw[2:].lstrip("/\\")
        return home / rest if rest else home
    try:
        return Path(raw).expanduser()
    except RuntimeError as exc:
        raise ProvisionError(
            f"无法展开输出目录 {raw!r} 中的 ~，请直接输入绝对路径"
            "（例如 /Users/<用户名>/aaa）"
        ) from exc


def prepare_output_dir(raw: str, replace: bool) -> tuple[Path, int]:
    original = _expand_output_path(raw)
    if original.is_symlink():
        raise ProvisionError("输出目录不能是符号链接")
    path = original if original.is_absolute() else (Path.cwd() / original)
    path = path.resolve()
    if path.exists() or path.is_symlink():
        owner = _check_unix_directory(path)
    else:
        try:
            if os.name == "posix":
                path.mkdir(parents=True, mode=0o700)
            else:
                # Python 3.12.10+ translates a non-default mode into an
                # explicit Windows DACL.  When the tool was started elevated,
                # its owner becomes BUILTIN\Administrators and the normal
                # account is left without access to its own output directory.
                # Inherit the profile directory's ACL on Windows instead.
                path.mkdir(parents=True)
        except OSError as exc:
            raise ProvisionError("无法创建输出目录") from exc
        if os.name == "posix":
            try:
                os.chmod(path, 0o700)
            except OSError as exc:
                raise ProvisionError("无法设置输出目录权限") from exc
        owner = _check_unix_directory(path)
    target = path / "user.conf"
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ProvisionError("目标 user.conf 不是普通文件或为符号链接")
    if target.exists() and not replace:
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ProvisionError("无法读取已有 user.conf") from exc
        if not _is_pristine_config(text):
            raise ProvisionError(
                "输出目录中已有非空 user.conf；确认覆盖请加 --replace，"
                "或改用其它 --out-dir"
            )
    return path, owner


def write_user_conf(out_dir: Path, owner: int, data: bytes) -> Path:
    target = out_dir / "user.conf"
    fd, temporary = tempfile.mkstemp(prefix=".user.conf.", dir=out_dir)
    temp_path = Path(temporary)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix" and os.geteuid() == 0 and owner != 0:
            os.chown(temp_path, owner, -1)
        os.replace(temp_path, target)
        try:
            dir_fd = os.open(out_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise
    return target


# ---------------------------------------------------------------------------
# Live capture


def capture_argv(backend: CaptureBackend, iface: CaptureInterface, endpoint: Endpoint) -> list[str]:
    bpf = f"tcp and dst host {endpoint.address} and dst port {endpoint.port}"
    if backend.kind == "tcpdump":
        return [
            backend.executable,
            "-i",
            iface.name,
            "-n",
            "-s",
            "0",
            "-U",
            "-w",
            "-",
            bpf,
        ]
    return [
        backend.executable,
        "-i",
        iface.name,
        "-f",
        bpf,
        "-F",
        "pcap",
        "-w",
        "-",
    ]


def _capture_prefix(no_sudo: bool) -> list[str]:
    if os.name != "posix" or os.geteuid() == 0 or no_sudo:
        return []
    sudo = shutil.which("sudo")
    if not sudo:
        raise ProvisionError(
            "抓包需要管理员权限。请以 root 运行，或在系统提供 sudo 后再试"
        )
    return [sudo]


def _is_windows_admin() -> bool:
    if os.name != "nt":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def capture_live(
    backend: CaptureBackend,
    iface: CaptureInterface,
    endpoint: Endpoint,
    target_user: Optional[str],
    timeout: int,
    no_sudo: bool,
) -> AuthRequest:
    if os.name == "nt" and not _is_windows_admin():
        raise ProvisionError("Windows 抓包需要管理员权限，请以管理员身份运行 cmd")
    argv = _capture_prefix(no_sudo) + capture_argv(backend, iface, endpoint)
    if os.name == "posix" and os.geteuid() != 0 and not no_sudo:
        print("抓包进程需要管理员权限；如出现 sudo 密码提示，请输入当前用户密码。")
    print(f"正在监视 {iface.name}（仅本机发往 {endpoint} 的 TCP）...", flush=True)
    if timeout:
        print(f"请在 {timeout} 秒内触发目标机顶盒重新鉴权；按 Ctrl-C 取消。", flush=True)
    else:
        print("请触发目标机顶盒重新鉴权；按 Ctrl-C 取消。", flush=True)

    # stderr remains attached to the terminal so a sudo password prompt can be
    # answered.  The captured pcap bytes are read from stdout and never stored.
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=None,
            bufsize=0,
        )
    except FileNotFoundError as exc:
        raise ProvisionError(f"无法启动抓包工具 {backend.executable}") from exc

    chunks: "queue.Queue[Optional[bytes]]" = queue.Queue(maxsize=64)

    def reader() -> None:
        try:
            while True:
                chunk = proc.stdout.read(capture_bufsize())
                if not chunk:
                    break
                chunks.put(chunk)
        except BaseException:
            pass
        finally:
            try:
                chunks.put(None)
            except BaseException:
                pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    session = AuthSession(endpoint, target_user)
    pcap = PcapStream()
    started = time.monotonic()
    deadline = started + timeout if timeout else None
    found: Optional[AuthRequest] = None
    ended = False
    try:
        while found is None:
            if deadline is not None and time.monotonic() >= deadline:
                break
            wait = 0.2
            if deadline is not None:
                wait = max(0.0, min(wait, deadline - time.monotonic()))
            try:
                item = chunks.get(timeout=wait)
            except queue.Empty:
                if proc.poll() is not None:
                    ended = True
                    break
                continue
            if item is None:
                ended = True
                break
            for frame in pcap.feed(item):
                if pcap.linktype is None:
                    continue
                found = session.feed(frame, pcap.linktype)
                if found is not None:
                    break
    finally:
        close_proc(proc)
        thread.join(timeout=2)
    if found is not None:
        return found
    if ended:
        raise ProvisionError("抓包进程提前退出，请检查管理员权限、接口和 Npcap 安装")
    raise ProvisionError("超时，未捕获到目标账号的 auth.jsp 请求")


def capture_bufsize() -> int:
    # Tcpdump may produce a large burst of packets on a busy port.  A bounded
    # pipe buffer keeps memory use low; the reader thread applies backpressure.
    return CAPTURE_BUFSIZE


def close_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


# ---------------------------------------------------------------------------
# pcap files


def capture_from_pcap(
    packet_file: str, endpoint: Endpoint, target_user: Optional[str]
) -> AuthRequest:
    try:
        handle = open(packet_file, "rb")
    except OSError as exc:
        raise ProvisionError("无法打开 pcap 文件") from exc
    pcap = PcapStream()
    session = AuthSession(endpoint, target_user)
    found: Optional[AuthRequest] = None
    try:
        while found is None:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            for frame in pcap.feed(chunk):
                if pcap.linktype is None:
                    continue
                found = session.feed(frame, pcap.linktype)
                if found is not None:
                    break
    finally:
        handle.close()
    if found is None:
        raise ProvisionError("抓包文件中未找到目标账号的 auth.jsp 请求")
    return found


# ---------------------------------------------------------------------------
# Main


def default_output_dir() -> Path:
    if os.name == "nt":
        return Path.home() / "iptv-gateway"
    return Path.home() / ".config" / "iptv-gateway"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "从本户已授权机顶盒的鉴权请求生成 user.conf。"
            "程序只读取发往 EPG 的 auth.jsp 请求，不保存原始抓包。"
        ),
        epilog=(
            "DES 会忽略密钥每字节的最低位，因此写出的 des_key 是可完成同一"
            "鉴权的 8 位等价密钥，不一定是机顶盒里的字面密码。"
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--iface", help="抓包网卡编号或名称；省略时交互选择")
    source.add_argument("--pcap", help="读取已有经典 pcap 文件，不进行实时抓包")
    parser.add_argument("--list", action="store_true", help="列出可用网卡后退出")
    parser.add_argument("--user-id", help="只接受该 UserID 的鉴权请求（推荐）")
    parser.add_argument("--out-dir", help="user.conf 输出目录（需为私有目录）")
    parser.add_argument("--replace", action="store_true", help="允许覆盖非空 user.conf")
    parser.add_argument(
        "--epg",
        default=DEFAULT_EPG,
        help=f"EPG 抓包过滤地址，默认 {DEFAULT_EPG}",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="实时抓包等待秒数，0 表示一直等，默认 120",
    )
    parser.add_argument("--no-sudo", action="store_true", help="不自动使用 sudo")
    return parser


def resolve_output_dir(args: argparse.Namespace) -> tuple[Path, int]:
    if args.out_dir:
        return prepare_output_dir(args.out_dir, args.replace)
    if not sys.stdin.isatty():
        raise ProvisionError("请用 --out-dir 指定私有输出目录")
    default = default_output_dir()
    print(f"默认输出目录：{default}")
    for _ in range(3):
        try:
            answer = input(
                "输出目录（直接回车使用默认值；已有非空 user.conf 时需另选）："
            ).strip()
        except EOFError as exc:
            raise ProvisionError("未指定输出目录") from exc
        try:
            return prepare_output_dir(answer or str(default), args.replace)
        except ProvisionError as exc:
            print(str(exc), file=sys.stderr)
    raise ProvisionError("没有选择有效的输出目录")


def main(argv: Optional[list[str]] = None) -> int:
    # A legacy Windows console code page cannot encode every adapter name.
    # Never let an operator-facing status line fail the capture because of it.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="replace")
            except (OSError, ValueError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout < 0:
        parser.error("--timeout 不能为负数")
    if args.user_id:
        validate_text(args.user_id, "user_id", 128)
    endpoint = parse_endpoint(args.epg)

    if args.list:
        backend = find_capture_backend()
        print_interfaces(list_interfaces(backend), backend)
        return 0

    require_des()

    if args.pcap:
        prepare_dir, prepare_owner = resolve_output_dir(args)
        request = capture_from_pcap(args.pcap, endpoint, args.user_id)
    else:
        backend = find_capture_backend()
        iface = choose_interface(args, backend)
        print(
            f"已选择接口 {iface.name}"
            + (f"（{iface.description}）" if iface.description else "")
        )
        # Validate the destination before starting a capture that could last
        # for minutes.  --list exits before this point and is never blocked by
        # an existing user.conf.
        prepare_dir, prepare_owner = resolve_output_dir(args)
        request = capture_live(
            backend,
            iface,
            endpoint,
            args.user_id,
            args.timeout,
            args.no_sudo,
        )

    print(
        "已捕获鉴权请求：账号 "
        + mask_id(request.user_id)
        + "，正在本地匹配 8 位业务密钥并提取型号/UA..."
    )
    profile = recover_profile(request)
    data = _render_config(profile.values)
    target = write_user_conf(prepare_dir, prepare_owner, data)
    suffix = "（权限 0600）" if os.name == "posix" else ""
    print(f"已生成 {target}{suffix}")
    print("des_key 是可完成同一鉴权的 DES 等价 8 位密钥；请用网关 check 验证。")
    return 0


if __name__ == "__main__":
    if resource is not None:
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass
    try:
        raise SystemExit(main())
    except ProvisionError as exc:
        print(f"失败：{exc}", file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        raise SystemExit(130)
