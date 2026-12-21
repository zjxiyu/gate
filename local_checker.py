#!/usr/bin/env python3
"""本地 SSTP 检测兜底（自研实现，不依赖 Cloudflare Worker 额度）。

背景：2026-12-21 Cloudflare 免费额度打满，check 检测服务与订阅面板
同返 404，流水线整轮无产出。本模块在 Actions runner 本机起一个只监听
127.0.0.1 的 HTTP 检测服务，接口与原 Worker 同形：

    GET /check?sstp=vpn:vpn@<host>:<port>
    -> {"success": bool, "responseTime": ms, "colo": null,
        "exit": {...iplocate 形状...} | "error": "..."}

检测本体按 SSTP/PPP 标准协议自研：TLS 外层 + SSTP_DUPLEX_POST 握手，
PPP LCP/PAP/IPCP 拿到分配 IP，再在 PPP 内手工跑一条 TCP 连接到
www.iplocate.io:443，TLS 查出口 IP/ASN/住宅标记，与 Worker 判定口径一致。
只用标准库，runner 自带 Python 即可，无公开接口、无需鉴权。
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

TARGET_HOST = "www.iplocate.io"
TARGET_PORT = 443
_TCP_MSS = 1100


class CheckError(Exception):
    """单节点检测失败（节点问题，不是检测服务问题）。"""


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _parse_options(payload: bytes) -> list[tuple[int, bytes]]:
    options: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 2 <= len(payload):
        opt_type, opt_len = payload[offset], payload[offset + 1]
        if opt_len < 2 or offset + opt_len > len(payload):
            break
        options.append((opt_type, payload[offset + 2 : offset + opt_len]))
        offset += opt_len
    return options


class _SstpTunnel:
    """一条 SSTP 隧道：握手后提供 PPP 内 TCP 字节流。"""

    def __init__(self, host: str, port: int, username: str, password: str, deadline: float):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.deadline = deadline
        self.sock: ssl.SSLSocket | None = None
        self.buf = bytearray()
        self.ppp_id = 1
        self.assigned_ip: str | None = None
        # PPP 内 TCP 状态
        self.src_port = 10000 + secrets.randbelow(50000)
        self.seq = secrets.randbits(32)
        self.ack = 0
        self.snd_una = self.seq
        self.unacked = bytearray()  # 已发送未确认的字节（seq 起点 = snd_una）
        self.last_send = 0.0
        self.recv_buf = bytearray()
        self.ooo: dict[int, bytes] = {}
        self.fin_received = False
        self.dst_ip: str | None = None

    # -- 底层读写 ---------------------------------------------------------
    def _remaining(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise CheckError("SSTP check timed out")
        return left

    def _fill(self, need: int) -> None:
        assert self.sock is not None
        while len(self.buf) < need:
            self.sock.settimeout(self._remaining())
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError) as exc:
                raise CheckError("SSTP read timed out") from exc
            except OSError as exc:
                raise CheckError(f"SSTP socket error: {exc}") from exc
            if not chunk:
                raise CheckError("SSTP socket closed")
            self.buf += chunk

    def _read_exact(self, length: int) -> bytes:
        self._fill(length)
        out = bytes(self.buf[:length])
        del self.buf[:length]
        return out

    def _read_line(self) -> str:
        while True:
            idx = self.buf.find(b"\n")
            if idx >= 0:
                line = bytes(self.buf[:idx]).rstrip(b"\r")
                del self.buf[: idx + 1]
                return line.decode("latin-1")
            self._fill(len(self.buf) + 1)

    def _send(self, data: bytes) -> None:
        assert self.sock is not None
        self.sock.settimeout(self._remaining())
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise CheckError(f"SSTP write failed: {exc}") from exc

    # -- SSTP / PPP 组包 ---------------------------------------------------
    @staticmethod
    def _data_packet(ppp_frame: bytes) -> bytes:
        length = 6 + len(ppp_frame)
        return struct.pack(">BBH", 0x10, 0x00, 0x8000 | length) + b"\xff\x03" + ppp_frame

    @staticmethod
    def _control_packet(msg_type: int, attrs: list[tuple[int, bytes]]) -> bytes:
        body = b"".join(
            struct.pack(">BBH", 0, attr_id, 4 + len(data)) + data for attr_id, data in attrs
        )
        return struct.pack(">BBHHH", 0x10, 0x01, 0x8000 | (8 + len(body)), msg_type, len(attrs)) + body

    def _ppp_configure(self, protocol: int, code: int, options: list[tuple[int, bytes]]) -> bytes:
        body = b"".join(bytes([t, 2 + len(d)]) + d for t, d in options)
        frame = struct.pack(">HBBH", protocol, code, self.ppp_id, 4 + len(body)) + body
        self.ppp_id = (self.ppp_id + 1) & 0xFF or 1
        return frame

    def _pap_request(self) -> bytes:
        user = self.username.encode()
        pw = self.password.encode()
        body = bytes([len(user)]) + user + bytes([len(pw)]) + pw
        frame = struct.pack(">HBBH", 0xC023, 1, self.ppp_id, 4 + len(body)) + body
        self.ppp_id = (self.ppp_id + 1) & 0xFF or 1
        return frame

    def _read_packet(self) -> tuple[bool, bytes]:
        header = self._read_exact(4)
        length = struct.unpack(">H", header[2:4])[0] & 0x0FFF
        if length < 4:
            raise CheckError("invalid SSTP packet length")
        body = self._read_exact(length - 4) if length > 4 else b""
        return bool(header[1] & 1), body

    @staticmethod
    def _parse_ppp(body: bytes) -> tuple[int, int, int, bytes] | None:
        offset = 2 if body[:2] == b"\xff\x03" else 0
        if len(body) - offset < 2:
            return None
        protocol = struct.unpack(">H", body[offset : offset + 2])[0]
        if protocol == 0x0021:  # IP
            return protocol, 0, 0, body[offset + 2 :]
        if len(body) - offset < 6:
            return None
        return protocol, body[offset + 2], body[offset + 3], body[offset + 6 :]

    # -- 握手 ---------------------------------------------------------------
    def connect(self) -> str:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((self.host, self.port), timeout=self._remaining())
        server_hostname = None if _is_ip(self.host) else self.host
        try:
            self.sock = ctx.wrap_socket(raw, server_hostname=server_hostname)
        except OSError as exc:
            raw.close()
            raise CheckError(f"SSTP TLS failed: {exc}") from exc

        host_header = self.host if self.port == 443 else f"{self.host}:{self.port}"
        correlation = secrets.token_hex(16)
        correlation = (
            f"{correlation[:8]}-{correlation[8:12]}-{correlation[12:16]}-"
            f"{correlation[16:20]}-{correlation[20:]}"
        )
        http_req = (
            "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Content-Length: 18446744073709551615\r\n"
            f"SSTPCORRELATIONID: {{{correlation}}}\r\n\r\n"
        ).encode()
        self._send(
            http_req
            + self._control_packet(0x0001, [(1, struct.pack(">H", 1))])
            + self._data_packet(
                self._ppp_configure(0xC021, 1, [(1, struct.pack(">H", 1500))])
            )
        )
        status = self._read_line()
        while self._read_line() != "":
            pass
        parts = status.split()
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise CheckError(f"SSTP HTTP handshake failed: {status or 'invalid status'}")

        local_lcp_acked = peer_lcp_acked = False
        pap_required = pap_sent = pap_done = False
        ipcp_started = ipcp_done = False

        def maybe_pap() -> None:
            nonlocal pap_sent
            if local_lcp_acked and peer_lcp_acked and pap_required and not pap_sent:
                self._send(self._data_packet(self._pap_request()))
                pap_sent = True

        def maybe_ipcp() -> None:
            nonlocal ipcp_started
            if (
                local_lcp_acked
                and peer_lcp_acked
                and not ipcp_started
                and not (pap_required and not pap_done)
            ):
                self._send(
                    self._data_packet(self._ppp_configure(0x8021, 1, [(3, b"\x00\x00\x00\x00")]))
                )
                ipcp_started = True

        for _ in range(60):
            if ipcp_done:
                break
            is_control, body = self._read_packet()
            if is_control:
                continue
            parsed = self._parse_ppp(body)
            if not parsed:
                continue
            protocol, code, _ident, payload = parsed
            if protocol == 0xC021:  # LCP
                if code == 1:  # Configure-Request
                    for opt_type, opt_data in _parse_options(payload):
                        if opt_type == 3 and len(opt_data) >= 2:
                            auth = struct.unpack(">H", opt_data[:2])[0]
                            if auth != 0xC023:
                                raise CheckError(
                                    f"unsupported PPP auth protocol 0x{auth:04x}"
                                )
                            pap_required = True
                    ack = bytearray(body[2:] if body[:2] == b"\xff\x03" else body)
                    ack[2] = 2
                    self._send(self._data_packet(bytes(ack)))
                    peer_lcp_acked = True
                    maybe_pap()
                    maybe_ipcp()
                elif code == 2:  # Configure-Ack
                    local_lcp_acked = True
                    maybe_pap()
                    maybe_ipcp()
                elif code in (3, 4):  # Nak / Reject：去掉 MRU 重发
                    self._send(self._data_packet(self._ppp_configure(0xC021, 1, [])))
                elif code == 9:  # Echo-Request -> Echo-Reply
                    reply = bytearray(body[2:] if body[:2] == b"\xff\x03" else body)
                    reply[2] = 10
                    self._send(self._data_packet(bytes(reply)))
                elif code == 5:  # Terminate-Request
                    raise CheckError("SSTP LCP terminated by server")
            elif protocol == 0xC023:  # PAP
                if code == 2:
                    pap_done = True
                    maybe_ipcp()
                elif code == 3:
                    raise CheckError("SSTP PAP authentication failed")
            elif protocol == 0x8021:  # IPCP
                if code == 1:
                    ack = bytearray(body[2:] if body[:2] == b"\xff\x03" else body)
                    ack[2] = 2
                    self._send(self._data_packet(bytes(ack)))
                    maybe_ipcp()
                elif code == 3:  # Nak：带上分配的地址重发
                    for opt_type, opt_data in _parse_options(payload):
                        if opt_type == 3 and len(opt_data) == 4:
                            self.assigned_ip = socket.inet_ntoa(opt_data)
                            self._send(
                                self._data_packet(
                                    self._ppp_configure(0x8021, 1, [(3, opt_data)])
                                )
                            )
                            ipcp_started = True
                elif code == 2:  # Ack
                    for opt_type, opt_data in _parse_options(payload):
                        if opt_type == 3 and len(opt_data) == 4:
                            self.assigned_ip = socket.inet_ntoa(opt_data)
                    ipcp_done = True
        if not self.assigned_ip:
            raise CheckError("SSTP did not assign an IPv4 address")
        return self.assigned_ip

    # -- PPP 内 TCP ---------------------------------------------------------
    def _tcp_frame(self, flags: int, payload: bytes = b"", seq: int | None = None) -> bytes:
        assert self.assigned_ip and self.dst_ip
        src = socket.inet_aton(self.assigned_ip)
        dst = socket.inet_aton(self.dst_ip)
        tcp_len = 20 + len(payload)
        ip_len = 20 + tcp_len
        ip_header = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, ip_len, secrets.randbelow(65536), 0x4000, 64, 6, 0, src, dst
        )
        ip_header = ip_header[:10] + struct.pack(">H", _checksum(ip_header)) + ip_header[12:]
        tcp_header = struct.pack(
            ">HHIIBBHHH",
            self.src_port,
            TARGET_PORT,
            (self.seq if seq is None else seq) & 0xFFFFFFFF,
            self.ack & 0xFFFFFFFF,
            0x50,
            flags,
            65535,
            0,
            0,
        )
        pseudo = src + dst + struct.pack(">BBH", 0, 6, tcp_len)
        tcp_header = (
            tcp_header[:16]
            + struct.pack(">H", _checksum(pseudo + tcp_header + payload))
            + tcp_header[18:]
        )
        return self._data_packet(b"\x00\x21" + ip_header + tcp_header + payload)

    def _handle_ip_packet(self, packet: bytes) -> None:
        if len(packet) < 40 or packet[9] != 6:
            if os.environ.get("LOCAL_CHECK_DEBUG"):
                print(f"[ip-skip] len={len(packet)} proto={packet[9] if len(packet) > 9 else '?'}", flush=True)
            return
        ihl = (packet[0] & 0x0F) * 4
        if len(packet) < ihl + 20:
            return
        src_port, dst_port, seq, ack = struct.unpack(">HHII", packet[ihl : ihl + 12])
        if src_port != TARGET_PORT or dst_port != self.src_port:
            if os.environ.get("LOCAL_CHECK_DEBUG"):
                frag = struct.unpack(">H", packet[6:8])[0]
                print(
                    f"[ip-skip] {socket.inet_ntoa(packet[12:16])}:{src_port} -> "
                    f"{socket.inet_ntoa(packet[16:20])}:{dst_port} frag={frag:#x} "
                    f"totlen={struct.unpack('>H', packet[2:4])[0]} myport={self.src_port}",
                    flush=True,
                )
            return
        flags = packet[ihl + 13]
        if flags & 0x04:  # RST
            raise CheckError("TCP connection reset through SSTP")
        # 更新发送确认
        if _seq_after(ack, self.snd_una) and not _seq_after(ack, self.seq):
            advance = (ack - self.snd_una) & 0xFFFFFFFF
            del self.unacked[:advance]
            self.snd_una = ack
        payload_offset = ihl + ((packet[ihl + 12] >> 4) & 0x0F) * 4
        payload = packet[payload_offset:]
        if os.environ.get("LOCAL_CHECK_DEBUG"):
            print(
                f"[tcp] flags={flags:#x} seq={seq} ack={ack} payload={len(payload)} "
                f"expect={self.ack} myseq={self.seq} una={self.snd_una}",
                flush=True,
            )
        if flags & 0x02:  # SYN
            if self.ack == 0:
                self.ack = (seq + 1) & 0xFFFFFFFF
            payload = b""
            seq = (seq + 1) & 0xFFFFFFFF
        if payload:
            if seq == self.ack:
                self.recv_buf += payload
                self.ack = (self.ack + len(payload)) & 0xFFFFFFFF
                while self.ack in self.ooo:
                    chunk = self.ooo.pop(self.ack)
                    self.recv_buf += chunk
                    self.ack = (self.ack + len(chunk)) & 0xFFFFFFFF
            elif _seq_after(seq, self.ack):
                self.ooo[seq] = payload
            else:  # 重传的旧数据，可能带新尾巴
                overlap = (self.ack - seq) & 0xFFFFFFFF
                if overlap < len(payload):
                    self.recv_buf += payload[overlap:]
                    self.ack = (self.ack + (len(payload) - overlap)) & 0xFFFFFFFF
            self._send(self._tcp_frame(0x10))
        if flags & 0x01:  # FIN
            fin_seq = (seq + len(payload)) & 0xFFFFFFFF
            if fin_seq == self.ack:
                self.ack = (self.ack + 1) & 0xFFFFFFFF
                self.fin_received = True
                self._send(self._tcp_frame(0x11))

    def _pump_once(self, wait: float) -> None:
        """等一包 PPP 数据并处理；超时则重传未确认段。"""
        assert self.sock is not None
        if len(self.buf) < 4:
            self.sock.settimeout(max(0.05, min(wait, self._remaining())))
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                if self.unacked and time.monotonic() - self.last_send > 0.8:
                    self._retransmit()
                return
            except OSError as exc:
                raise CheckError(f"SSTP socket error: {exc}") from exc
            if not chunk:
                raise CheckError("SSTP socket closed")
            self.buf += chunk
            if len(self.buf) < 4:
                return
        length = struct.unpack(">H", bytes(self.buf[2:4]))[0] & 0x0FFF
        if length < 4:
            raise CheckError("invalid SSTP packet length")
        if len(self.buf) < length:
            self._fill(length)
        packet = bytes(self.buf[:length])
        del self.buf[:length]
        if packet[1] & 1:  # 控制包忽略
            return
        parsed = self._parse_ppp(packet[4:])
        if os.environ.get("LOCAL_CHECK_DEBUG"):
            print(
                f"[pkt] len={length} proto={parsed[0]:#x}" if parsed else f"[pkt] len={length} ?",
                flush=True,
            )
        if parsed and parsed[0] == 0x0021:
            self._handle_ip_packet(parsed[3])
        elif parsed and parsed[0] == 0xC021 and parsed[1] == 9:
            # LCP Echo-Request -> Echo-Reply，避免服务器保活超时断开
            body = packet[4:]
            reply = bytearray(body[2:] if body[:2] == b"\xff\x03" else body)
            reply[2] = 10
            self._send(self._data_packet(bytes(reply)))

    def _retransmit(self) -> None:
        data = bytes(self.unacked[:_TCP_MSS])
        if data:
            self._send(self._tcp_frame(0x18, data, seq=self.snd_una))
            self.last_send = time.monotonic()

    def tcp_connect(self, dst_ip: str) -> None:
        self.dst_ip = dst_ip
        self._send(self._tcp_frame(0x02))
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        self.snd_una = self.seq
        self.last_send = time.monotonic()
        while self.ack == 0:
            self._pump_once(1.0)
            if self.ack == 0 and time.monotonic() - self.last_send > 1.0:
                # SYN 重传（seq 已 +1，SYN 序号是 seq-1）
                self._send(self._tcp_frame(0x02, seq=(self.seq - 1) & 0xFFFFFFFF))
                self.last_send = time.monotonic()
        self._send(self._tcp_frame(0x10))

    def tcp_send(self, data: bytes) -> None:
        offset = 0
        while offset < len(data):
            segment = data[offset : offset + _TCP_MSS]
            self._send(self._tcp_frame(0x18, segment))
            self.unacked += segment
            self.seq = (self.seq + len(segment)) & 0xFFFFFFFF
            self.last_send = time.monotonic()
            offset += len(segment)

    def tcp_recv(self, need_more: Any) -> bytes:
        """收数据直到 need_more(buffer) 为真、FIN 或超时。"""
        while not need_more(bytes(self.recv_buf)) and not self.fin_received:
            self._pump_once(0.5)
        out = bytes(self.recv_buf)
        self.recv_buf.clear()
        return out

    def close(self) -> None:
        try:
            if self.sock is not None:
                self.sock.close()
        except OSError:
            pass
        self.sock = None


def _is_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return host.count(".") == 3
    except OSError:
        return ":" in host


def _seq_after(a: int, b: int) -> bool:
    """TCP 序号回绕比较：a 是否在 b 之后。"""
    return 0 < ((a - b) & 0xFFFFFFFF) < 0x80000000


def _resolve_target() -> str:
    infos = socket.getaddrinfo(TARGET_HOST, TARGET_PORT, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise CheckError(f"cannot resolve {TARGET_HOST}")
    return infos[0][4][0]


def _http_body_complete(raw: bytes) -> bool:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return False
    lower = head.lower()
    for line in lower.split(b"\r\n"):
        if line.startswith(b"content-length:"):
            try:
                return len(body) >= int(line.split(b":", 1)[1].strip())
            except ValueError:
                return False
    if b"transfer-encoding:" in lower and b"chunked" in lower:
        return body.rstrip().endswith(b"0") or b"\r\n0\r\n\r\n" in body
    return False


def _decode_http_body(raw: bytes) -> dict[str, Any]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise CheckError("invalid target response headers")
    status = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status.split()
    if len(parts) < 2 or not parts[1].startswith("2"):
        raise CheckError(f"target lookup failed: {status}")
    lower = head.lower()
    if b"transfer-encoding:" in lower and b"chunked" in lower:
        out = bytearray()
        cursor = 0
        while cursor < len(body):
            line_end = body.find(b"\r\n", cursor)
            if line_end < 0:
                break
            try:
                size = int(body[cursor:line_end].split(b";")[0].strip(), 16)
            except ValueError:
                break
            if size == 0:
                break
            out += body[line_end + 2 : line_end + 2 + size]
            cursor = line_end + 2 + size + 2
        body = bytes(out)
    else:
        for line in lower.split(b"\r\n"):
            if line.startswith(b"content-length:"):
                body = body[: int(line.split(b":", 1)[1].strip())]
    try:
        return json.loads(body.decode("utf-8", "replace").strip())
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckError("target lookup did not return valid JSON") from exc


def check_sstp(
    host: str, port: int, username: str = "vpn", password: str = "vpn", timeout: float = 25.0
) -> dict[str, Any]:
    """检测单个 SSTP 节点，返回与 Worker 同形的 dict。"""
    started = time.monotonic()
    tunnel = _SstpTunnel(host, port, username, password, started + timeout)
    try:
        tunnel.connect()
        tunnel.tcp_connect(_resolve_target())
        # PPP 内 TLS（MemoryBIO 驱动）
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        incoming = ssl.MemoryBIO()
        outgoing = ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=TARGET_HOST)
        pending_plain = bytearray()
        request = (
            f"GET /api/lookup HTTP/1.1\r\nHost: {TARGET_HOST}\r\n"
            "User-Agent: Mozilla/5.0 gate-local-checker\r\n"
            "Accept: application/json\r\nConnection: close\r\n\r\n"
        ).encode()
        stage = "handshake"
        raw_response = bytearray()
        debug = bool(os.environ.get("LOCAL_CHECK_DEBUG"))
        while True:
            if debug:
                print(
                    f"[local-check] stage={stage} resp={len(raw_response)} "
                    f"unacked={len(tunnel.unacked)} recvbuf={len(tunnel.recv_buf)} "
                    f"fin={tunnel.fin_received}",
                    flush=True,
                )
            want_read = False
            try:
                if stage == "handshake":
                    tls.do_handshake()
                    stage = "write"
                elif stage == "write":
                    tls.write(request)
                    stage = "read"
                else:
                    chunk = tls.read(65536)
                    if chunk:
                        raw_response += chunk
                        if _http_body_complete(bytes(raw_response)):
                            break
                    elif tunnel.fin_received:
                        break
            except ssl.SSLWantReadError:
                want_read = True
            except ssl.SSLError as exc:
                if stage == "read" and raw_response:
                    break
                raise CheckError(f"target TLS failed: {exc}") from exc
            out = outgoing.read()
            if out:
                tunnel.tcp_send(out)
            if stage == "read" and _http_body_complete(bytes(raw_response)):
                break
            if not want_read:
                continue
            if tunnel.fin_received and not tunnel.recv_buf:
                if stage == "read" and raw_response:
                    break
                raise CheckError("target closed connection early")
            data = tunnel.tcp_recv(lambda buf: len(buf) > 0)
            if data:
                incoming.write(data)
            elif tunnel.fin_received:
                incoming.write_eof()
        exit_info = _decode_http_body(bytes(raw_response))
        asn = exit_info.get("asn") or {}
        privacy = exit_info.get("privacy") or {}
        exit_info = {
            **exit_info,
            "asn": {**asn, "org": asn.get("name"), "descr": asn.get("name")} if asn else asn,
            "is_datacenter": bool(privacy.get("is_hosting")),
            "is_proxy": bool(privacy.get("is_proxy")),
            "is_vpn": bool(privacy.get("is_vpn")),
            "is_tor": bool(privacy.get("is_tor")),
            "is_bogon": bool(privacy.get("is_bogon")),
        }
        return {
            "success": True,
            "colo": None,
            "responseTime": int((time.monotonic() - started) * 1000),
            "exit": exit_info,
        }
    except CheckError as exc:
        return {
            "success": False,
            "colo": None,
            "responseTime": int((time.monotonic() - started) * 1000),
            "error": str(exc),
        }
    except Exception as exc:  # noqa: BLE001 - 单节点失败不拖垮服务
        return {
            "success": False,
            "colo": None,
            "responseTime": int((time.monotonic() - started) * 1000),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        tunnel.close()


# ---------------------------------------------------------------------------
# 127.0.0.1 HTTP 服务（接口与 Worker 同形，流水线零改动切换）
# ---------------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    check_timeout = 25.0
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/health":
            self._json({"ok": True})
            return
        if parts.path != "/check":
            self._json({"success": False, "error": "not found"}, status=404)
            return
        raw = (parse_qs(parts.query).get("sstp") or [""])[0]
        raw = unquote(raw)
        username, password, host, port = "vpn", "vpn", "", 443
        target = raw
        if "@" in raw:
            creds, target = raw.rsplit("@", 1)
            if ":" in creds:
                username, password = creds.split(":", 1)
        if ":" in target:
            host, _, port_text = target.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                host, port = target, 443
        else:
            host = target
        if not host:
            self._json({"success": False, "error": "missing sstp target"})
            return
        result = check_sstp(host, port, username, password, timeout=self.check_timeout)
        result.update({"type": "sstp", "hostname": host, "port": port})
        self._json(result)

    def _json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # 客户端已超时断开，单节点失败不刷日志


def start_local_checker(timeout: float = 25.0) -> tuple[ThreadingHTTPServer, str]:
    """在 127.0.0.1 随机端口起检测服务，返回 (server, worker_base)。"""
    handler = type("BoundHandler", (_Handler,), {"check_timeout": timeout})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="local-checker")
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}/check?sstp=vpn:vpn@"


if __name__ == "__main__":
    _server, _base = start_local_checker(
        timeout=float(os.environ.get("LOCAL_CHECK_TIMEOUT", "25"))
    )
    print(f"local checker listening: {_base}", flush=True)
    threading.Event().wait()
