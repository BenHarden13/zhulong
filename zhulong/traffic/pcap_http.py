# -*- coding: utf-8 -*-
"""PCAP → HTTP 会话提取器：TCP 流重组 + HTTP 请求/响应配对。

基于 dpkt（纯 Python）。目的：从 NTA 攻击样本 pcap 中还原完整的
HTTP 请求体/响应体，供 webshell 检测引擎与 SuperAgent 取证使用。
"""
from __future__ import annotations

import io
from dataclasses import dataclass, field

import dpkt


@dataclass
class HttpExchange:
    src: str = ""
    dst: str = ""
    dst_port: int = 0
    method: str = ""
    uri: str = ""
    req_headers: dict = field(default_factory=dict)
    req_body: str = ""
    status: int = 0
    resp_body: str = ""
    ts: float = 0.0

    def flatten(self) -> str:
        return " ".join([self.method, self.uri, self.req_body, self.resp_body])


def _to_str(b: bytes) -> str:
    for enc in ("utf-8", "latin-1"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("latin-1", "replace")


def _flows(pcap_path: str) -> dict[tuple, bytearray]:
    """按四元组聚合双向字节流（保持到达顺序）。"""
    flows: dict[tuple, bytearray] = {}
    with open(pcap_path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)
        n = 0
        for ts, buf in reader:
            n += 1
            if n > 20000:            # 防御超大 pcap
                break
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except Exception:
                continue
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP):
                continue
            proto = ip.p
            if proto != dpkt.ip.IP_PROTO_TCP:
                continue
            tcp = ip.data
            if not isinstance(tcp, dpkt.tcp.TCP) or not (tcp.data and len(tcp.data) > 0):
                continue
            key = tuple(sorted([(ip.src.hex(), tcp.sport), (ip.dst.hex(), tcp.dport)]))
            flows.setdefault(key, bytearray()).extend(tcp.data)
    return flows


def _parse_http_side(data: bytes):
    """尝试把一段流解析为若干 HTTP 报文，返回 [(head_dict, body)]。"""
    out = []
    rest = data
    for _ in range(8):  # 每流最多解析 8 个报文
        if not rest:
            break
        sep = rest.find(b"\r\n\r\n")
        if sep < 0:
            break
        head_raw, rest = rest[:sep], rest[sep + 4:]
        lines = head_raw.split(b"\r\n")
        first = _to_str(lines[0]) if lines else ""
        headers = {}
        for ln in lines[1:]:
            if b":" in ln:
                k, _, v = _to_str(ln).partition(":")
                headers[k.strip().lower()] = v.strip()
        clen = 0
        try:
            clen = int(headers.get("content-length", "0") or 0)
        except ValueError:
            clen = 0
        if clen > 0:
            body, rest = rest[:clen], rest[clen:]
        else:
            # 无 CL：请求侧按头部边界近似，响应侧取到流尾（简化处理）
            nxt = rest.find(b"HTTP/1.")
            body, rest = (rest[:nxt], rest[nxt:]) if nxt > 0 else (rest, b"")
        out.append((first, headers, body))
    return out


def extract_http(pcap_path: str) -> list[HttpExchange]:
    """提取 pcap 中的 HTTP 请求/响应交换（按流方向拆分）。"""
    exchanges: list[HttpExchange] = []
    for key, blob in _flows(pcap_path).items():
        (a, aport), (b, bport) = key
        # 尝试两个方向各解析一次，挑出请求侧
        msgs = _parse_http_side(bytes(blob))
        reqs = [(f, h, bd) for (f, h, bd) in msgs if f.startswith(("GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "DELETE "))]
        if not reqs:
            continue
        # 该流中的响应
        resps = [(f, h, bd) for (f, h, bd) in msgs if f.startswith("HTTP/")]
        src_is_a = blob.find(b"GET ") >= 0 or blob.find(b"POST ") >= 0
        src, dst, dport = (a, b, bport) if src_is_a else (b, a, aport)
        def _ip(hx: str) -> str:
            return ".".join(str(int(hx[i:i + 2], 16)) for i in range(0, 8, 2))
        for i, (first, headers, body) in enumerate(reqs[:8]):
            ex = HttpExchange(src=_ip(src), dst=_ip(dst), dst_port=dport)
            parts = first.split()
            ex.method = parts[0] if parts else ""
            ex.uri = parts[1] if len(parts) > 1 else ""
            ex.req_headers = headers
            ex.req_body = _to_str(body[:4096])
            if i < len(resps):
                rfirst, _rh, rbody = resps[i]
                try:
                    ex.status = int(rfirst.split()[1])
                except (IndexError, ValueError):
                    ex.status = 0
                ex.resp_body = _to_str(rbody[:4096])
            exchanges.append(ex)
    return exchanges


def load_meta(pcap_path: str) -> tuple[int, int]:
    """返回 (包数, 字节数) 用于特征归一。"""
    n = total = 0
    with open(pcap_path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)
        for _ts, buf in reader:
            n += 1
            total += len(buf)
            if n > 20000:
                break
    return n, total
