# -*- coding: utf-8 -*-
"""xdr-mcp 网关：把统一工具注册表暴露给平台两个 AI 引擎 + 自研 SuperAgent。

模式一（HTTP，零额外依赖）：
    python -m zhulong.mcp_server --http 0.0.0.0:8807
  - POST /tools           → 工具目录（含参数 schema）
  - POST /invoke {name, params} → 执行工具
  - GET  /swagger.json    → FastGPT「外部 HTTP API 工具」可直接导入的 OpenAPI 描述
模式二（MCP stdio，需 pip install mcp）：
    python -m zhulong.mcp_server --stdio
  供 OpenClaw「外接 MCP」消费。
安全：读工具开放，写工具默认关闭（ZL_ALLOW_WRITE=1 开放），输出统一 sanitize。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import load_config
from .knowledge.cards import CardStore
from .tools import ToolRegistry, build_registry, sanitize

_SEP = "========== 烛龙 xdr-mcp =========="


def make_registry() -> ToolRegistry:
    cfg = load_config()
    cards = CardStore(dirs=[os.path.join(os.path.dirname(__file__), "knowledge", "seed_cards")])
    if not cfg.xdr.has_aksk:
        print(f"{_SEP}\n警告：未配置联动码（XDR_AUTH_CODE），工具将以演示数据响应。\n"
              f"配置方法见 scripts/README-authcode.md\n{_SEP}", file=sys.stderr)
        from .xdr.demo_client import DemoXDRClient
        client = DemoXDRClient()
    else:
        from .xdr.client import XDRClient
        client = XDRClient(cfg)
    return build_registry(client, cards, allow_write=cfg.policy.allow_write)


# ---------------- HTTP 模式 ----------------
def make_http_handler(reg: ToolRegistry):
    class Handler(BaseHTTPRequestHandler):
        def _json(self, code: int, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self._json(200, {"ok": True, "tools": len(reg.all())})
            if self.path == "/swagger.json":
                return self._json(200, _swagger(reg))
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                return self._json(400, {"error": "bad json"})
            if self.path == "/tools":
                return self._json(200, {"tools": [t.schema() for t in reg.all()]})
            if self.path == "/invoke":
                tool = reg.get(str(payload.get("name", "")))
                if not tool:
                    return self._json(404, {"error": f"unknown tool {payload.get('name')}"})
                if tool.write and tool.fn.__name__ == "_blocked":
                    return self._json(403, {"error": "write disabled"})
                try:
                    params = {k: v for k, v in (payload.get("params") or {}).items() if k in tool.params}
                    out = tool.fn(**params)
                    return self._json(200, {"tool": tool.name, "result": sanitize(out, 8000)})
                except Exception as e:  # noqa: BLE001
                    return self._json(500, {"tool": tool.name, "error": str(e)[:300]})
            return self._json(404, {"error": "not found"})

        def log_message(self, fmt, *args):
            sys.stderr.write("[xdr-mcp] %s %s\n" % (self.address_string(), fmt % args))

    return Handler


def _swagger(reg: ToolRegistry) -> dict:
    paths = {}
    for t in reg.all():
        props = {k: {"type": "string", "description": v} for k, v in t.params.items()}
        paths[f"/tools/{t.name}"] = {
            "post": {
                "summary": f"[{'写' if t.write else '读'}|{t.risk}] {t.desc}",
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": props}}}},
                "responses": {"200": {"description": "工具结果 JSON 字符串"}}}}
    return {"openapi": "3.0.0", "info": {"title": "zhulong xdr-mcp", "version": "1.0.0",
                                         "description": "烛龙 XDR 工具网关（读默认开/写默认关）"},
            "paths": paths}


def run_http(addr: str):
    reg = make_registry()
    host, port = addr.split(":")
    srv = ThreadingHTTPServer((host, int(port)), make_http_handler(reg))
    print(f"{_SEP}\nHTTP 工具网关: http://{addr}\n  POST /tools | POST /invoke | GET /swagger.json | GET /health\n"
          f"写操作: {'已启用(ZL_ALLOW_WRITE=1)' if any(t.write for t in reg.all()) else '默认关闭'}\n{_SEP}")
    srv.serve_forever()


# ---------------- MCP stdio 模式 ----------------
def run_stdio():
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        print("需要安装 MCP SDK：pip install mcp", file=sys.stderr)
        sys.exit(1)
    reg = make_registry()
    mcp = FastMCP("zhulong-xdr")

    def _make(tool):
        def fn(**kwargs):
            params = {k: v for k, v in kwargs.items() if k in tool.params}
            return sanitize(str(tool.fn(**params)), 8000)
        fn.__doc__ = tool.desc + ("（参数: " + ", ".join(tool.params) + "）" if tool.params else "")
        return fn

    for t in reg.all():
        mcp.tool(name=t.name)(_make(t))
    print(f"{_SEP}\nMCP stdio 服务启动，工具 {len(reg.all())} 个\n{_SEP}", file=sys.stderr)
    mcp.run()


def main():
    ap = argparse.ArgumentParser("zhulong xdr-mcp 工具网关")
    ap.add_argument("--http", metavar="HOST:PORT", default=None, help="HTTP 模式，如 0.0.0.0:8807")
    ap.add_argument("--stdio", action="store_true", help="MCP stdio 模式（OpenClaw 外接）")
    args = ap.parse_args()
    if args.stdio:
        run_stdio()
    else:
        run_http(args.http or "0.0.0.0:8807")


if __name__ == "__main__":
    main()
