# -*- coding: utf-8 -*-
"""XDR 控制台会话通道：RSA+验证码OCR 登录，内置 FastGPT chat/completions 调用。

用途：① 内置 qwen3-32b 推理兜底通道（国产化/离线叙事）② 平台侧 FastGPT 应用调用。
实测依据：xdr_login.py / xdr_chat_test.py（非流式与流式均验证通过）。
"""
from __future__ import annotations

import base64
import json
import sys
import time
from typing import Iterator

import requests
import urllib3

urllib3.disable_warnings()

try:  # ddddocr 仅登录时需要；缺失则要求手工输验证码
    import ddddocr
    _OCR = ddddocr.DdddOcr(show_ad=False)
except Exception:  # pragma: no cover
    _OCR = None

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_public_key


class ConsoleSession:
    def __init__(self, base_url: str, username: str, password: str):
        self.base = base_url.rstrip("/")
        self.user, self.pwd = username, password
        self.sess: requests.Session | None = None

    # ---- 登录 ----
    def login(self, retries: int = 10) -> bool:
        for i in range(retries):
            s = requests.Session(); s.verify = False
            s.headers.update({"User-Agent": "Mozilla/5.0", "Accept": "application/json, text/plain, */*",
                              "Referer": self.base + "/"})
            try:
                s.get(self.base + "/", timeout=20)
                pub_b64 = s.get(self.base + "/ngsoc/AUTH/api/v3/publicKey", timeout=20).json()["data"]["publicRsa"]
                pub = load_der_public_key(base64.b64decode(pub_b64))
                enc = base64.b64encode(pub.encrypt(self.pwd.encode(), padding.PKCS1v15())).decode()
                img = s.get(self.base + "/ngsoc/AUTH/api/v3/verifyCode", timeout=20).content
                code = _OCR.classification(img) if _OCR else input(f"验证码已存 {_base64_hint(img)}，请输入: ").strip()
                tk = s.cookies.get("x-csrf-token", "")
                hdrs = {"Content-Type": "application/json;charset=utf-8", "x-csrf-token": tk,
                        "apisix-csrf-token": tk, "X-Requested-With": "XMLHttpRequest"}
                r = s.post(self.base + "/ngsoc/AUTH/api/v3/login",
                           json={"username": self.user, "password": enc, "verifyCode": code},
                           headers=hdrs, timeout=20)
                if r.json().get("code") == 0 and s.cookies.get("sid"):
                    self.sess = s
                    return True
            except Exception:
                if i >= retries - 1:
                    raise
                time.sleep(1)
        return False

    def _h(self) -> dict:
        tk = self.sess.cookies.get("x-csrf-token", "")
        return {"x-csrf-token": tk, "apisix-csrf-token": tk, "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/plain, */*"}

    def get(self, path: str, **kw) -> requests.Response:
        if self.sess is None and not self.login():
            raise RuntimeError("控制台登录失败")
        return self.sess.get(self.base + path, headers=self._h(), verify=False, timeout=30, **kw)

    # ---- 内置 FastGPT 推理 ----
    def fastgpt_chat(self, app_id: str, content: str, *, stream: bool = False, timeout: int = 180):
        """调用平台内置模型（qwen3-32b）。返回 (text, reasoning) 或流式迭代器。"""
        if self.sess is None and not self.login():
            raise RuntimeError("控制台登录失败")
        url = self.base + "/apex/fastgpt/api/v1/chat/completions"
        body = {"appId": app_id, "stream": stream,
                "messages": [{"role": "user", "content": content}]}
        r = self.sess.post(url, headers=self._h(), json=body, verify=False, timeout=timeout, stream=stream)
        if r.status_code != 200:
            raise RuntimeError(f"fastgpt_chat {r.status_code}: {r.text[:200]}")
        if stream:
            return self._iter_sse(r)
        j = r.json()
        choice = (j.get("choices") or [{}])[0]
        msg = choice.get("message", {}) or {}
        return msg.get("content", ""), msg.get("reasoning_content", "")

    @staticmethod
    def _iter_sse(resp) -> Iterator[str]:
        for line in resp.iter_lines(decode_unicode=True):
            if line and line.startswith("data:"):
                payload = line[5:].strip()
                if payload in ("[DONE]", ""):
                    continue
                try:
                    delta = (json.loads(payload).get("choices") or [{}])[0].get("delta", {})
                    if delta.get("reasoning_content"):
                        yield delta["reasoning_content"]
                    if delta.get("content"):
                        yield delta["content"]
                except Exception:
                    continue


def _base64_hint(img: bytes) -> str:
    p = "captcha.png"
    try:
        with open(p, "wb") as f:
            f.write(img)
    except OSError:
        pass
    return p
