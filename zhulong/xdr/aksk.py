# -*- coding: utf-8 -*-
"""深信服 XDR 开放接口 AKSK 签名（整理自官方 python/authCodeDemo/aksk_py3.py，算法未改动）。

铁律：签名之后不能修改请求的任何内容（参数/url/header），改参数必须重建请求重新签名。
联动码 authCode 经 AES-CBC 解出 ak/sk。
"""
from __future__ import annotations

import binascii
import hashlib
import hmac
import json
import struct
import urllib.parse
from datetime import datetime
from urllib.parse import urlparse

from Crypto.Cipher import AES  # pycryptodome

EXTEND_HEADER = "algorithm=HMAC-SHA256, Access=%s, SignedHeaders=%s, Signature=%s"
TOTAL_STR = "HMAC-SHA256\n%s\n%s"
AUTH_HEADER_KEY = "Authorization"
SDK_HOST_KEY = "sdk-host"
CONTENT_TYPE_KEY = "content-type"
SDK_CONTENT_TYPE_KEY = "sdk-content-type"
DEFAULT_CONTENT_TYPE = "application/json"
SIGN_DATE_KEY = "sign-date"
AUTH_CODE_PARAMS = "%s+%s+%s+%s+%s+%s+%s+%s"
AUTH_CODE_PARAMS_NUM = 14


class Signature:
    """用法：sig.signature(req) 直接对 requests.PreparedRequest/Request 签名。"""

    def __init__(self, auth_code: str | None = None, ak: str | None = None, sk: str | None = None):
        if ak and sk:
            self.__access_key, self.__secret_key = ak, sk
        elif auth_code:
            self.__access_key, self.__secret_key = self._decode_auth_code(auth_code)
        else:
            raise ValueError("需要 auth_code 或 ak/sk")

    # ---- 对外 ----
    def sign_headers(self, method: str, url: str, params: dict | None = None,
                     payload: str = "", extra_headers: dict | None = None) -> dict:
        """独立于 requests：直接返回签名后的完整 header 集合。"""
        headers = dict(extra_headers or {})
        host = urlparse(url).netloc
        headers.setdefault(SDK_HOST_KEY, host)
        if CONTENT_TYPE_KEY in headers:
            headers[SDK_CONTENT_TYPE_KEY] = headers[CONTENT_TYPE_KEY]
        else:
            headers[SDK_CONTENT_TYPE_KEY] = DEFAULT_CONTENT_TYPE
        sign_date = headers.get(SIGN_DATE_KEY) or datetime.now().strftime("%Y%m%dT%H%M%SZ")
        headers[SIGN_DATE_KEY] = sign_date

        header_str, sign_header_str = self._sign_header_handler(headers)
        canonical = self._canonical_str(method, url, params or {}, header_str, payload, sign_header_str)
        hashed = self._sha256_hex_upper(canonical.encode("utf-8"))
        total = TOTAL_STR % (sign_date, hashed)
        sig = self._hmac_sha256_hex(self.__secret_key, total)
        headers[AUTH_HEADER_KEY] = EXTEND_HEADER % (self.__access_key, sign_header_str, sig)
        return headers

    def signature(self, req):
        """官方原版接口：对 requests 对象签名。"""
        req.json = None if req.json == {} else req.json
        payload = (req.data or json.dumps(req.json)) if (req.data or req.json) else ""
        host = urlparse(req.url).netloc
        req.headers, sign_date = self._header_check(req.headers, host)
        header_str, sign_header_str = self._sign_header_handler(req.headers)
        canonical = self._canonical_str(req.method, req.url, req.params or {}, header_str, payload, sign_header_str)
        hashed = self._sha256_hex_upper(canonical.encode("utf-8"))
        total = TOTAL_STR % (sign_date, hashed)
        req.headers[AUTH_HEADER_KEY] = EXTEND_HEADER % (self.__access_key, sign_header_str,
                                                        self._hmac_sha256_hex(self.__secret_key, total))
        return req

    # ---- 内部（算法与官方一致）----
    @staticmethod
    def _decode_auth_code(auth_code: str):
        builder_str = binascii.unhexlify(auth_code)
        builders = str.split(builder_str.decode("utf-8"), "|")
        if len(builders) != AUTH_CODE_PARAMS_NUM:
            raise ValueError("auth code decode error")
        aes_secret = hashlib.sha256((AUTH_CODE_PARAMS % (
            builders[0], builders[1], builders[2], builders[3],
            builders[4], builders[5], builders[6], builders[11],
        )).encode("utf-8")).digest()
        ak = Signature._aes_cbc_decrypt(builders[9], aes_secret)
        sk = Signature._aes_cbc_decrypt(builders[10], aes_secret)
        return ak, sk

    @staticmethod
    def _header_check(headers, host):
        if headers is None:
            headers = {}
        headers.setdefault(SDK_HOST_KEY, host)
        if CONTENT_TYPE_KEY in headers:
            headers[SDK_CONTENT_TYPE_KEY] = headers[CONTENT_TYPE_KEY]
        else:
            headers[SDK_CONTENT_TYPE_KEY] = DEFAULT_CONTENT_TYPE
        sign_date = headers.get(SIGN_DATE_KEY) or datetime.now().strftime("%Y%m%dT%H%M%SZ")
        headers[SIGN_DATE_KEY] = sign_date
        return headers, sign_date

    @staticmethod
    def _sign_header_handler(headers):
        header_keys = sorted(headers.items(), key=lambda x: x[0].lower())
        header_builder, sign_header_builder = [], []
        for key, value in header_keys:
            header_builder.append(f"{key}:{value}\n")
            sign_header_builder.append(f"{key};")
        sign_header_str = "".join(sign_header_builder)
        if sign_header_str:
            sign_header_str = sign_header_str[:-1]
        return "".join(header_builder), sign_header_str

    def _canonical_str(self, method, uri, params, headers_str, payload, sign_header_str):
        return "".join([
            method, "\n",
            self._url_transform(uri), "\n",
            self._query_str_transform(params), "\n",
            headers_str, sign_header_str, "\n",
            self._payload_transform(payload),
        ])

    @staticmethod
    def _url_transform(url_str: str) -> str:
        path = urlparse(url_str).path
        if not path.endswith("/"):
            path += "/"
        return urllib.parse.quote(path, encoding="utf-8")

    @staticmethod
    def _query_str_transform(params) -> str:
        return urllib.parse.urlencode(sorted(params.items(), key=lambda x: x[0])).replace("%3D", "=")

    @staticmethod
    def _payload_transform(payload) -> str:
        payload = payload.encode("utf-8") if isinstance(payload, str) else payload
        byte_values = sorted(payload)
        new_payload = bytearray(b for b in byte_values if b != 32)
        return Signature._sha256_hex_upper(bytes(new_payload))

    @staticmethod
    def _hmac_sha256_hex(secret_key: str, data: str) -> str:
        mac = hmac.new(secret_key.encode("utf-8"), data.encode("utf-8"), hashlib.sha256)
        return binascii.hexlify(mac.digest()).decode("utf-8").upper()

    @staticmethod
    def _sha256_hex_upper(b: bytes) -> str:
        return binascii.hexlify(hashlib.sha256(b).digest()).decode("utf-8").upper()

    @staticmethod
    def _aes_cbc_decrypt(cipher_text: str, key: bytes) -> str:
        cipher = AES.new(key, AES.MODE_CBC, bytearray(AES.block_size))
        return cipher.decrypt(bytes.fromhex(cipher_text)).decode("utf-8")
