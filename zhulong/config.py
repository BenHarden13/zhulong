# -*- coding: utf-8 -*-
"""烛龙全局配置：全部来自环境变量 / .env，含默认值，缺项自动降级。"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


@dataclass
class XDRConfig:
    """XDR 平台连接：优先联动码(正式通道)，会话通道兜底。"""
    base_url: str = field(default_factory=lambda: _env("XDR_BASE_URL", "https://XDR_HOST:XDR_PORT"))
    auth_code: str = field(default_factory=lambda: _env("XDR_AUTH_CODE"))          # 联动码（推荐）
    ak: str = field(default_factory=lambda: _env("XDR_AK"))                        # 或直接 ak/sk
    sk: str = field(default_factory=lambda: _env("XDR_SK"))
    username: str = field(default_factory=lambda: _env("XDR_USER", "admin"))       # 会话通道
    password: str = field(default_factory=lambda: _env("XDR_PASSWORD", ""))
    verify_tls: bool = field(default_factory=lambda: _env("XDR_VERIFY_TLS", "0") == "1")

    @property
    def has_aksk(self) -> bool:
        return bool(self.auth_code or (self.ak and self.sk))


@dataclass
class LLMConfig:
    """推理通道：外部 OpenAI 兼容优先（能力/并发），内置 FastGPT 兜底（国产化/离线）。
    变量优先级：ZL_LLM_*（烛龙专用）> OPENAI_*（通用）。codex 专用订阅代理不可作为
    通用 chat 通道，检测到自动跳过。"""
    provider: str = field(default_factory=lambda: _env("ZL_LLM_PROVIDER", "auto"))  # auto|openai|fastgpt|mock
    openai_base: str = field(default_factory=lambda: _env("ZL_LLM_BASE") or _env(
        "OPENAI_BASE_URL", "https://api.deepseek.com"))
    openai_key: str = field(default_factory=lambda: _env("ZL_LLM_KEY") or _env("OPENAI_API_KEY"))
    openai_model: str = field(default_factory=lambda: _env("ZL_LLM_MODEL") or _env(
        "OPENAI_MODEL", "deepseek-chat"))
    fastgpt_app_id: str = field(default_factory=lambda: _env("FASTGPT_APP_ID", "6a8be7f8fe546c5f33a3804f"))  # 烛龙深度工作流(意图识别->研判分析->报告生成)
    temperature: float = field(default_factory=lambda: float(_env("ZL_LLM_TEMP", "0.2")))

    @property
    def has_openai(self) -> bool:
        # codex 订阅代理仅服务编码客户端，其 /chat/completions 已关闭，不能当通用通道
        return bool(self.openai_key) and "codex" not in self.openai_base.lower()


@dataclass
class PolicyConfig:
    """处置策略：分级授权 + 回滚 + 审计。写操作默认开 dry-run。"""
    allow_write: bool = field(default_factory=lambda: _env("ZL_ALLOW_WRITE", "0") == "1")
    audit_log: str = field(default_factory=lambda: _env("ZL_AUDIT_LOG", "logs/audit.jsonl"))
    cot_log: str = field(default_factory=lambda: _env("ZL_COT_LOG", "logs/cot.jsonl"))
    auto_confirm_threshold: float = field(default_factory=lambda: float(_env("ZL_AUTO_CONFIRM", "0.85")))
    max_react_steps: int = field(default_factory=lambda: int(_env("ZL_MAX_STEPS", "24")))
    max_planning_rounds: int = field(default_factory=lambda: int(_env("ZL_MAX_ROUNDS", "3")))


@dataclass
class Config:
    xdr: XDRConfig = field(default_factory=XDRConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)


def load_config() -> Config:
    # .env 文件支持（不覆盖已有环境变量）
    env_path = os.path.join(os.getcwd(), ".env")
    if os.path.exists(env_path):
        with open(env_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    return Config()
