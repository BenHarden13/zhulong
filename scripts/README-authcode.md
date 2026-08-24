# 联动码（authCode）获取与配置 —— 一次性操作，约 1 分钟

联动码是 XDR 开放接口（124 个 API）的正式凭证，作用等同 AK/SK，用于数据权限划分。

## 步骤

1. 浏览器打开 XDR 平台地址（见环境变量 `XDR_BASE_URL`）→ 证书告警点「高级→继续前往」
2. 登录（账号密码见环境变量 `XDR_USER` / `XDR_PASSWORD`）
3. 进入 **配置管理 → 系统设置 → 开放性 → 联动码管理**
4. 点击「新增」：
   - 名称：`zhulong`
   - 数据权限范围：按演示需要勾选（建议：告警、事件、资产、脆弱性、响应管理全选）
5. 创建后**复制生成的联动码字符串**（长 hex 串，仅展示一次）
6. 写入 `zhulong/.env`：
   ```
   XDR_AUTH_CODE=<粘贴联动码>
   ```
7. 验证：
   ```bash
   cd zhulong
   python -X utf8 -c "from zhulong.config import load_config; from zhulong.xdr.client import XDRClient; \
   c = XDRClient(load_config()); print(c.gpt_enabled())"
   ```
   返回 JSON 即成功。之后 `demo_triage.py` 自动切换真实平台数据。

## 备注
- 同目录 `DataOpenDocument`/`OpenAPIDocument` 两个 zip 是官方《数据开放文档》与《接口开放列表》
- 签名实现：`zhulong/xdr/aksk.py`（整理自官方 Python demo，算法一致）
- 铁律：签名后不可修改请求任何内容；本框架已按"构建→签名→发送"顺序实现
