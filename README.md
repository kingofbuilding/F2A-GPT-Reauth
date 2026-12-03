# F2A-GPT-Reauth

粘贴 `邮箱----密码----2fa` → 选一种重登方式 → 产出 **Sub2 / CPA / Cockpit / 9router / Codex / AxonHub** 六种文件。

## 免责声明

> **仅供个人处理自己账号的会话刷新使用。**
>
> 请遵守 OpenAI 服务条款与当地法律，不要用于任何违规用途，作者不对使用后果负责。
>
> 本项目不提供账号、不接码、不接手机验证、不含支付与订单功能。上游接口随时可能变更，
> 由此导致的失败由使用者自行承担。

---

## 1. 快速开始

```bash
# 1) 配出口代理（留空为直连）
export REAUTH_PROXY="http://127.0.0.1:7890"

# 2) 装依赖并起服务
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8899
```

打开 <http://127.0.0.1:8899/>，粘贴账号行，选驱动，提交。

Windows 一键启动（自动读 `.env`）：

```powershell
.\run.ps1                    # 默认协议重登
.\run.ps1 -Driver cdp        # CDP 重登
.\run.ps1 -Driver mock       # 离线演示，不联网
```

Docker：

```bash
cp .env.example .env         # 填 REAUTH_PROXY
docker compose up -d --build
```

命令行（不起服务）：

```bash
python cli.py login   --line "a@b.com----pwd----JBSWY3DPEHPK3PXP" --format all --out ./out
python cli.py login   --file accounts.txt --format cpa,sub2api --out ./out
python cli.py convert --input session.json --format all --out ./out
```

提交前建议先跑探针，确认出口可达（只发 4 个无账号 GET，不碰凭证）：

```bash
python tools/probe_flow.py
```

---

## 2. 账号格式

```
someone@example.com----P@ssw0rd----JBSWY3DPEHPK3PXP
```

解析器容忍以下写法：

| 情况 | 例子 |
| --- | --- |
| `----` 多分隔符 | `a@b.com------------pwd----SECRET` |
| `\|` 或制表符分隔 | `a@b.com\|pwd\|SECRET` |
| otpauth 链接 | `a@b.com----pwd----otpauth://totp/x?secret=SECRET&issuer=x` |
| 空格分组密钥 | `JBSW Y3DP EHPK 3PXP` |
| 带备注列 | `a@b.com----pwd----SECRET----plus` |
| 注释 / 空行 | `#`、`//` 开头跳过 |
| 重复邮箱 | 只取第一条 |

坏行不会中断整批，单行返回原因（`字段不足`、`找不到 2FA 密钥列`、`找不到合法邮箱`）。
页面在输入时实时预检，逐行列出识别到的邮箱。

---

## 3. 两种重登方式

| 方式 | 走什么 | 依赖 | 适用 |
| --- | --- | --- | --- |
| **协议重登** | 纯 HTTP，直连 `auth.openai.com/oauth/authorize`，`curl_cffi` 伪装 Chrome TLS 指纹 | 无 | 大多数账号，可批量 |
| **CDP 重登** | 附着本机真实 Chrome 自动填邮箱/密码/TOTP | 本机 Chrome + `playwright` | 账号被判风控、协议被要求验证时 |

另外两个辅助驱动：

- `browser`：Playwright 新开实例（headless 易被 Cloudflare 拦，仅作兜底）
- `mock`：离线签发占位 JWT，用于演示与回归测试

### 为什么需要两段式

OpenAI 登录分两段，只用第一段会拿到**没有 refresh_token** 的会话，几小时后就 401：

```
第一段  网页会话：csrf → authorize/continue → password/verify → mfa/verify
        → 得到 accessToken（无 refresh_token）

第二段  Codex PKCE：用同一份 cookie 请求
        /oauth/authorize?client_id=...&redirect_uri=http://localhost:1455/auth/callback
        → 302 带 code → /oauth/token 换出 access / refresh / id_token
```

六种输出格式都依赖第二段产出的 `refresh_token`。

### CDP 重登的前置条件

需要一个开着调试端口的 Chrome。程序会自己拉起（用 WMI 创建进程，脱离宿主 Job Object，
避免窗口被一起回收）：

```powershell
chrome.exe --remote-debugging-port=9222 --user-data-dir="%LOCALAPPDATA%\chrome-cdp-profile"
```

多开并行就给多个端口，各自独立 profile：

```ini
REAUTH_CDP_ENDPOINTS=http://127.0.0.1:9222,http://127.0.0.1:9223
```

---

## 4. 输出格式

单账号 → `<邮箱>.<格式>.json`；多账号另给 `sub2api-merged.json`、`summary.json`、`bundle.zip`。

**CPA**

```json
{"type":"codex","email":"...","plan_type":"plus","account_id":"...","chatgpt_account_id":"...",
 "id_token":"...","id_token_synthetic":true,"access_token":"...","refresh_token":"...",
 "session_token":"...","last_refresh":"...","expired":"..."}
```

**sub2api**（`{exported_at, proxies, accounts:[...]}`，可合并多账号）
`credentials` 内嵌 `access_token / refresh_token / id_token / chatgpt_account_id / expires_at / plan_type`。

**Cockpit**：`type: "codex"` + 三个 token + `account_id / email / expired / account_note`

**9router**：驼峰命名 + `providerSpecificData{chatgptAccountId, chatgptPlanType}` + `testStatus: "active"`

**Codex**：原生 `~/.codex/auth.json` → `{auth_mode:"chatgpt", OPENAI_API_KEY:null, tokens:{...}, last_refresh}`

**AxonHub**：Codex 形状；缺 `refresh_token` 时写占位 `__missing_refresh_token__`

缺真实 `id_token` 时按吊销 claims 合成 `alg:none` 占位 JWT（`id_token_synthetic: true`），
Codex 系工具能解析但**不校验签名**——这是社区通行做法。

---

## 5. 配置

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `REAUTH_PROXY` | 空 | 出口代理，如 `http://127.0.0.1:7890` |
| `REAUTH_DRIVER` | `protocol` | `protocol` / `cdp` / `browser` / `mock` |
| `REAUTH_ENTRY` | `direct` | 登录入口：`direct` 或 `nextauth` |
| `REAUTH_DEVICE_MODE` | `per-account` | `oai-did` 策略：`per-account` / `global` / `random` |
| `REAUTH_IMPERSONATE` | `chrome136` | TLS 指纹；填 `none` 退回 httpx |
| `REAUTH_REQUIRE_REFRESH_TOKEN` | `1` | 没拿到 RT 直接判失败，不交付短命文件 |
| `REAUTH_BROWSER_CDP` | `http://127.0.0.1:9222` | CDP 驱动附着的调试地址 |
| `REAUTH_CDP_ENDPOINTS` | 单端点 | 逗号分隔，数量即最大并行数 |
| `REAUTH_CHROME_PROFILE` | `auto` | `auto` 用你自己的 profile，或填专用目录 |
| `REAUTH_CONCURRENCY` | `2` | 协议驱动同时登录数 |
| `REAUTH_MIN_INTERVAL_SECONDS` | `3` | 账号间最小间隔（防风控） |
| `REAUTH_IMAP_*` | 空 | 需要邮箱验证码时填，见 `.env.example` |

其余（限流、TTL、超时、站点标题等）见 `.env.example`。

### 数据与安全

- 令牌绑定 IP + UA，换机或换 UA 即失效；下载走 HttpOnly cookie，不把 token 放 URL。
- 两级限流：接口级 + 提交级，超限返回 `retry_after`。
- 结果只在内存与任务目录，TTL 到期连目录一起删；不落库、不存日志、不上报账号。
- 关闭 `/docs` 与 `/openapi.json`，错误详情不含密码、验证码、邮箱明文。

---

## 6. 常见问题

**一直停在「验证邮箱」页**

账号被强制要求邮箱验证码，纯协议无解。三条路：配 `REAUTH_IMAP_*` 自动收码；
改用 CDP 重登；或先手动登录一次把登录态写进 profile，之后复用。

**`invalid_username_or_password`**

先确认密码本身可用（在浏览器里手动登一次）。若手动能进而程序不能，
检查 `REAUTH_ENTRY` 是否为 `direct`——经 `chatgpt.com/api/auth/signin/openai`
入口容易被推到验证页。

**CDP 报 `cdp_unavailable`**

Chrome 没起或端口被占。程序会自动拉起；若你的 Chrome 正开着且占用默认 profile，
`REAUTH_CHROME_PROFILE=auto` 会回退到专用目录。

**文件里没有 refresh_token**

第二段 PKCE 授权没走完。检查 `REAUTH_REQUIRE_REFRESH_TOKEN=1` 下是否直接失败，
以及出口是否稳定（中途断连会丢 code）。

**多账号串号**

协议驱动可并发；CDP 驱动每个账号独占一个浏览器实例（独立 profile）。若出现
`wrong_account`，说明 profile 里残留了别的账号会话，清理后重试。

---

## 7. 测试

```bash
python -m pytest tests -q
```

覆盖 TOTP（RFC 4226 / 6238 官方向量）、账号解析（分隔符 / otpauth / 额外列 / 多 `@` 邮箱）、
PKCE S256、令牌 HMAC 与限流、六种格式字段、错误脱敏、驱动并发约束，
以及 mock 驱动的端到端流水线（落盘 + zip 内容校验）。

---

---

## License

[MIT](LICENSE) © 2026 kingofbuilding

以上免责声明不因本许可而失效：许可授予的是代码使用权利，不代表对使用行为负责。

