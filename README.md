# F2A-GPT-Reauth

粘贴 `邮箱----密码----2fa` → 选一种重登方式 → 直接产出 **Sub2 / CPA / Cockpit / 9router / Codex / AxonHub** 六种文件。

两种重登方式，同一套产物管线：

| 方式 | 走什么 | 耗时 | 适用 |
| --- | --- | --- | --- |
| **协议重登** | 纯 HTTP + curl_cffi TLS 指纹，直连 `auth.openai.com/oauth/authorize` | ~20s | 大多数账号，无浏览器依赖 |
| **CDP 重登** | 附着本机真实 Chrome 自动填表（含 TOTP） | ~19s | 账号被判风控、协议被要求验证时 |

只做两件事：**重登** 和 **本地转格式**。不注册、不接手机号、不接码、不含支付与订单。

> 仅供处理自己账号的会话刷新。上游协议随时会变，请自担风险并遵守服务条款。

---

## 1. 它到底怎么拿到 token

大部分人以为「登录一次就能换 refresh_token」，实际不是。OpenAI 的登录是 **两段式**：

```
第一段：网页会话
  GET  chatgpt.com/api/auth/csrf                    -> csrfToken
  POST chatgpt.com/api/auth/signin/openai           -> 上游 auth_url
  GET  auth.openai.com/...                          -> 落地登录页 + oai-did cookie
  POST sentinel.openai.com/backend-api/sentinel/req -> openai-sentinel-token（PoW）
  POST auth.openai.com/api/accounts/authorize/continue  {username}
  POST auth.openai.com/api/accounts/password/verify     {password}
  POST auth.openai.com/api/accounts/mfa/issue_challenge
  POST auth.openai.com/api/accounts/mfa/verify          {code}   ← 本地 RFC 6238 算的
  跟随 continue_url 直到 callback
  GET  chatgpt.com/api/auth/session                 -> sessionToken + accessToken
```

第一段拿到的 `accessToken` 能直接用，但 **没有 refresh_token**，过期就废——这正是「文件 401」的根因。

```
第二段：Codex PKCE 静默授权（关键）
  用同一份 cookie 重新请求自建的 authorize URL：
    https://auth.openai.com/oauth/authorize
      ?client_id=app_EMoamEEZ73f0CkXaXp7hrann
      &redirect_uri=http://localhost:1455/auth/callback
      &code_challenge_method=S256&scope=openid profile email offline_access ...
      &id_token_add_organizations=true&codex_cli_simplified_flow=true
  → 已登录状态，服务端直接 302 到 redirect_uri 带 code
  POST https://auth.openai.com/oauth/token
    grant_type=authorization_code&code=...&code_verifier=...
  → access_token / refresh_token / id_token
```

第二段才产出能长期刷新的 `refresh_token`，六个目标格式都靠它。代码位置：
`app/drivers/openai_protocol.py::_exchange_codex_tokens`。

---

## 2. 快速开始

```bash
# 1) 配出口代理（OpenAI 出口，强烈建议；留空为直连）
export REAUTH_PROXY="host:port:user:pass"      # 或 socks5://user:pass@host:port

# 2) 装依赖并起服务
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8899

# 3) 打开
#    http://127.0.0.1:8899/
```

Windows 一键启动（自动读 `.env`）：

```powershell
.\run.ps1                  # 按 .env，默认 protocol 驱动
.\run.ps1 -Driver mock     # 离线演示，不联网
.\run.ps1 -Driver browser  # Playwright 驱动
```

真实使用前先跑探针，**别把「代理不通」当成「密码错」**：

```
$ python tools/probe_flow.py
proxy  : http://127.0.0.1:7890
driver : protocol
[1] 登录入口  : https://auth.openai.com/oauth/authorize
[2] 落地登录页: {'_kind': 'page', 'status': 200, 'url': 'https://auth.openai.com/log-in'}
[3] sentinel  : ok  token=gAAAAABrEQPhBSg_… len=2572
[4] 会话探测  : HTTP 200
结论：出口与登录入口均可达，可以提交真实账号。
```

探针只发 4 个无账号的 GET，不提交任何凭证。

Docker：

```bash
cp .env.example .env    # 填 REAUTH_PROXY
docker compose up -d --build
```

命令行（不起服务）：

```bash
python cli.py login   --line "a@b.com----pwd----JBSWY3DPEHPK3PXP" --format all --out ./out
python cli.py login   --file accounts.txt --format cpa,sub2api --out ./out
python cli.py convert --input session.json --format all --out ./out
python cli.py convert --json '{"accessToken":"eyJ..."}' --format codex --out ./out
```

离线验证链路（不联网、不碰真号，产出占位文件）：

```bash
REAUTH_DRIVER=mock python cli.py login --line "demo@example.com----pwd----JBSWY3DPEHPK3PXP" --format all
```

---

## 3. 账号格式

```
someone@example.com----P@ssw0rd----JBSWY3DPEHPK3PXP
```

解析器（`app/account_parser.py`）容忍：

| 情况 | 例子 |
| --- | --- |
| `----` 多分隔符 | `a@b.com------------pwd----SECRET` |
| `\|` 分隔 | `a@b.com\|pwd\|SECRET` |
| 制表符 | `a@b.com\tpwd\tSECRET` |
| otpauth 链接 | `a@b.com----pwd----otpauth://totp/x?secret=SECRET&issuer=x` |
| 空格分组密钥 | `JBSW Y3DP EHPK 3PXP` |
| 带套餐/备注列 | `a@b.com----pwd----SECRET----plus` |
| 注释 / 空行 | `#`、`//` 开头直接跳过 |
| 重复邮箱 | 只取第一条，其余进 `rejected` |

错误行不会中断整批，会单行返回原因（`字段不足`、`找不到 2FA 密钥列`、`找不到合法邮箱`…）。

---

## 4. 六种输出格式

`app/session_formats.py`，字段与社区实际导入结构对齐：

**CPA**（Codex CPA auth json）

```json
{
  "type": "codex", "account_id": "...", "chatgpt_account_id": "...",
  "email": "...", "name": "...", "plan_type": "plus", "chatgpt_plan_type": "plus",
  "id_token": "...", "id_token_synthetic": true,
  "access_token": "...", "refresh_token": "...", "session_token": "...",
  "last_refresh": "2026-12-03T05:43:09Z", "expired": "2026-12-10T05:43:09Z"
}
```

**sub2api**（`{exported_at, proxies, accounts:[...]}`，可合并多账号）

```json
{
  "exported_at": "...", "proxies": [],
  "accounts": [{
    "name": "...", "platform": "openai", "type": "oauth",
    "concurrency": 10, "priority": 1, "auto_pause_on_expired": true,
    "credentials": {
      "access_token": "...", "refresh_token": "...", "id_token": "...",
      "chatgpt_account_id": "...", "chatgpt_user_id": "...",
      "email": "...", "expires_at": "...", "expires_in": 604800, "plan_type": "plus"
    },
    "extra": { "email": "...", "email_key": "...", "source": "chatgpt_web_session", "last_refresh": "..." }
  }]
}
```

**Cockpit**：`type: "codex"` + `id_token/access_token/refresh_token/account_id/email/expired`（比 CPA 少套餐字段，多 `account_note`）
**9router**：驼峰命名 + `providerSpecificData{chatgptAccountId, chatgptPlanType}` + `testStatus: "active"`
**Codex**：原生 `~/.codex/auth.json` → `{auth_mode:"chatgpt", OPENAI_API_KEY:null, tokens:{id_token,access_token,refresh_token,account_id}, last_refresh}`
**AxonHub**：Codex 形状；缺 `refresh_token` 时写占位 `__missing_refresh_token__` 并附 `axonhub_refresh_token_placeholder: true`

缺少真实 `id_token` 时按吊销 claims 合成了一个 `alg:none` 占位 JWT（`id_token_synthetic: true`），
Codex 系工具能解析但**不能校验签名**——这是社区通行做法，不是本项目的发明。

单账号 → `<邮箱>.<格式>.json`；多账号额外给 `sub2api-merged.json`、`summary.json`、`bundle.zip`。

---

## 5. 三种驱动

| 驱动 | 说明 | 何时用 |
| --- | --- | --- |
| `protocol` | 纯 HTTP，速度最快，不需要浏览器 | 默认，批量 |
| `browser` | Playwright 真浏览器填表，天然过 sentinel / Cloudflare / Arkose | 协议端点变更、频繁 403/验证码 |
| `mock` | 离线签发占位 JWT | 演示、回归测试、验证文件格式 |

```bash
pip install playwright && playwright install chromium
REAUTH_DRIVER=browser uvicorn app.main:app --port 8899
```

`browser` 驱动同样用自己的 PKCE 换 code，不是「读浏览器 cookie 拼文件」。

---


## 6. 配置（环境变量）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `REAUTH_PROXY` | 空 | 出口代理，`host:port:user:pass` 或 `socks5://…` |
| `REAUTH_DRIVER` | `protocol` | `protocol` / `browser` / `mock` |
| `REAUTH_HEADLESS` | `true` | browser 驱动是否无头 |
| `REAUTH_CONCURRENCY` | `2` | 同时登录的账号数 |
| `REAUTH_MIN_INTERVAL_SECONDS` | `3` | 两次登录之间的最小间隔（防风控） |
| `REAUTH_MAX_ACCOUNTS` | `200` | 单次提交上限 |
| `REAUTH_MAX_JOBS_PER_IP` | `3` | 同 IP 并行任务数 |
| `REAUTH_JOB_TTL_SECONDS` | `21600` | 任务结果保留时长，到期销毁 |
| `REAUTH_LOGIN_TIMEOUT_SECONDS` | `180` | 单账号登录超时 |
| `REAUTH_SIGNING_SECRET` | 自动生成 | 令牌签名密钥，落盘 `data/signing.key` |
| `REAUTH_RATE_LIMIT_PER_MINUTE` | `120` | 每 IP 接口调用上限 |
| `REAUTH_SUBMIT_LIMIT_PER_MINUTE` | `6` | 每 IP 提交上限 |
| `REAUTH_SENTINEL_TOKEN` | 空 | 注入现成 sentinel token（协议端点变更时的应急开关） |
| `REAUTH_SITE_TITLE` / `REAUTH_GITHUB_URL` | — | 页面展示 |

---

## 7. 防滥用 / 防逆向做了什么

| 措施 | 位置 | 效果 |
| --- | --- | --- |
| 令牌绑定 IP+UA | `app/security.py` | 换机、换 UA 直接失效；`/api/submit`、`/api/convert`、下载全部校验 |
| 下载走 HttpOnly cookie | `app/main.py:/api/token` | `<a href>` 带不了自定义头，用 cookie 补位；不把 token 塞进 URL |
| 双层限流 | `app/security.py` | 接口 429 秒级；提交再加一道，超限带 `retry_after` |
| 结果不落库 | `app/jobs.py` | 只在内存 + 任务目录，TTL 到期连目录一起删 |
| 关掉文档 | `app/main.py` | 无 `/docs`、`/openapi.json`，接口形状不外泄 |
| 不返回敏感中间态 | `app/runner.py` | 前端只拿邮箱、套餐、步骤、文件，拿不到密码与 token |
| `noindex` + 无 Server 头 | `web/index.html`、`Caddyfile` | 不被收录、不暴露指纹 |

---

## 8. 测试

```bash
python -m pytest tests -q      # 62 个用例
```

覆盖：TOTP（RFC 4226 / 6238 官方向量）、账号解析（分隔符/otpauth/额外列/重复）、
PKCE S256、令牌 HMAC 与限流、六种格式字段、反向解析（web session / codex auth / sub2api / 9router）、
以及 mock 驱动的端到端流水线（文件落盘 + zip 内容校验）。

---

## 9.0 三个决定性 bug（2026-12-03 实测定位）

现象：同样的账号、同样的出口，参考实现能登录，我们始终 `invalid_username_or_password`。
逐层剥开后是三个互相独立的问题，任何一个都会让整条链路失败：

| # | 问题 | 表现 | 正确做法 |
| --- | --- | --- | --- |
| 1 | 走 `chatgpt.com/api/auth/signin/openai` 入口 | `continue` 返回 `page=email_otp_verification`，永远要邮箱验证码 | 直接 `GET auth.openai.com/oauth/authorize`（A/B 实测同账号落地 `login_password`） |
| 2 | `openai-sentinel-token` 只放了 `c` 段 | `continue` 能过，`password/verify` 返回 **401 invalid_username_or_password**（伪装成密码错） | 必须是 JSON 信封 `{"p","t","c","id","flow"}`，`p` 用 FNV-1a PoW 生成 |
| 3 | MFA 因子选择读 `type` 字段 | 拿到的是 **passkey 的 id**，`mfa/issue_challenge` 与 `verify` 全 409 `sign-in session is no longer valid` | 字段名是 `factor_type`；只挑 `totp`，宁可报错也不退 passkey |
| 4 | 登录成功后的 `code` 被丢掉 | `no_access_token`：外部回调地址被当普通页面 GET | `continue_url` 以 `http://localhost:1455` 开头时直接解析 `code`，且**全程共用一份 PKCE**（否则 verifier 不匹配） |
| 5 | 缺 `mfa/issue_challenge` | 部分账号拿到 mfa 页后 verify 一直不通过 | 先 `POST /api/accounts/mfa/issue_challenge {id,type:"totp",force_fresh_challenge:false}` 再 verify |

这三条修完后，同一账号一次通过：

```
建立会话 → 登录(密码通过) → 2FA(动态码通过) → 换取 token → 生成文件
plan=free  RT=rt.1.****（真实令牌）  19.8s/2 账号
```

## 9.1 与参考实现的差异（含踩过的坑）

先说清定位：**这不是 fork**。第一版是按 README + `vendor/lib/session_formats.py` 重写的；
后来把参考仓库整份拉下来逐条比对，差异与判定如下。

### 9.1 参考有、我漏了 → 已追平（这些不算"改进"，是我写错/写漏）

| 点 | 参考做法 | 我第一版 | 现状 |
| --- | --- | --- | --- |
| `username` 形状 | `{"kind":"email","value":"..."}` | 写成字符串，直接 400 | 已改对象。**400 是我照旧文章写错，不是上游改接口** |
| 密码步 sentinel | 单独取 `flow=password_verify` | 复用 `authorize_continue` 的 token | 已分步获取 |
| 提交前先访问页面 | `_visit_oauth_page(password_page_url)` | 直接 POST → `Invalid authorization step` | 每步先 `_walk(step_url)` |
| RUM 头 | 每个 POST 带 `x-datadog-*` | 无 | 已加（`fingerprint.py`） |
| 首页预热 | `visit_homepage()` 落地 cf cookie | 直接打 csrf | 已加 |
| TLS 指纹 | curl_cffi `impersonate=chromeXXX` | httpx（OpenSSL 特征） | 已加，`REAUTH_IMPERSONATE=none` 可关 |
| 无 refresh_token | 直接判失败，不交付 | 只 warn，照样出文件 | 已改为失败，`REAUTH_REQUIRE_REFRESH_TOKEN=0` 可关 |

### 9.1.1 「改成密码登录」的正确协议动作（实测）

验证页上那个「Use password instead」不是 GET `/log-in/password`：

| 尝试 | 结果 |
| --- | --- |
| GET `/log-in/password` → POST `password/verify` | `400 invalid_auth_step` |
| 同上但带 `?auth_page=<token>` 和验证页 Referer | 仍 `400 invalid_auth_step` |
| POST `password/verify` 直接换 Referer 到验证页 | `409 invalid_state` |
| **POST `/api/accounts/authorize/continue` + `{"username":{...},"screen_hint":"login"}`** | **200 `page=login_password`** ✅ |

所以驱动里的顺序是：验证页 → 先 `_request_password_screen()`（重提 continue + `screen_hint=login`）
→ 拿到 `login_password` 再走正常密码步；失败才换设备 id 重建会话，仍失败才报 `email_otp_required`。

### 9.2 我加了、但实测**无效甚至有害**的

- **`login_hint` + `screen_hint=login_or_signup`**：抄参考 `ChatGPTClient.signin()` 的参数，
  实测（同 IP、同指纹、不同 fake 账号对照）会把落地页从 `/log-in` 推到 `/email-verification`，
  直接踩进邮箱验证分支。**已删除**，仅保留 `ext-oai-did` + `auth_session_logging_id`。
- **`repair_body` 自愈层**：本意是防上游改字段，实际是在掩盖我自己写错的形状。
  它现在只在真出 `invalid_type` / `unknown_parameter` 时兜底，**不再作为主路径**，
  触发时会原样上抛原始 `error.code`。保留理由见 9.3。

### 9.3 参考没有、我保留的（超集，非"改动"）

- 六种输出：参考只有 `cpa / sub2api / cockpit`，这里有 `+ 9router / codex auth.json / axonhub`
- `mock` 驱动 + 62 个单测：参考靠真实网络验证，测试覆盖没这么厚
- `browser`（Playwright）驱动：参考没有，协议彻底挂时可退
- 诊断脚本 `tools/diagnose_*.py`、`tools/probe_flow.py`：参考没有，定位 400 全靠它们
- 自建任务/下载鉴权（HMAC + HttpOnly cookie）：参考用另一套（`app/security.py`）
- `repair_body`：保留为"契约漂移探测器"，触发即说明上游变了，日志会带 `param`

### 9.4 仍未对齐的（已知缺口，不装懂）

| 缺口 | 参考怎么处理 | 影响 |
| --- | --- | --- |
| consent / workspace 选择 | `_oauth_submit_workspace_and_org()` + `_oauth_follow_for_code()` | Team/企业号可能停在 consent 页 |
| 邮箱 OTP 登录 | 接 IMAP 收码（`mail_client`） | 只开邮箱验证码的账号跑不通 |
| 密码 401 后 `passwordless/send-otp` 兜底 | 有 | 少一条自救路径 |
| 多账号缓存 / 复用 | `app/cache.py` | 这里每个账号全新会话，更慢但更干净 |
| 代理池 / 指纹池轮换 | `settings.impersonate_pool` | 这里单出口单指纹 |

---

## 9.5 风控到底判什么（实测记录）

| 层级 | 信号 | 本项目对策 | 实测结论 |
| --- | --- | --- | --- |
| 账号 | 新设备 / 异常地点 / 账号只开邮箱码 | 无解，只能收信 | 三次 `continue` 都强制 `email_otp_verification`，说明是账号级判定 |
| IP | 机房 IP、同 IP 多账号 | 出口代理 | 7897 非住宅 IP，会加重 |
| TLS/HTTP2 | JA3/JA4、cipher 顺序、header 顺序 | curl_cffi `impersonate` | httpx 的 OpenSSL 特征一眼脚本 |
| JS 运行时 | `navigator.webdriver`、CDP、headless UA | 不用浏览器跑登录 | **headless Chrome 直接吃 Cloudflare `Just a moment...`** |
| 行为 | 无鼠标轨迹、机械间隔 | `min_interval` / 随机 UA | 只能缓解 |

### 为什么不用 Playwright 跑登录

实测（Chrome 158 headless + 全新 profile + 同一出口）：

```
landed: https://auth.openai.com/oauth/authorize
title : Just a moment...        ← Cloudflare 挑战页
```

同一条链路上 curl_cffi 能直接拿到 `/log-in` 并 `continue 200`。所以「换浏览器」不是解法，
参考项目也压根没有浏览器，它靠 curl_cffi + Datadog 头 + 首页预热 + 分步 sentinel，
**邮箱验证码仍然是接 IMAP 收的**（`_handle_otp_verification`）。

### 三条可用路径

1. **借已登录浏览器换 token**（`tools/grant_from_browser.py`）
   必须：有头模式 + 已登录过 chatgpt.com 的真实 profile。只做最后一步 PKCE 授权码交换，
   不碰密码与验证码。检测到 `Just a moment...` 会明确提示。
2. **IMAP 收码**（`app/mailbox.py`，默认关闭）
   `REAUTH_IMAP_*` 配好即自动：触发发信 → 轮询 → 提取 6 位码 → `email-otp/validate`。
   iCloud 需 App 专用密码。
3. **住宅代理 + 指纹池**：只降低"新设备"概率，不解决收信，成本最高。

---

## 9.6 CDP 登录耗时：72s → 19s（逐段实测）

CDP 慢不是浏览器慢，是四个"看不见的等待"。逐段打点后按收益排序修掉：

| # | 问题 | 耗时 | 修法 |
| --- | --- | --- | --- |
| 1 | `context.request.get("https://chatgpt.com/api/auth/session")` 做账号探测 | **4.0s，每次卡满** | Playwright 的 `APIRequestContext` **不继承 Chrome 的 `--proxy-server`**，直连 chatgpt.com 必然超时。该探测删除，串号改用"URL 判定 + token 邮箱校验"兜住 |
| 2 | 同一接口读 `sessionToken`，8s → 3s 仍卡满 | **8.0s → 1.2s 上限** | 只补 `sessionToken`，拿不到不影响 cpa/sub2api，超时压到 1.2s |
| 3 | 启动 Chrome 未传 `--proxy-server`，靠系统代理 | 每个请求绕一圈 | `ensure_chrome(..., proxy=settings.proxy_url)` + `--proxy-bypass-list=<-loopback>` |
| 4 | 填表后固定 `settle(2.5/4.0)` 无脑 sleep | **~6s** | 改成盯 URL：一变就返回，只有页面不动才等到上限 |

最终实测（真实账号，CDP 驱动）：

```
总耗时 19.0s
  建立会话   1.09s   already-running（看护已拉起）
  授权页     1.52s
  填写邮箱   0.06s
  填写密码   5.95s   ← 服务端验密码的响应时间
  2FA        3.62s   ← 服务端校验 TOTP
  换取 token 6.44s   ← 换 token + 读会话 1.2s 上限
  生成文件   0.02s
```

剩下 19s 里约 15s 是**服务端固有耗时**（验密码 / 校验 TOTP / 下发 token），不是本地开销。
再压缩只能靠多实例并行（`REAUTH_CDP_ENDPOINTS`，2 个端点即 2 路）。

---

## 10. 常见问题

**`invalid_password`** — 密码错，或该账号已开启 passkey/邮箱验证码。消息里会带上游原始码 `invalid_username_or_password`。

**`add_phone_required`** — 上游要求绑手机。纯协议和浏览器都过不去，属于账号侧限制，不是代码问题。

**`mfa_failed`** — 密钥不对或本机时钟偏差。TOTP 对时间敏感，先 `w32tm /resync`；代码已自带 ±1 窗口重试。

**文件能用但很快 401** — 说明只有 `access_token` 没有 `refresh_token`（第二段没成功）。
检查代理是否稳定、`REAUTH_SENTINEL_TOKEN` 是否需要注入；成功时前端会显示「有 RT」徽标。

**`token_exchange_failed`** — 授权码一次性。同一 code 重复兑换必失败，重登一次即可。

**`step_invalid` / `contract_changed`** — 上游又改协议了。先跑第 9 节的诊断脚本定位 `error.param`，
再改 `_post_adaptive` 的初始 body 或 `repair_body` 的映射，格式层不用动。

---

## 11. 目录

```
app/
  main.py            FastAPI 路由（令牌/提交/转换/查询/下载）
  runner.py          任务编排：解析→登录→2FA→换 token→生成文件→打包
  jobs.py            内存任务存储 + TTL 清理
  security.py        HMAC 令牌 + 滑动窗口限流
  account_parser.py  账号行解析
  totp.py            RFC 6238（纯标准库）
  pkce.py            PKCE S256 + state
  jwtutil.py         claims 读取 / 占位 id_token 合成
  session_formats.py 六种格式 + 反向解析
  exporter.py        落盘与 zip
  drivers/
    openai_protocol.py  纯 HTTP 两段式登录
    openai_browser.py   Playwright 驱动
    sentinel.py         sentinel PoW
    mock.py             离线驱动
web/index.html       单文件前端（无构建）
cli.py               命令行
tests/               62 个用例
```
