# SecretShield Web Guard v1.0.0 — Bilingual Store Listing & Launch Playbook

> **Target Stores**:
> 1. **Microsoft Edge Add-ons Partner Center** (`$0` FREE developer registration — works seamlessly in Edge & Chrome-compatible Chromium browsers!)
> 2. **Chrome Web Store Developer Dashboard** (`$5` one-time registration)
>
> **Upload Package**: `dist/secretshield-web-guard-v1.0.0.zip` (clean Manifest V3 archive with `manifest.json` at root).

---

## 1. EU DSA Non-Trader Declaration Guidance (Protect Personal Home Address!)

Both **Microsoft Edge Add-ons** and **Chrome Web Store** require an EU Digital Services Act (DSA) trader status declaration:

- **Select: "Non-Trader" (非商业交易者 / Individual non-commercial hobbyist/open-source developer)**!
- **Why this listing qualifies cleanly as Non-Trader**:
  - `SecretShield Web Guard` is a **100% FREE, MIT open-source** browser extension with **zero in-app payments, zero subscriptions, zero ads, and zero paid paywalls inside the extension**.
  - Selecting **Non-Trader** avoids exposing your personal home street address and phone number publicly on EU store pages under DSA Article 30.
  - Keep extension description focused on its free, open-source offline security utility (avoid commercial pricing tables inside the store listing copy).

---

## 2. English Store Listing (Microsoft Edge Add-ons & Chrome Web Store)

### Extension Name
`SecretShield Web Guard — Offline AI Paste Shield`

### Short Summary (≤ 132 chars)
`100% offline paste guard stopping API key, password, phone & private key leaks into ChatGPT, Claude, DeepSeek, Kimi & Gemini.`

### Category
- Primary: **Developer Tools** (or **Privacy & Security** on Edge Add-ons)

### Detailed Description (EN)
```text
Stop accidentally pasting live API keys, database passwords, JWT tokens, phone numbers, emails, or EVM private keys into web AI chats!

SecretShield Web Guard is a 100% offline, zero-network Manifest V3 browser extension designed for developers, engineers, and privacy-conscious AI users. Whenever you paste text into ChatGPT, Claude, DeepSeek, Kimi, Gemini, Doubao, or Tongyi Qianwen, SecretShield inspects the pasted text locally in your browser before it ever enters the chat box.

KEY FEATURES
• Instant Paste Interception: Catches secrets in real time on both standard textareas and modern ProseMirror/React rich chat composers.
• Isolated Floating Guard Card: Shows exact severity badges (CRITICAL / HIGH / MEDIUM), masked previews (never exposing full keys), and deterministic replacement placeholders.
• 3 Instant Choices:
  1. Paste Redacted (Safe) — Replaces each secret with deterministic tokens like [REDACTED_OPENAI_KEY_1], [REDACTED_ZHIPU_GLM_KEY_1], or [REDACTED_PHONE_1]. Identical secrets map to the same placeholder so AI models retain full debugging context without seeing a single real credential.
  2. Paste Original Anyway — Explicit override whenever you genuinely intend to paste the original content.
  3. Cancel — Aborts the paste cleanly (or press Esc).
• Optional Auto-Redact Mode: Automatically replaces secrets on paste with a discreet local confirmation banner and quick undo.
• Quick Offline Mini-Redactor in Popup: Test or sanitize arbitrary snippets anytime right from the toolbar popup.
• Bilingual Interface: Switch effortlessly between English and Chinese (EN / 中文).

12 BUILT-IN OFFLINE DETECTION RULES
1. AI Provider Keys (OpenAI sk-/sk-proj-, Anthropic sk-ant-, MiniMax sk-cp-)
2. Zhipu GLM API Keys
3. GitHub Personal, OAuth & Fine-Grained Tokens
4. AWS IAM (AKIA/ASIA) & Google Cloud / Firebase (AIza) Keys
5. Stripe Live Keys, Slack Tokens & Webhook Signing Secrets
6. JSON Web Tokens (JWT) with Base64URL JSON header/payload verification
7. PEM Cryptographic Private Keys (RSA, EC, OpenSSH, PKCS8)
8. Database Connection URIs with embedded passwords (PostgreSQL, MySQL, MongoDB, Redis, AMQP)
9. EVM 64-Hex Private Keys (context-aware: ignores SHA-256 commit & tx hashes!)
10. Email Addresses (excludes @2x.png asset filenames)
11. China +86 & International Phone Numbers
12. Private / Internal IPv4 Addresses (RFC 1918 / CGNAT; excludes 127.0.0.1 & 0.0.0.0)

STRICT PRIVACY & MINIMAL PERMISSIONS
• 100% Offline: Zero network requests, zero analytics, zero telemetry, zero remote scripts.
• Minimal Permissions: Requests ONLY "storage" (to save your local toggle settings & local blocked counter) and strictly scoped host access to the 7 supported AI chat platforms. Zero "tabs" spying and zero "<all_urls>" wildcard access.
• Open Source (MIT License).
```

---

## 3. 中文商店上架文案（Microsoft Edge 加载项 / Chrome 应用商店中文区）

### 插件名称
`SecretShield Web Guard — AI 对话防泄密粘贴盾（100% 纯离线）`

### 简短描述（≤ 132 字符）
`100%纯离线防泄密扩展：在向ChatGPT/Claude/DeepSeek/Kimi/Gemini/豆包/通义粘贴API Key、数据库密码、+86手机号或私钥前实时拦截脱敏。`

### 详细介绍（中文）
```text
写代码排错、让 AI 改文案或分析日志时，最怕顺手把 .env 里的 API Key、数据库连接密码、+86 手机号、个人邮箱或 EVM 私钥直接粘贴进网页 AI 对话框！

SecretShield Web Guard 是一款 100% 纯离线、零网络请求的 Manifest V3 浏览器防泄密插件。支持 ChatGPT、Claude、DeepSeek、Kimi、Gemini、豆包与通义千问，在敏感信息进入输入框前的一瞬间于本地完成拦截与脱敏。

核心功能
• 粘贴前实时拦截：精准适配 <textarea> 与现代富文本 contenteditable（ProseMirror / React）AI 对话输入框。
• 独立 Shadow DOM 防护浮窗：不受网页样式干扰，直观展示敏感项风险等级（高危 / 中危 / 隐私）、脱敏掩码预览及确定性占位符。
• 3 个极速操作按钮：
  1. 脱敏粘贴（安全）—— 一键将敏感内容替换为 [REDACTED_ZHIPU_GLM_KEY_1]、[REDACTED_OPENAI_KEY_1]、[REDACTED_PHONE_1] 等确定性占位符；相同密钥映射到同一编号，既保留完整排错上下文，又确保 0 字节真实密钥外泄。
  2. 仍粘贴原文 —— 确有需要时可手动放行。
  3. 取消（或按 Esc）—— 立即中止粘贴。
• 自动静默脱敏模式：开启后粘贴即自动脱敏，并在输入框上方弹出轻量化本地提示条（支持随时撤销改贴原文）。
• 弹窗内置离线脱敏沙盒：点击工具栏图标即可查看本地累计拦截次数、一键切换中英文（EN / 中文）、开关手机号/邮箱 PII 检测，或随时进行离线文本脱敏测试。

内置 12 类离线检测规则（含香农熵与误报过滤）
1. AI 服务商密钥（OpenAI sk-/sk-proj-、Anthropic sk-ant-、MiniMax sk-cp-）
2. 智谱 GLM API 密钥
3. GitHub 访问令牌（ghp_ / gho_ / github_pat_）
4. AWS (AKIA/ASIA) 与 Google Cloud (AIza) 云密钥
5. Stripe 生产密钥、Slack 令牌与 Webhook 签名密钥
6. JSON Web Token (JWT)（严格校验 Base64URL JSON 头与载荷）
7. PEM 加密私钥块（RSA / EC / OpenSSH / PKCS8）
8. 含密码数据库连接串（PostgreSQL / MySQL / MongoDB / Redis / AMQP）
9. EVM 64位十六进制私钥（上下文智能感知，绝不误报 SHA-256 哈希）
10. 电子邮箱地址（自动排除 @2x.png 等静态资源文件名）
11. 中国 +86 / 11位手机号及国际电话号码
12. 内网私有 IPv4 地址（排除 127.0.0.1 与 0.0.0.0）

极简权限与零数据收集承诺
• 100% 纯离线运行：0 网络请求、0 遥测统计、0 云端上传、0 第三方运行时依赖。
• 最小权限原则：仅申请 "storage" 本地存储权限（仅用于保存本地开关偏好与本地拦截计数）以及上述 7 个 AI 网页对话域名的定向权限；绝不申请 tabs 权限，绝不申请 <all_urls> 全站权限。
```

---

## 4. Permission Justifications (Copy-Paste for Store Review Form)

- **Single Purpose Description**:
  > Detect and redact sensitive credentials and personally identifiable information (API keys, database passwords, private keys, emails, and phone numbers) locally in the browser before a user pastes them into supported AI chat web applications.

- **`storage` Permission Justification**:
  > Used exclusively with `chrome.storage.local` to persist the user's local preferences (extension enabled toggle, auto-redact toggle, PII email/phone detection toggle, EN/ZH language choice) and the local-only count of secrets blocked for the toolbar badge. No data is synced or transmitted externally.

- **Host Permissions (`chatgpt.com`, `chat.openai.com`, `claude.ai`, `chat.deepseek.com`, `kimi.moonshot.cn`, `gemini.google.com`, `www.doubao.com`, `tongyi.aliyun.com`) Justification**:
  > Strictly scoped to the 7 major web AI chat platforms where users paste code, logs, and text into prompt composers. Content scripts run exclusively on these domains to listen for paste events inside chat input boxes and render an isolated local Shadow DOM redaction card when a secret is detected.

- **Remote Code Declaration**:
  > **No, I am not using remote code.** All detection logic, UI assets, and stylesheets are bundled 100% inside the extension package (`script-src 'self'; object-src 'none'`).

---

## 5. Privacy Policy Declaration ("Zero Data Collected")

*(Paste directly into Edge Add-ons / Chrome Web Store Privacy Practices tab or link to your GitHub README / static privacy page.)*

**SecretShield Web Guard Privacy Policy**
- **Data Collection**: **Zero data collected.** SecretShield Web Guard does **not** collect, store remotely, transmit, sell, or share any personal data, clipboard contents, prompts, secrets, browsing history, or analytics.
- **Local-Only Processing**: All secret/PII pattern detection and text redaction execute 100% locally inside the user's browser memory. Pasted text never leaves the device.
- **Local Storage Only**: User preferences (protection toggle, auto-redact toggle, PII detection toggle, UI language) and a numeric counter of locally blocked secrets are stored strictly on-device via `chrome.storage.local`.
- **Network Requests**: Zero. The extension makes no outbound HTTP/HTTPS, WebSocket, or beacon requests.
- **Contact**: Support & bug reports via GitHub Issues (`https://shah-limon.github.io/devcrypto-hub/secretshield/`).
