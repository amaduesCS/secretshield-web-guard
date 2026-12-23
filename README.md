# SecretShield Web Guard v1.0.0

**100% Offline Manifest V3 Browser Extension (Chrome / Edge / Arc / Brave) that stops developers and office workers from accidentally pasting API keys, database passwords, `+86` phone numbers, emails, or EVM private keys into AI web chats.**

**100% 纯离线浏览器插件（Chrome / Edge / Arc / Brave 通用）：在你把 API Key、数据库密码、`+86` 手机号、邮箱或 EVM 私钥粘贴进 ChatGPT、Claude、DeepSeek、Kimi、Gemini、豆包、通义千问前实时拦截并一键脱敏。**

> **Zero-Network Privacy Guarantee / 零网络隐私承诺**: Runs 100% locally in your browser with zero external runtime dependencies, zero network requests, zero telemetry, zero `tabs` spying, and zero `<all_urls>` wildcard permissions.

---

## Supported AI Chat Platforms (Strictly Scoped Host Permissions)

- **ChatGPT** (`chatgpt.com`, `chat.openai.com`)
- **Claude** (`claude.ai`)
- **DeepSeek** (`chat.deepseek.com`)
- **Kimi** (`kimi.moonshot.cn`)
- **Gemini** (`gemini.google.com`)
- **Doubao 豆包** (`www.doubao.com`)
- **Tongyi Qianwen 通义千问** (`tongyi.aliyun.com`)

---

## Key Features

- **Capture-Phase Paste Interception**: Works on both standard `<textarea>` / `<input>` fields and rich React / ProseMirror `contenteditable="true"` chat composers.
- **Isolated Shadow DOM Guard Card**: Pops cleanly above the composer with zero host-CSS interference, showing masked previews, severity badges (`CRITICAL` / `HIGH` / `MEDIUM`), and exact deterministic placeholders (`[REDACTED_ZHIPU_GLM_KEY_1]`, `[REDACTED_OPENAI_KEY_1]`, `[REDACTED_PHONE_1]`).
- **3 Instant Actions**:
  1. **`Paste Redacted (Safe)` / `脱敏粘贴（安全）`** — Inserts safe text with deterministic placeholders so identical secrets map to the same token and preserve AI debugging context.
  2. **`Paste Original Anyway` / `仍粘贴原文`** — Explicit one-click override when needed.
  3. **`Cancel` / `取消`** — Aborts paste (`Esc` also cancels).
- **Optional Auto-Redact Mode**: Silently redacts on paste and displays a compact Shadow DOM confirmation toast with quick `Paste Original` undo.
- **Bilingual Popup (`EN / 中文`)**: Live status, local-only blocked counter, quick toggles (Active, Auto-Redact, PII Phone/Email), and a built-in **Quick Offline Mini-Redactor** sandbox.

---

## 12 Built-In Offline Detection Rules

| # | Category | Example Formats Detected | Severity |
|---|---|---|---|
| 1 | **AI Provider Keys** | OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), MiniMax (`sk-cp-...`) | Critical |
| 2 | **Zhipu GLM API Keys** | `[0-9a-f]{32}.[A-Za-z0-9]{12,24}` | Critical |
| 3 | **GitHub Tokens** | `ghp_...`, `gho_...`, `github_pat_...` | Critical |
| 4 | **AWS & Google Cloud Keys** | `AKIA...`, `ASIA...`, `AIza...` | Critical |
| 5 | **Stripe / Slack / Webhook Secrets** | `sk_live_...`, `xoxb-...`, `whsec_...` | Critical |
| 6 | **JSON Web Tokens (JWT)** | `eyJ....eyJ....sig` (verified Base64URL JSON header & payload) | High |
| 7 | **PEM Private Keys** | `-----BEGIN ... PRIVATE KEY-----` | Critical |
| 8 | **Database Connection URIs** | `postgres://`, `mysql://`, `mongodb+srv://`, `redis://` with embedded passwords | Critical |
| 9 | **EVM 64-Hex Private Keys** | Context-aware near `private`/`key`/`secret` (zero false positives on SHA-256 hashes) | Critical |
| 10 | **Email Addresses (PII)** | Personal & corporate emails (excludes `@2x.png` assets) | Medium |
| 11 | **Phone Numbers (PII)** | China `+86` / 11-digit mobile & international numbers | Medium |
| 12 | **Private IPv4 Addresses** | `10.x`, `172.16–31.x`, `192.168.x`, `100.64.x`, `169.254.x` (excludes `127.0.0.1` & `0.0.0.0`) | Medium |

---

## Local Installation (Chrome / Edge / Arc / Brave)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Or upload `dist/secretshield-web-guard-v1.0.0.zip` directly to **Microsoft Edge Add-ons** (`$0` free registration) or **Chrome Web Store**.

---

## Companion Tools

- **VS Code / Cursor / Windsurf `.vsix` Suite & Online Zero-Network Sandbox**: https://shah-limon.github.io/devcrypto-hub/secretshield/
- **Afdian Pro Toolkit (爱发电 Pro 套件)**: https://afdian.com/a/aiefficiencylab

---

## Development, Testing & Packaging

```bash
# Run unit & strict Manifest V3 compliance tests (100% zero external deps)
npm test

# Run real headless Chromium Playwright Shadow DOM & popup E2E tests
npm run test:e2e

# Regenerate RGBA icons (16, 32, 48, 128)
npm run icons

# Build store-ready archive -> dist/secretshield-web-guard-v1.0.0.zip
npm run package
```

---

## License

MIT © 2026 SecretShield Dev
