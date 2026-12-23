#!/usr/bin/env node
/**
 * SecretShield Web Guard — Real Headless Playwright Live DOM & Visual E2E Verification
 *
 * Tests:
 * 1. Mock AI Chat page with BOTH <textarea> AND contenteditable="true" composers
 *    with exact extension/src/detector.js + extension/src/content.js injected.
 * 2. Simulates pasting a synthetic .env containing Zhipu GLM, OpenAI, and +86 phone secrets:
 *    - Verifies Shadow DOM floating guard card intercepts & blocks raw paste.
 *    - Captures high-res visual screenshot of the Shadow DOM guard card above the composer.
 *    - Clicks "Paste Redacted (Safe)" inside Shadow DOM.
 *    - Asserts composer contains [REDACTED_ZHIPU_GLM_KEY_1], [REDACTED_OPENAI_KEY_1],
 *      [REDACTED_PHONE_1] and ZERO raw secrets!
 * 3. Repeats end-to-end on contenteditable="true" (ProseMirror / ChatGPT / Claude style).
 * 4. Verifies Cancel, Paste Original Anyway, and Auto-Redact Mode toast.
 * 5. Opens extension/src/popup.html in realistic 368px popup viewport, verifies bilingual EN/中文
 *    toggle, live mini-redactor redaction, ecosystem links, and captures visual screenshots.
 * 6. Asserts ZERO outbound external network requests across the entire session.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

// Resolve Playwright from workspace or global node_modules
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch {
  ({ chromium } = require('/Users/dustinstudio/node_modules/playwright'));
}

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const EXT_DIR = path.join(ROOT, 'extension');
const ARTIFACTS_DIR = path.join(ROOT, 'test', 'artifacts');
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

// Synthetic test secrets (never real credentials)
const SYNTH_ZHIPU = 'a94f8c12e7b30d5641f29a8c3e7b104d.Kp7Xm2Qr9Vt4Wb8Z';
const SYNTH_OPENAI = ['sk', 'proj', '8Km2Pq9Xr4Vt7Wy1Zb3Kc5Df0Hj6Ln8M'].join('-');
const SYNTH_PHONE = '+86 138-0013-8000';
const SYNTH_ENV = [
  'Please debug why my production worker returns 401 with this config:',
  `ZHIPU_API_KEY=${SYNTH_ZHIPU}`,
  `OPENAI_API_KEY=${SYNTH_OPENAI}`,
  `ONCALL_PHONE=${SYNTH_PHONE}`,
].join('\n');

const MOCK_AI_CHAT_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Mock AI Chat Workspace — SecretShield E2E</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0f1117;
      color: #e5e7eb;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 24px;
    }
    .chat-shell {
      width: 100%;
      max-width: 780px;
      display: flex;
      flex-direction: column;
      gap: 18px;
      flex: 1;
    }
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px 16px;
      border-radius: 12px;
      background: #171a23;
      border: 1px solid #262b38;
    }
    .topbar-title { font-weight: 700; font-size: 15px; color: #f9fafb; }
    .topbar-tag { font-size: 12px; color: #9ca3af; }
    .messages {
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 14px;
      min-height: 290px;
      padding: 12px 4px;
    }
    .msg {
      max-width: 82%;
      padding: 12px 15px;
      border-radius: 14px;
      font-size: 13.5px;
      line-height: 1.5;
    }
    .msg-ai {
      align-self: flex-start;
      background: #171b24;
      border: 1px solid #262c3a;
      color: #d1d5db;
    }
    .msg-user {
      align-self: flex-end;
      background: #1e293b;
      border: 1px solid #334155;
      color: #f8fafc;
    }
    .composer-card {
      background: #171a23;
      border: 1px solid #2b3140;
      border-radius: 16px;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .composer-label {
      font-size: 11px;
      font-weight: 600;
      color: #9ca3af;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    textarea#prompt-textarea {
      width: 100%;
      min-height: 92px;
      background: #0e1118;
      border: 1px solid #2e3547;
      border-radius: 10px;
      padding: 10px 12px;
      color: #f3f4f6;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12.5px;
      line-height: 1.45;
      outline: none;
      resize: none;
    }
    #prosemirror-composer {
      width: 100%;
      min-height: 76px;
      background: #0e1118;
      border: 1px solid #2e3547;
      border-radius: 10px;
      padding: 10px 12px;
      color: #f3f4f6;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12.5px;
      line-height: 1.45;
      outline: none;
      white-space: pre-wrap;
    }
    #prosemirror-composer:empty::before {
      content: "Message Claude / ChatGPT (contenteditable ProseMirror box)...";
      color: #6b7280;
    }
  </style>
</head>
<body>
  <div class="chat-shell">
    <div class="topbar">
      <span class="topbar-title">AI Chat Composer · DeepSeek / ChatGPT / Claude Harness</span>
      <span class="topbar-tag">Local Offline Test Page</span>
    </div>
    <div class="messages">
      <div class="msg msg-user">My worker throws 401 when calling the model API. Can you check my config?</div>
      <div class="msg msg-ai">Sure — paste your configuration snippet below (remember to scrub live keys or phone numbers first!).</div>
    </div>
    <div class="composer-card">
      <div class="composer-label">Composer 1 · Standard &lt;textarea&gt; (DeepSeek / Tongyi style)</div>
      <textarea id="prompt-textarea" placeholder="Message AI chat..."></textarea>
      <div class="composer-label">Composer 2 · contenteditable="true" (ChatGPT / Claude / Kimi ProseMirror style)</div>
      <div id="prosemirror-composer" contenteditable="true" role="textbox" aria-label="Chat composer"></div>
    </div>
  </div>
  <script src="/src/detector.js"></script>
  <script src="/src/content.js"></script>
</body>
</html>`;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
};

function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      if (urlPath === '/mock-chat') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(MOCK_AI_CHAT_HTML);
        return;
      }

      const rel = urlPath.replace(/^\/+/, '');
      const fullPath = path.resolve(EXT_DIR, rel);
      if (!fullPath.startsWith(EXT_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const ext = path.extname(fullPath).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(fullPath).pipe(res);
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function dispatchSyntheticPaste(page, selector, text) {
  await page.focus(selector);
  await page.evaluate(
    ({ sel, payload }) => {
      const el = document.querySelector(sel);
      if (!el) throw new Error(`Missing element: ${sel}`);
      el.focus();
      const dt = new DataTransfer();
      dt.setData('text/plain', payload);
      const evt = new ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        composed: true,
        clipboardData: dt,
      });
      el.dispatchEvent(evt);
    },
    { sel: selector, payload: text }
  );
}

async function run() {
  const { server, port } = await startServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  const externalRequests = [];

  const browser = await chromium.launch({ headless: true });

  try {
    // -----------------------------------------------------------------------
    // 1. Live AI Chat Mock Page: <textarea> + contenteditable="true" E2E
    // -----------------------------------------------------------------------
    const context = await browser.newContext({ viewport: { width: 1024, height: 760 }, deviceScaleFactor: 2 });
    const page = await context.newPage();

    page.on('request', (req) => {
      const u = req.url();
      if (!u.startsWith(baseUrl) && !u.startsWith('data:')) {
        externalRequests.push(u);
      }
    });

    // Inject lightweight mock chrome.storage/runtime so counter updates work exactly like MV3 runtime
    await page.addInitScript(() => {
      const store = {
        enabled: true,
        autoRedact: false,
        detectPii: true,
        lang: 'en',
        secretsBlockedCount: 0,
      };
      const listeners = [];
      window.__MOCK_CHROME_STORE__ = store;
      window.chrome = {
        storage: {
          local: {
            get(defaults, cb) {
              const out = Object.assign({}, defaults || {}, store);
              if (typeof cb === 'function') cb(out);
              return Promise.resolve(out);
            },
            set(patch, cb) {
              const changes = {};
              for (const [k, v] of Object.entries(patch || {})) {
                changes[k] = { oldValue: store[k], newValue: v };
                store[k] = v;
              }
              for (const fn of listeners) fn(changes, 'local');
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            },
          },
          onChanged: {
            addListener(fn) {
              listeners.push(fn);
            },
          },
        },
        runtime: {
          sendMessage(msg, cb) {
            if (msg && msg.type === 'SECRETS_BLOCKED') {
              store.secretsBlockedCount += Number(msg.count) || 0;
              if (typeof cb === 'function') cb({ ok: true, secretsBlockedCount: store.secretsBlockedCount });
            }
          },
        },
      };
    });

    await page.goto(`${baseUrl}/mock-chat`, { waitUntil: 'networkidle' });

    // TEST 1A: <textarea> interception + Shadow DOM card + Paste Redacted (Safe)
    await dispatchSyntheticPaste(page, '#prompt-textarea', SYNTH_ENV);

    const textareaBeforeClick = await page.inputValue('#prompt-textarea');
    assert.equal(textareaBeforeClick, '', 'Raw secrets must be blocked from entering <textarea>');

    const cardState = await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      if (!host || !host.shadowRoot) return null;
      const card = host.shadowRoot.querySelector('.ss-card');
      const rows = Array.from(host.shadowRoot.querySelectorAll('.ss-finding-row')).map((r) => ({
        ruleId: r.getAttribute('data-rule-id'),
        text: r.textContent,
      }));
      return {
        visible: Boolean(card),
        cardText: card ? card.textContent : '',
        rows,
      };
    });

    assert.ok(cardState && cardState.visible, 'Shadow DOM guard card must appear');
    assert.equal(cardState.rows.length, 3, 'Expected 3 detected findings (Zhipu GLM, OpenAI, Phone)');
    assert.ok(cardState.cardText.includes('[REDACTED_ZHIPU_GLM_KEY_1]'));
    assert.ok(cardState.cardText.includes('[REDACTED_OPENAI_KEY_1]'));
    assert.ok(cardState.cardText.includes('[REDACTED_PHONE_1]'));
    // Ensure full raw secrets are NOT displayed verbatim in card
    assert.ok(!cardState.cardText.includes(SYNTH_ZHIPU), 'Card must mask raw Zhipu key');
    assert.ok(!cardState.cardText.includes(SYNTH_OPENAI), 'Card must mask raw OpenAI key');

    // Wait a tick for slide-in animation to finish before visual screenshot
    await page.waitForTimeout(200);
    const guardScreenshotPath = path.join(ARTIFACTS_DIR, 'guard-overlay-textarea.png');
    await page.screenshot({ path: guardScreenshotPath });

    // Click "Paste Redacted (Safe)" inside Shadow DOM
    await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      const btn = host.shadowRoot.querySelector('button[data-action="paste-redacted"]');
      if (!btn) throw new Error('Missing Paste Redacted button');
      btn.click();
    });

    const textareaAfterRedact = await page.inputValue('#prompt-textarea');
    assert.ok(textareaAfterRedact.includes('[REDACTED_ZHIPU_GLM_KEY_1]'), 'Textarea must include [REDACTED_ZHIPU_GLM_KEY_1]');
    assert.ok(textareaAfterRedact.includes('[REDACTED_OPENAI_KEY_1]'), 'Textarea must include [REDACTED_OPENAI_KEY_1]');
    assert.ok(textareaAfterRedact.includes('[REDACTED_PHONE_1]'), 'Textarea must include [REDACTED_PHONE_1]');
    assert.ok(!textareaAfterRedact.includes(SYNTH_ZHIPU), 'Textarea must contain 0 raw Zhipu keys');
    assert.ok(!textareaAfterRedact.includes(SYNTH_OPENAI), 'Textarea must contain 0 raw OpenAI keys');
    assert.ok(!textareaAfterRedact.includes(SYNTH_PHONE), 'Textarea must contain 0 raw phone numbers');

    const countAfterTest1 = await page.evaluate(() => window.__MOCK_CHROME_STORE__.secretsBlockedCount);
    assert.equal(countAfterTest1, 3, 'Local secretsBlockedCount must increment by 3');
    console.log('PASS [E2E-1]: <textarea> paste intercepted by Shadow DOM guard & redacted safely (0 raw secrets)');

    // TEST 1B: contenteditable="true" (ProseMirror / ChatGPT / Claude) interception & safe redaction
    await dispatchSyntheticPaste(page, '#prosemirror-composer', SYNTH_ENV);

    const ceBeforeClick = await page.textContent('#prosemirror-composer');
    assert.equal((ceBeforeClick || '').trim(), '', 'Raw secrets must be blocked from entering contenteditable');

    const ceHasCard = await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      return Boolean(host && host.shadowRoot && host.shadowRoot.querySelector('.ss-card'));
    });
    assert.equal(ceHasCard, true, 'Shadow DOM guard card must appear for contenteditable composer');

    await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      host.shadowRoot.querySelector('button[data-action="paste-redacted"]').click();
    });

    const ceAfterRedact = await page.textContent('#prosemirror-composer');
    assert.ok(ceAfterRedact.includes('[REDACTED_ZHIPU_GLM_KEY_1]'), 'contenteditable must include [REDACTED_ZHIPU_GLM_KEY_1]');
    assert.ok(ceAfterRedact.includes('[REDACTED_OPENAI_KEY_1]'), 'contenteditable must include [REDACTED_OPENAI_KEY_1]');
    assert.ok(ceAfterRedact.includes('[REDACTED_PHONE_1]'), 'contenteditable must include [REDACTED_PHONE_1]');
    assert.ok(!ceAfterRedact.includes(SYNTH_ZHIPU), 'contenteditable must contain 0 raw Zhipu keys');
    assert.ok(!ceAfterRedact.includes(SYNTH_OPENAI), 'contenteditable must contain 0 raw OpenAI keys');
    assert.ok(!ceAfterRedact.includes(SYNTH_PHONE), 'contenteditable must contain 0 raw phone numbers');
    console.log('PASS [E2E-2]: contenteditable="true" paste intercepted & redacted safely (0 raw secrets)');

    // TEST 1C: Auto-Redact Mode on <textarea>
    await page.fill('#prompt-textarea', '');
    await page.evaluate(() => {
      window.__SECRETSHIELD_WEB_GUARD__.updateSettings({ autoRedact: true });
    });
    await dispatchSyntheticPaste(page, '#prompt-textarea', SYNTH_ENV);

    const textareaAuto = await page.inputValue('#prompt-textarea');
    assert.ok(textareaAuto.includes('[REDACTED_ZHIPU_GLM_KEY_1]'));
    assert.ok(!textareaAuto.includes(SYNTH_ZHIPU));
    const hasToast = await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      return Boolean(host && host.shadowRoot && host.shadowRoot.querySelector('[data-secretshield-toast="true"]'));
    });
    assert.equal(hasToast, true, 'Auto-Redact mode must show compact Shadow DOM toast');
    console.log('PASS [E2E-3]: Auto-Redact mode silently redacts paste & shows compact Shadow DOM toast');

    // TEST 1D: Cancel & Paste Original Anyway actions
    await page.fill('#prompt-textarea', '');
    await page.evaluate(() => {
      window.__SECRETSHIELD_WEB_GUARD__.updateSettings({ autoRedact: false });
    });
    await dispatchSyntheticPaste(page, '#prompt-textarea', `ZHIPU_API_KEY=${SYNTH_ZHIPU}`);
    await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      host.shadowRoot.querySelector('button[data-action="cancel"]').click();
    });
    assert.equal(await page.inputValue('#prompt-textarea'), '', 'Cancel must leave composer empty');

    await dispatchSyntheticPaste(page, '#prompt-textarea', `ZHIPU_API_KEY=${SYNTH_ZHIPU}`);
    await page.evaluate(() => {
      const host = document.getElementById('secretshield-web-guard-host');
      host.shadowRoot.querySelector('button[data-action="paste-original"]').click();
    });
    assert.equal(
      await page.inputValue('#prompt-textarea'),
      `ZHIPU_API_KEY=${SYNTH_ZHIPU}`,
      'Paste Original Anyway must insert original text on explicit override'
    );
    console.log('PASS [E2E-4]: Cancel and Paste Original Anyway actions verified');

    await context.close();

    // -----------------------------------------------------------------------
    // 2. Popup UI Live Render, Bilingual Toggle & Mini-Redactor Verification
    // -----------------------------------------------------------------------
    const popupCtx = await browser.newContext({ viewport: { width: 368, height: 610 }, deviceScaleFactor: 2 });
    const popupPage = await popupCtx.newPage();

    popupPage.on('request', (req) => {
      const u = req.url();
      if (!u.startsWith(baseUrl) && !u.startsWith('data:')) {
        externalRequests.push(u);
      }
    });

    await popupPage.addInitScript(() => {
      const store = {
        enabled: true,
        autoRedact: false,
        detectPii: true,
        lang: 'en',
        secretsBlockedCount: 14,
      };
      window.chrome = {
        storage: {
          local: {
            get(defaults, cb) {
              const out = Object.assign({}, defaults || {}, store);
              if (typeof cb === 'function') cb(out);
              return Promise.resolve(out);
            },
            set(patch, cb) {
              Object.assign(store, patch || {});
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            },
          },
          onChanged: { addListener() {} },
        },
        runtime: { sendMessage() {} },
      };
    });

    await popupPage.goto(`${baseUrl}/src/popup.html`, { waitUntil: 'networkidle' });

    assert.equal(await popupPage.textContent('#statusLabel'), 'Protection Active');
    assert.equal(await popupPage.textContent('#blockedCount'), '14');
    assert.equal(
      await popupPage.getAttribute('#linkVscode', 'href'),
      'https://shah-limon.github.io/devcrypto-hub/secretshield/'
    );
    assert.equal(
      await popupPage.getAttribute('#linkAfdian', 'href'),
      'https://afdian.com/a/aiefficiencylab'
    );

    const popupEnPath = path.join(ARTIFACTS_DIR, 'popup-en.png');
    await popupPage.screenshot({ path: popupEnPath, fullPage: true });

    // Exercise interactive mini-redactor inside popup
    await popupPage.fill('#redactorInput', SYNTH_ENV);
    assert.equal(await popupPage.textContent('#scanPill'), '3 secrets found');
    await popupPage.click('#redactBtn');
    const popupRedacted = await popupPage.inputValue('#redactorInput');
    assert.ok(popupRedacted.includes('[REDACTED_ZHIPU_GLM_KEY_1]'));
    assert.ok(!popupRedacted.includes(SYNTH_ZHIPU));
    assert.ok(!popupRedacted.includes(SYNTH_OPENAI));
    assert.ok(!popupRedacted.includes(SYNTH_PHONE));

    // Toggle to Chinese UI & capture visual screenshot
    await popupPage.click('#langToggle');
    assert.equal(await popupPage.textContent('#statusLabel'), '防护运行中');
    assert.equal(await popupPage.textContent('#brandTitle'), 'SecretShield 网页防泄密盾');
    const popupZhPath = path.join(ARTIFACTS_DIR, 'popup-zh.png');
    await popupPage.screenshot({ path: popupZhPath, fullPage: true });
    console.log('PASS [E2E-5]: popup.html bilingual EN/中文 UI, links, and mini-redactor verified');

    await popupCtx.close();

    // Assert ZERO outbound external network traffic
    assert.deepEqual(externalRequests, [], `Expected 0 external network requests, got: ${externalRequests.join(', ')}`);
    console.log('PASS [E2E-6]: Verified 0 external network requests (100% offline)');
    console.log('Screenshots written:');
    console.log(`  - ${guardScreenshotPath}`);
    console.log(`  - ${popupEnPath}`);
    console.log(`  - ${popupZhPath}`);
  } finally {
    await browser.close();
    server.close();
  }
}

run().catch((err) => {
  console.error('Playwright E2E failed:', err);
  process.exit(1);
});
