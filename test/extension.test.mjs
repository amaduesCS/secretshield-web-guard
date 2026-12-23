import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const EXT_DIR = path.join(ROOT, 'extension');

const detector = require(path.join(EXT_DIR, 'src', 'detector.js'));
const background = require(path.join(EXT_DIR, 'src', 'background.js'));

const {
  BUILTIN_RULES,
  PII_RULE_IDS,
  scanText,
  redactText,
  shannonEntropy,
  isObviousPlaceholder,
  decodeBase64Url,
  maskSecretPreview,
} = detector;

// Synthetic high-entropy fixtures assembled dynamically (no real secrets ever stored).
const TOKENS = {
  openaiLegacy: ['sk', '9X4mK2pL7vN8qR3tW5yZ1cF6hJ0bD4gM'].join('-'),
  openaiProj: ['sk', 'proj', '8Km2Pq9Xr4Vt7Wy1Zb3Kc5Df0Hj6Ln8M'].join('-'),
  anthropic: ['sk', 'ant', 'api03', '7Nq3Mp9Xr2Vt5Wy8Zb4Kc6Df1Hj9Lm2P'].join('-'),
  minimax: ['sk', 'cp', '4Rt8Vx2Yz6Ab9Cd3Ef7Gh1Ij5Kl8Mn2P'].join('-'),
  zhipuGlm: 'a94f8c12e7b30d5641f29a8c3e7b104d.Kp7Xm2Qr9Vt4Wb8Z',
  githubPat: ['ghp', '8Kx2Lm9Pq4Rs7Tv1Wx3Yz5Ab6Cd8Ef0Gh2Ij'].join('_'),
  githubFineGrained: ['github', 'pat', '11A9X4MK20pL7vN8qR3tW5_yZ1cF6hJ0bD4gM8Km2Pq9Xr4'].join('_'),
  awsAccess: ['AKIA', '4R7X9M2Q8L5P3N1K'].join(''),
  googleApi: ['AIza', 'SyD8Km2Pq9Xr4Vt7Wy1Zb3Kc5Df0Hj6Ln8M'].join(''),
  stripeLive: ['sk', 'live', '7Nq3Mp9Xr2Vt5Wy8Zb4Kc6Df1Hj9Lm2P'].join('_'),
  slackBot: ['xoxb', '918273645012', '837465910283', 'Kq7Lm9Np2Rs4Tv6Wx8Yz'].join('-'),
  webhookSecret: ['whsec', '9X4mK2pL7vN8qR3tW5yZ1cF6hJ0bD4gM'].join('_'),
  jwt: [
    Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
    Buffer.from(JSON.stringify({ sub: 'usr_9821', role: 'admin', iat: 1735000000 })).toString('base64url'),
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  ].join('.'),
  pemBlock: [
    '-----BEGIN ' + 'EC PRIVATE KEY-----',
    'MHcCAQEEIP4xK9mN2pQ7rT3vW8yZ1cF6hJ0lM5nP2qR4sT6uV8wXoAoGCCqGSM49',
    '-----END ' + 'EC PRIVATE KEY-----',
  ].join('\n'),
  postgresUri: ['postgres', '://', 'app_admin', ':', 'S3cr3tP4ss!99', '@', 'db.prod.internal:5432/billing'].join(''),
  mongoUri: ['mongodb+srv', '://', 'svc_user', ':', 'M0ngo!Key77', '@', 'cluster0.example.mongodb.net/app'].join(''),
  evmPrivHex: '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318',
  sha256Hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  email: 'ops.lead@acme-corp.example',
  cnPhoneIntl: '+86 138-0013-8000',
  cnPhoneBare: '13912345678',
  usPhone: '+1 (415) 555-0199',
  privateIp: '192.168.10.42',
};

// ---------------------------------------------------------------------------
// 1. All 12 Built-in Detection Rules & Deterministic Redaction
// ---------------------------------------------------------------------------

test('Engine exposes exactly 12 built-in rules with bilingual labels', () => {
  assert.equal(BUILTIN_RULES.length, 12);
  const ids = new Set(BUILTIN_RULES.map((r) => r.id));
  assert.equal(ids.size, 12);
  for (const rule of BUILTIN_RULES) {
    assert.ok(rule.name && rule.name.length > 0);
    assert.ok(rule.nameZh && rule.nameZh.length > 0);
  }
});

test('Rule 1: OpenAI, Anthropic, MiniMax API keys detected and deterministically redacted', () => {
  const input = [
    `OPENAI_KEY=${TOKENS.openaiLegacy}`,
    `OPENAI_PROJ=${TOKENS.openaiProj}`,
    `ANTHROPIC_KEY=${TOKENS.anthropic}`,
    `MINIMAX_KEY=${TOKENS.minimax}`,
    `OPENAI_DUP=${TOKENS.openaiLegacy}`,
  ].join('\n');

  const res = redactText(input);
  assert.equal(res.count, 5);
  assert.ok(res.redactedText.includes('OPENAI_KEY=[REDACTED_OPENAI_KEY_1]'));
  assert.ok(res.redactedText.includes('OPENAI_DUP=[REDACTED_OPENAI_KEY_1]'));
  assert.ok(res.redactedText.includes('OPENAI_PROJ=[REDACTED_OPENAI_KEY_2]'));
  assert.ok(res.redactedText.includes('ANTHROPIC_KEY=[REDACTED_ANTHROPIC_KEY_1]'));
  assert.ok(res.redactedText.includes('MINIMAX_KEY=[REDACTED_MINIMAX_KEY_1]'));
  assert.ok(!res.redactedText.includes(TOKENS.openaiLegacy));
  assert.ok(!res.redactedText.includes(TOKENS.anthropic));
});

test('Rule 2: Zhipu GLM composite API key detected and redacted', () => {
  const res = redactText(`ZHIPU_API_KEY=${TOKENS.zhipuGlm}`);
  assert.equal(res.count, 1);
  assert.equal(res.findings[0].ruleId, 'zhipu_glm_key');
  assert.equal(res.redactedText, 'ZHIPU_API_KEY=[REDACTED_ZHIPU_GLM_KEY_1]');
});

test('Rule 3: GitHub tokens (ghp_, github_pat_) detected and redacted', () => {
  const res = redactText(`GH=${TOKENS.githubPat}\nPAT=${TOKENS.githubFineGrained}`);
  assert.equal(res.count, 2);
  assert.deepEqual(res.findings.map((f) => f.ruleId), ['github_token', 'github_token']);
  assert.ok(res.redactedText.includes('[REDACTED_GITHUB_TOKEN_1]'));
  assert.ok(res.redactedText.includes('[REDACTED_GITHUB_TOKEN_2]'));
});

test('Rule 4: AWS & Google Cloud API keys detected and redacted', () => {
  const res = redactText(`AWS=${TOKENS.awsAccess}\nGCP=${TOKENS.googleApi}`);
  assert.equal(res.count, 2);
  assert.ok(res.redactedText.includes('[REDACTED_AWS_ACCESS_KEY_1]'));
  assert.ok(res.redactedText.includes('[REDACTED_GOOGLE_API_KEY_1]'));
});

test('Rule 5: Stripe, Slack & Webhook secrets detected and redacted', () => {
  const res = redactText(`S=${TOKENS.stripeLive}\nSL=${TOKENS.slackBot}\nW=${TOKENS.webhookSecret}`);
  assert.equal(res.count, 3);
  assert.ok(res.redactedText.includes('[REDACTED_STRIPE_KEY_1]'));
  assert.ok(res.redactedText.includes('[REDACTED_SLACK_TOKEN_1]'));
  assert.ok(res.redactedText.includes('[REDACTED_WEBHOOK_SECRET_1]'));
});

test('Rule 6: JWT detected via browser-compatible Base64URL decoding (even without Buffer)', () => {
  const res = redactText(`Authorization: Bearer ${TOKENS.jwt}`);
  assert.equal(res.count, 1);
  assert.equal(res.findings[0].ruleId, 'jwt_token');
  assert.equal(res.redactedText, 'Authorization: Bearer [REDACTED_JWT_TOKEN_1]');

  // Verify detector.js works in pure browser context where Buffer is undefined
  const detectorSrc = fs.readFileSync(path.join(EXT_DIR, 'src', 'detector.js'), 'utf8');
  const browserSandbox = {
    globalThis: null,
    atob: globalThis.atob,
    TextDecoder: globalThis.TextDecoder,
    Uint8Array: globalThis.Uint8Array,
    Buffer: undefined,
  };
  browserSandbox.globalThis = browserSandbox;
  vm.runInNewContext(detectorSrc, browserSandbox);
  const browserRes = browserSandbox.SecretShieldDetector.redactText(`Bearer ${TOKENS.jwt}`);
  assert.equal(browserRes.count, 1);
  assert.equal(browserRes.redactedText, 'Bearer [REDACTED_JWT_TOKEN_1]');
});

test('Rule 7: PEM private key block detected and redacted', () => {
  const res = redactText(`key:\n${TOKENS.pemBlock}\nend`);
  assert.equal(res.count, 1);
  assert.equal(res.findings[0].ruleId, 'pem_private_key');
  assert.equal(res.redactedText, 'key:\n[REDACTED_PRIVATE_KEY_1]\nend');
});

test('Rule 8: Database connection URIs with embedded passwords detected and redacted', () => {
  const res = redactText(`DATABASE_URL="${TOKENS.postgresUri}"\nMONGO="${TOKENS.mongoUri}"`);
  assert.equal(res.count, 2);
  assert.ok(res.redactedText.includes('DATABASE_URL="[REDACTED_DATABASE_URI_1]"'));
  assert.ok(res.redactedText.includes('MONGO="[REDACTED_DATABASE_URI_2]"'));
});

test('Rule 9: EVM 64-hex private key detected with positive context, ignored for SHA-256 hash & public_key', () => {
  const leaky = `DEPLOYER_PRIVATE_KEY=0x${TOKENS.evmPrivHex}\nwallet_secret: ${TOKENS.evmPrivHex}`;
  const resLeaky = redactText(leaky);
  assert.equal(resLeaky.count, 2);
  assert.deepEqual(resLeaky.findings.map((f) => f.ruleId), ['evm_private_key', 'evm_private_key']);
  assert.ok(resLeaky.redactedText.includes('DEPLOYER_PRIVATE_KEY=[REDACTED_EVM_PRIVATE_KEY_1]'));
  assert.ok(resLeaky.redactedText.includes('wallet_secret: [REDACTED_EVM_PRIVATE_KEY_2]'));

  const safeHash = [
    `sha256_checksum=${TOKENS.sha256Hash}`,
    `tx_hash=0x${TOKENS.evmPrivHex}`,
    `public_key="0x${TOKENS.evmPrivHex}"`,
    `const commit = "${TOKENS.evmPrivHex}";`,
  ].join('\n');
  const resSafe = scanText(safeHash);
  assert.equal(resSafe.length, 0);
});

test('Rule 10: Email addresses detected, asset filenames (@2x.png) ignored', () => {
  const res = redactText(`Contact ${TOKENS.email} about hero@2x.png and icon@3x.svg`);
  assert.equal(res.count, 1);
  assert.equal(res.findings[0].ruleId, 'email_address');
  assert.equal(res.redactedText, 'Contact [REDACTED_EMAIL_1] about hero@2x.png and icon@3x.svg');
});

test('Rule 11: CN +86, 11-digit CN mobile, and international phone numbers detected', () => {
  const res = redactText(`CN1=${TOKENS.cnPhoneIntl}\nCN2=${TOKENS.cnPhoneBare}\nUS=${TOKENS.usPhone}`);
  assert.equal(res.count, 3);
  assert.deepEqual(res.findings.map((f) => f.ruleId), ['phone_number', 'phone_number', 'phone_number']);
  assert.ok(res.redactedText.includes('[REDACTED_PHONE_1]'));
  assert.ok(res.redactedText.includes('[REDACTED_PHONE_2]'));
  assert.ok(res.redactedText.includes('[REDACTED_PHONE_3]'));
});

test('Rule 12: Private IPv4 addresses detected while 127.0.0.1 and 0.0.0.0 are ignored', () => {
  const res = redactText(`internal=${TOKENS.privateIp}, local=127.0.0.1, bind=0.0.0.0`);
  assert.equal(res.count, 1);
  assert.equal(res.findings[0].ruleId, 'private_ipv4');
  assert.equal(res.redactedText, 'internal=[REDACTED_PRIVATE_IP_1], local=127.0.0.1, bind=0.0.0.0');
});

// ---------------------------------------------------------------------------
// 2. False-Positive Immunity, Entropy Filtering & PII Toggle
// ---------------------------------------------------------------------------

test('Zero false positives on normal AI chat prompts, code snippets, placeholders, and dummy strings', () => {
  const cleanPrompts = [
    'Can you explain how React useEffect cleanup works with AbortController?',
    'Please refactor this TypeScript function to avoid N+1 database queries.',
    'const url = `postgres://user:${process.env.DB_PASS}@localhost:5432/app`;',
    'OPENAI_API_KEY=sk-proj-your_api_key_placeholder_here',
    'DUMMY_KEY=sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'git commit sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'Server listening on http://127.0.0.1:3000 and 0.0.0.0:8080',
    'Image assets: banner@2x.png, sprite@3x.webp, bundle.min.js',
    '请帮我把这段 SQL 查询优化一下，加上复合索引并解释执行计划。',
    'Timestamp: 1735000000123, version: 1.13800138000',
  ];

  for (const prompt of cleanPrompts) {
    const findings = scanText(prompt);
    assert.equal(findings.length, 0, `Unexpected false positive on: ${prompt} -> ${JSON.stringify(findings)}`);
  }

  assert.equal(isObviousPlaceholder('your_api_key_12345'), true);
  assert.equal(isObviousPlaceholder('abababababababab'), true);
  assert.ok(shannonEntropy('8Km2Pq9Xr4Vt7Wy1Zb3Kc5Df') > 3.5);
  assert.equal(maskSecretPreview('sk-proj-8Km2Pq9Xr4'), 'sk-p...9Xr4');
  assert.ok(decodeBase64Url('eyJhbGciOiJIUzI1NiJ9').includes('HS256'));
});

test('detectPii: false disables email and phone rules while keeping API key rules active', () => {
  assert.deepEqual(Array.from(PII_RULE_IDS), ['email_address', 'phone_number']);
  const text = `KEY=${TOKENS.zhipuGlm}\nEMAIL=${TOKENS.email}\nPHONE=${TOKENS.cnPhoneIntl}`;

  const withPii = redactText(text, { detectPii: true });
  assert.equal(withPii.count, 3);

  const withoutPii = redactText(text, { detectPii: false });
  assert.equal(withoutPii.count, 1);
  assert.equal(withoutPii.findings[0].ruleId, 'zhipu_glm_key');
  assert.ok(withoutPii.redactedText.includes('[REDACTED_ZHIPU_GLM_KEY_1]'));
  assert.ok(withoutPii.redactedText.includes(TOKENS.email));
  assert.ok(withoutPii.redactedText.includes(TOKENS.cnPhoneIntl));
});

// ---------------------------------------------------------------------------
// 3. Background Service Worker & Shadow DOM Overlay Logic
// ---------------------------------------------------------------------------

test('Background service worker formats badge counts cleanly', () => {
  assert.equal(background.formatBadgeCount(0), '');
  assert.equal(background.formatBadgeCount(-5), '');
  assert.equal(background.formatBadgeCount(7), '7');
  assert.equal(background.formatBadgeCount(999), '999');
  assert.equal(background.formatBadgeCount(1200), '999+');
});

test('Shadow DOM guard overlay intercepts paste and redacts in simulated DOM environment', () => {
  const listeners = new Map();
  let appendedHost = null;

  function makeMockNode(tag, attrs = {}) {
    const node = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      id: attrs.id || '',
      className: '',
      children: [],
      attributes: new Map(Object.entries(attrs)),
      style: {},
      textContent: '',
      value: attrs.value || '',
      selectionStart: 0,
      selectionEnd: 0,
      disabled: false,
      readOnly: false,
      isContentEditable: false,
      _listeners: new Map(),
      shadowRoot: null,
      setAttribute(k, v) {
        this.attributes.set(k, String(v));
        if (k === 'id') this.id = String(v);
      },
      getAttribute(k) {
        return this.attributes.has(k) ? this.attributes.get(k) : null;
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      addEventListener(type, fn) {
        if (!this._listeners.has(type)) this._listeners.set(type, []);
        this._listeners.get(type).push(fn);
      },
      dispatchEvent(ev) {
        for (const fn of this._listeners.get(ev.type) || []) fn(ev);
      },
      focus() {},
      setSelectionRange(s, e) {
        this.selectionStart = s;
        this.selectionEnd = e;
      },
      getBoundingClientRect() {
        return { left: 100, top: 420, right: 600, bottom: 500, width: 500, height: 80 };
      },
      attachShadow({ mode }) {
        this.shadowRoot = makeMockNode('shadow-root', { mode });
        Object.defineProperty(this.shadowRoot, 'innerHTML', {
          set(val) {
            if (val === '') this.children = [];
          },
          get() {
            return '';
          },
        });
        return this.shadowRoot;
      },
    };
    return node;
  }

  function findByAttr(root, attr, val) {
    if (!root) return null;
    if (root.getAttribute && root.getAttribute(attr) === val) return root;
    for (const child of root.children || []) {
      const hit = findByAttr(child, attr, val);
      if (hit) return hit;
    }
    return null;
  }

  const textarea = makeMockNode('textarea', { id: 'composer' });
  const mockDoc = {
    documentElement: {
      clientWidth: 1280,
      clientHeight: 800,
      appendChild(el) {
        appendedHost = el;
        return el;
      },
    },
    activeElement: textarea,
    getElementById(id) {
      return appendedHost && appendedHost.id === id ? appendedHost : null;
    },
    createElement(tag) {
      return makeMockNode(tag);
    },
    createElementNS(_ns, tag) {
      return makeMockNode(tag);
    },
    createTextNode(text) {
      return { nodeType: 3, textContent: text };
    },
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
    execCommand() {
      return false;
    },
  };

  let blockedCountReported = 0;
  const sandbox = {
    globalThis: null,
    window: null,
    document: mockDoc,
    innerWidth: 1280,
    innerHeight: 800,
    SecretShieldDetector: detector,
    Event: class Event { constructor(type) { this.type = type; } },
    InputEvent: class InputEvent { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
    setTimeout,
    clearTimeout,
    dispatchEvent() {},
    chrome: {
      storage: {
        local: {
          get(_defaults, cb) { cb({ enabled: true, autoRedact: false, detectPii: true, lang: 'en', secretsBlockedCount: 0 }); },
          set() {},
        },
        onChanged: { addListener() {} },
      },
      runtime: {
        sendMessage(msg, cb) {
          if (msg.type === 'SECRETS_BLOCKED') {
            blockedCountReported += msg.count;
            if (cb) cb({ ok: true, secretsBlockedCount: blockedCountReported });
          }
        },
      },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;

  const contentSrc = fs.readFileSync(path.join(EXT_DIR, 'src', 'content.js'), 'utf8');
  vm.runInNewContext(contentSrc, sandbox);

  const pasteHandler = listeners.get('paste');
  assert.equal(typeof pasteHandler, 'function');

  let prevented = false;
  let stopped = false;
  const leakyEnv = `ZHIPU_API_KEY=${TOKENS.zhipuGlm}\nPHONE=${TOKENS.cnPhoneIntl}`;
  pasteHandler({
    target: textarea,
    composedPath: () => [textarea],
    clipboardData: { getData: () => leakyEnv },
    preventDefault() { prevented = true; },
    stopImmediatePropagation() { stopped = true; },
  });

  assert.equal(prevented, true, 'Paste containing secrets must be prevented');
  assert.equal(stopped, true, 'Paste propagation must be stopped immediately');
  assert.equal(textarea.value, '', 'Raw secret must not touch textarea');
  assert.ok(appendedHost && appendedHost.shadowRoot, 'Shadow DOM host must be mounted');
  assert.equal(appendedHost.shadowRoot.getAttribute('mode'), 'open');

  const pasteRedactedBtn = findByAttr(appendedHost.shadowRoot, 'data-action', 'paste-redacted');
  assert.ok(pasteRedactedBtn, 'Primary Paste Redacted (Safe) button must exist inside Shadow DOM');

  // Trigger click on Paste Redacted (Safe)
  pasteRedactedBtn.dispatchEvent({
    type: 'click',
    preventDefault() {},
    stopPropagation() {},
  });

  assert.ok(textarea.value.includes('[REDACTED_ZHIPU_GLM_KEY_1]'));
  assert.ok(textarea.value.includes('[REDACTED_PHONE_1]'));
  assert.ok(!textarea.value.includes(TOKENS.zhipuGlm));
  assert.ok(!textarea.value.includes(TOKENS.cnPhoneIntl));
  assert.equal(blockedCountReported, 2);

  sandbox.__SECRETSHIELD_WEB_GUARD__.clearOverlay();
});

// ---------------------------------------------------------------------------
// 4. Strict Manifest V3 & Zero-Network Privacy Compliance
// ---------------------------------------------------------------------------

test('Manifest V3 schema strictly enforces minimal permissions, 8 AI domains, icons, and zero network APIs', () => {
  const manifestPath = path.join(EXT_DIR, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, '1.0.0');
  assert.ok(manifest.name.includes('SecretShield'));
  assert.ok(manifest.description.length > 10 && manifest.description.length <= 132);

  // Strict minimal permissions: ONLY storage! Zero tabs, cookies, webRequest, activeTab!
  assert.deepEqual(manifest.permissions, ['storage']);

  const expectedHosts = [
    'https://chatgpt.com/*',
    'https://chat.openai.com/*',
    'https://claude.ai/*',
    'https://chat.deepseek.com/*',
    'https://kimi.moonshot.cn/*',
    'https://gemini.google.com/*',
    'https://www.doubao.com/*',
    'https://tongyi.aliyun.com/*',
  ];
  assert.deepEqual(manifest.host_permissions, expectedHosts);
  assert.equal(manifest.content_scripts.length, 1);
  assert.deepEqual(manifest.content_scripts[0].matches, expectedHosts);
  assert.deepEqual(manifest.content_scripts[0].js, ['src/detector.js', 'src/content.js']);

  // Forbidden wildcard check
  const rawManifestText = JSON.stringify(manifest);
  assert.ok(!rawManifestText.includes('<all_urls>'));
  assert.ok(!rawManifestText.includes('*://*/*'));

  assert.equal(manifest.background.service_worker, 'src/background.js');
  assert.equal(manifest.action.default_popup, 'src/popup.html');

  // Verify all icon PNGs exist with valid PNG magic bytes & exact dimensions
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  for (const size of ['16', '32', '48', '128']) {
    const iconRel = manifest.icons[size];
    assert.ok(iconRel, `Missing icon size ${size}`);
    const buf = fs.readFileSync(path.join(EXT_DIR, iconRel));
    assert.ok(buf.subarray(0, 8).equals(pngSig), `${iconRel} must be a valid PNG`);
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, Number(size), `${iconRel} width mismatch`);
    assert.equal(height, Number(size), `${iconRel} height mismatch`);
  }

  // Zero-network audit across all extension JS files
  const jsFiles = ['detector.js', 'content.js', 'popup.js', 'background.js'];
  const forbiddenNetworkApis = /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(/;
  for (const file of jsFiles) {
    const src = fs.readFileSync(path.join(EXT_DIR, 'src', file), 'utf8');
    assert.equal(
      forbiddenNetworkApis.test(src),
      false,
      `Forbidden network API found in extension/src/${file}`
    );
  }
});
