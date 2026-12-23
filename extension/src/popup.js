(function (global) {
  'use strict';

  const DEFAULT_SETTINGS = {
    enabled: true,
    autoRedact: false,
    detectPii: true,
    lang: 'en',
    secretsBlockedCount: 0,
  };

  const I18N = {
    en: {
      brandTitle: 'SecretShield Web Guard',
      brandSub: '100% Offline AI Paste Protection',
      langSwitch: '中文',
      statusActive: 'Protection Active',
      statusPaused: 'Protection Paused',
      offlineTag: 'Zero Network',
      blockedLabel: 'Secrets blocked locally',
      resetBtn: 'Reset',
      enabledTitle: 'Paste Guard Active',
      enabledHint: 'Intercept secrets before pasting into AI chats',
      autoRedactTitle: 'Auto-Redact Mode',
      autoRedactHint: 'Silently replace secrets on paste without prompt',
      detectPiiTitle: 'Detect PII (Phone & Email)',
      detectPiiHint: 'Catch +86/Intl phone numbers & email addresses',
      redactorTitle: 'Quick Offline Mini-Redactor',
      redactorPlaceholder: 'Paste API key, .env, or +86 phone to test offline redaction...',
      redactBtn: 'Redact Now',
      copySafeBtn: 'Copy Safe',
      copiedBtn: 'Copied!',
      clearBtn: 'Clear',
      cleanBadge: 'Clean',
      foundBadge: (n) => (n === 1 ? '1 secret found' : `${n} secrets found`),
      redactedBadge: (n) => (n === 1 ? 'Redacted 1 item' : `Redacted ${n} items`),
      vscodeKicker: 'IDE Extension',
      vscodeLabel: 'VS Code / Cursor .vsix ↗',
      afdianKicker: 'Pro Toolkit',
      afdianLabel: 'Afdian Pro Suite ↗',
      privacyFoot: '12 built-in rules · Zero telemetry · Never leaves your browser',
    },
    zh: {
      brandTitle: 'SecretShield 网页防泄密盾',
      brandSub: '100% 纯离线 AI 粘贴防护',
      langSwitch: 'EN',
      statusActive: '防护运行中',
      statusPaused: '防护已暂停',
      offlineTag: '零网络请求',
      blockedLabel: '本地累计拦截敏感信息',
      resetBtn: '清零',
      enabledTitle: '开启粘贴防泄密拦截',
      enabledHint: '向 AI 对话框粘贴密钥 / 密码前实时拦截',
      autoRedactTitle: '自动静默脱敏模式',
      autoRedactHint: '粘贴时自动替换敏感词，无需弹窗确认',
      detectPiiTitle: '检测手机号与邮箱 (PII)',
      detectPiiHint: '拦截中国 +86 / 国际手机号及个人邮箱',
      redactorTitle: '离线脱敏沙盒（即时测试）',
      redactorPlaceholder: '在此粘贴 API Key、.env 或 +86 手机号测试纯离线脱敏...',
      redactBtn: '立即脱敏',
      copySafeBtn: '复制安全文本',
      copiedBtn: '已复制！',
      clearBtn: '清空',
      cleanBadge: '安全无泄漏',
      foundBadge: (n) => `发现 ${n} 处敏感信息`,
      redactedBadge: (n) => `已脱敏 ${n} 处`,
      vscodeKicker: 'IDE 套件',
      vscodeLabel: 'VS Code / Cursor 插件 ↗',
      afdianKicker: 'Pro 工具箱',
      afdianLabel: '爱发电 Pro 套件 ↗',
      privacyFoot: '内置 12 类离线规则 · 零遥测 · 数据永不离开浏览器',
    },
  };

  let currentSettings = Object.assign({}, DEFAULT_SETTINGS);

  function $(id) {
    return document.getElementById(id);
  }

  function storageGet(defaults) {
    return new Promise((resolve) => {
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
        try {
          chrome.storage.local.get(defaults, (res) => {
            resolve(Object.assign({}, defaults, res || {}));
          });
          return;
        } catch {
          // Fallback below
        }
      }
      resolve(Object.assign({}, defaults, global.__SECRETSHIELD_TEST_STORAGE__ || {}));
    });
  }

  function storageSet(patch) {
    return new Promise((resolve) => {
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
        try {
          chrome.storage.local.set(patch, () => resolve());
          return;
        } catch {
          // Fallback below
        }
      }
      if (!global.__SECRETSHIELD_TEST_STORAGE__) {
        global.__SECRETSHIELD_TEST_STORAGE__ = {};
      }
      Object.assign(global.__SECRETSHIELD_TEST_STORAGE__, patch);
      resolve();
    });
  }

  function notifyBadgeSync() {
    if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
      try {
        chrome.runtime.sendMessage({ type: 'SYNC_BADGE' });
      } catch {
        // Ignore
      }
    }
  }

  function updateScanBadge() {
    const detector = global.SecretShieldDetector;
    const input = $('redactorInput');
    const pill = $('scanPill');
    const s = I18N[currentSettings.lang] || I18N.en;
    if (!detector || !input || !pill) return;

    const text = input.value || '';
    if (!text.trim()) {
      pill.textContent = s.cleanBadge;
      pill.className = 'scan-pill clean';
      return;
    }

    const findings = detector.scanText(text, {
      detectPii: currentSettings.detectPii !== false,
    });
    if (findings.length > 0) {
      pill.textContent = s.foundBadge(findings.length);
      pill.className = 'scan-pill alert';
    } else {
      pill.textContent = s.cleanBadge;
      pill.className = 'scan-pill clean';
    }
  }

  function renderUI() {
    const isZh = currentSettings.lang === 'zh';
    const s = isZh ? I18N.zh : I18N.en;
    document.documentElement.lang = isZh ? 'zh-CN' : 'en';

    $('brandTitle').textContent = s.brandTitle;
    $('brandSub').textContent = s.brandSub;
    $('langToggle').textContent = s.langSwitch;

    const enabled = currentSettings.enabled !== false;
    $('statusCard').classList.toggle('paused', !enabled);
    $('statusLabel').textContent = enabled ? s.statusActive : s.statusPaused;
    $('offlineTag').textContent = s.offlineTag;
    $('blockedCount').textContent = String(Number(currentSettings.secretsBlockedCount) || 0);
    $('blockedLabel').textContent = s.blockedLabel;
    $('resetCountBtn').textContent = s.resetBtn;

    $('enabledTitle').textContent = s.enabledTitle;
    $('enabledHint').textContent = s.enabledHint;
    $('autoRedactTitle').textContent = s.autoRedactTitle;
    $('autoRedactHint').textContent = s.autoRedactHint;
    $('detectPiiTitle').textContent = s.detectPiiTitle;
    $('detectPiiHint').textContent = s.detectPiiHint;

    $('toggleEnabled').checked = enabled;
    $('toggleAutoRedact').checked = Boolean(currentSettings.autoRedact);
    $('toggleDetectPii').checked = currentSettings.detectPii !== false;

    $('redactorTitle').textContent = s.redactorTitle;
    $('redactorInput').placeholder = s.redactorPlaceholder;
    $('redactBtn').textContent = s.redactBtn;
    $('copySafeBtn').textContent = s.copySafeBtn;
    $('clearBtn').textContent = s.clearBtn;

    $('vscodeKicker').textContent = s.vscodeKicker;
    $('vscodeLabel').textContent = s.vscodeLabel;
    $('afdianKicker').textContent = s.afdianKicker;
    $('afdianLabel').textContent = s.afdianLabel;
    $('privacyFoot').textContent = s.privacyFoot;

    // Update VS Code / web sandbox link with language param for CN convenience
    $('linkVscode').href = isZh
      ? 'https://shah-limon.github.io/devcrypto-hub/secretshield/?lang=zh'
      : 'https://shah-limon.github.io/devcrypto-hub/secretshield/';

    updateScanBadge();
  }

  async function savePatch(patch) {
    currentSettings = Object.assign({}, currentSettings, patch);
    await storageSet(patch);
    notifyBadgeSync();
    renderUI();
  }

  async function init() {
    currentSettings = await storageGet(DEFAULT_SETTINGS);
    renderUI();

    $('langToggle').addEventListener('click', () => {
      const nextLang = currentSettings.lang === 'zh' ? 'en' : 'zh';
      savePatch({ lang: nextLang });
    });

    $('toggleEnabled').addEventListener('change', (e) => {
      savePatch({ enabled: Boolean(e.target.checked) });
    });

    $('toggleAutoRedact').addEventListener('change', (e) => {
      savePatch({ autoRedact: Boolean(e.target.checked) });
    });

    $('toggleDetectPii').addEventListener('change', (e) => {
      savePatch({ detectPii: Boolean(e.target.checked) });
    });

    $('resetCountBtn').addEventListener('click', () => {
      savePatch({ secretsBlockedCount: 0 });
    });

    $('redactorInput').addEventListener('input', updateScanBadge);

    $('redactBtn').addEventListener('click', () => {
      const detector = global.SecretShieldDetector;
      const input = $('redactorInput');
      const pill = $('scanPill');
      const s = I18N[currentSettings.lang] || I18N.en;
      if (!detector || !input) return;

      const result = detector.redactText(input.value || '', {
        detectPii: currentSettings.detectPii !== false,
      });
      input.value = result.redactedText;
      if (result.count > 0) {
        pill.textContent = s.redactedBadge(result.count);
        pill.className = 'scan-pill clean';
      } else {
        updateScanBadge();
      }
    });

    $('copySafeBtn').addEventListener('click', async () => {
      const detector = global.SecretShieldDetector;
      const input = $('redactorInput');
      const copyBtn = $('copySafeBtn');
      const s = I18N[currentSettings.lang] || I18N.en;
      if (!detector || !input) return;

      const result = detector.redactText(input.value || '', {
        detectPii: currentSettings.detectPii !== false,
      });
      input.value = result.redactedText;
      updateScanBadge();

      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(result.redactedText);
        } else {
          input.select();
          document.execCommand('copy');
        }
        copyBtn.textContent = s.copiedBtn;
        setTimeout(() => {
          copyBtn.textContent = (I18N[currentSettings.lang] || I18N.en).copySafeBtn;
        }, 1400);
      } catch {
        // Ignore clipboard errors in restricted frames
      }
    });

    $('clearBtn').addEventListener('click', () => {
      $('redactorInput').value = '';
      updateScanBadge();
      $('redactorInput').focus();
    });

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== 'local') return;
        let updated = false;
        for (const [k, v] of Object.entries(changes)) {
          if (k in DEFAULT_SETTINGS) {
            currentSettings[k] = v.newValue;
            updated = true;
          }
        }
        if (updated) renderUI();
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
