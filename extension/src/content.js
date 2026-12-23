(function (global) {
  'use strict';

  /**
   * SecretShield Web Guard — Offline Paste Interceptor & Shadow DOM Guard Card
   *
   * Runs strictly on configured AI chat web apps (ChatGPT, Claude, DeepSeek,
   * Kimi, Gemini, Doubao, Tongyi). 100% offline, zero network requests.
   */

  if (global.__SECRETSHIELD_WEB_GUARD_INITIALIZED__) {
    return;
  }
  global.__SECRETSHIELD_WEB_GUARD_INITIALIZED__ = true;

  const HOST_ID = 'secretshield-web-guard-host';
  const TOAST_DURATION_MS = 5500;

  const DEFAULT_SETTINGS = {
    enabled: true,
    autoRedact: false,
    detectPii: true,
    lang: 'en',
    secretsBlockedCount: 0,
  };

  const I18N = {
    en: {
      brand: 'SecretShield Web Guard',
      offlinePill: '100% Offline',
      subtitle: (n) =>
        n === 1
          ? '1 sensitive item blocked before pasting into AI chat'
          : `${n} sensitive items blocked before pasting into AI chat`,
      pasteRedacted: 'Paste Redacted (Safe)',
      pasteOriginal: 'Paste Original Anyway',
      cancel: 'Cancel',
      autoRedactedToast: (n) =>
        n === 1
          ? 'Auto-redacted 1 secret locally before pasting'
          : `Auto-redacted ${n} secrets locally before pasting`,
      redactedToast: (n) =>
        n === 1
          ? 'Pasted safely — 1 secret redacted locally'
          : `Pasted safely — ${n} secrets redacted locally`,
      undoOriginal: 'Paste Original',
      occurrences: (n) => `×${n}`,
      severity: {
        Critical: 'CRITICAL',
        High: 'HIGH',
        Medium: 'MEDIUM',
      },
      footerNote: 'Processed 100% locally in your browser · Never sent over the network',
      closeLabel: 'Close',
    },
    zh: {
      brand: 'SecretShield 网页防泄密盾',
      offlinePill: '100% 纯离线',
      subtitle: (n) => `已拦截 ${n} 处敏感密钥 / 隐私信息，防止直接泄露给 AI 对话`,
      pasteRedacted: '脱敏粘贴（安全）',
      pasteOriginal: '仍粘贴原文',
      cancel: '取消',
      autoRedactedToast: (n) => `已自动离线脱敏 ${n} 处敏感信息并安全粘贴`,
      redactedToast: (n) => `已安全脱敏粘贴（本地拦截 ${n} 处敏感信息）`,
      undoOriginal: '改贴原文',
      occurrences: (n) => `×${n}`,
      severity: {
        Critical: '高危',
        High: '中危',
        Medium: '隐私',
      },
      footerNote: '全程 100% 浏览器本地脱敏 · 零网络上传',
      closeLabel: '关闭',
    },
  };

  const state = {
    settings: Object.assign({}, DEFAULT_SETTINGS),
    activeSession: null,
    toastTimer: null,
    isInternalInsert: false,
  };

  function getDetector() {
    return global.SecretShieldDetector || null;
  }

  function getStrings() {
    return state.settings.lang === 'zh' ? I18N.zh : I18N.en;
  }

  function loadSettings() {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      try {
        chrome.storage.local.get(DEFAULT_SETTINGS, (items) => {
          if (items && typeof items === 'object') {
            state.settings = Object.assign({}, DEFAULT_SETTINGS, items);
          }
        });
      } catch {
        // Fallback to in-memory defaults
      }
    }
    if (global.__SECRETSHIELD_TEST_CONFIG__ && typeof global.__SECRETSHIELD_TEST_CONFIG__ === 'object') {
      state.settings = Object.assign({}, state.settings, global.__SECRETSHIELD_TEST_CONFIG__);
    }
  }

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
    try {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== 'local') return;
        for (const [key, change] of Object.entries(changes)) {
          if (key in DEFAULT_SETTINGS) {
            state.settings[key] = change.newValue;
          }
        }
      });
    } catch {
      // Ignore outside extension runtime
    }
  }

  function recordSecretsBlocked(count) {
    const delta = Math.max(0, Number(count) || 0);
    if (delta === 0) return;

    state.settings.secretsBlockedCount = (Number(state.settings.secretsBlockedCount) || 0) + delta;

    let handledByBackground = false;
    if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
      try {
        chrome.runtime.sendMessage({ type: 'SECRETS_BLOCKED', count: delta }, (resp) => {
          if (resp && typeof resp.secretsBlockedCount === 'number') {
            state.settings.secretsBlockedCount = resp.secretsBlockedCount;
          }
        });
        handledByBackground = true;
      } catch {
        handledByBackground = false;
      }
    }

    if (!handledByBackground && typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      try {
        chrome.storage.local.get({ secretsBlockedCount: 0 }, (current) => {
          const next = (Number(current && current.secretsBlockedCount) || 0) + delta;
          state.settings.secretsBlockedCount = next;
          chrome.storage.local.set({
            secretsBlockedCount: next,
            lastBlockedAt: Date.now(),
          });
        });
      } catch {
        // Ignore
      }
    }

    try {
      global.dispatchEvent(
        new CustomEvent('secretshield:blocked', {
          detail: {
            count: delta,
            total: state.settings.secretsBlockedCount,
          },
        })
      );
    } catch {
      // Ignore
    }
  }

  const TEXT_INPUT_TYPES = new Set(['', 'text', 'search', 'url', 'email', 'tel']);

  function isTextInputElement(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = el.tagName;
    if (tag === 'TEXTAREA') {
      return !el.disabled && !el.readOnly;
    }
    if (tag === 'INPUT') {
      const type = String(el.type || 'text').toLowerCase();
      return TEXT_INPUT_TYPES.has(type) && !el.disabled && !el.readOnly;
    }
    return false;
  }

  function findContentEditableRoot(el) {
    let cur = el;
    let editableRoot = null;
    while (cur && cur.nodeType === 1) {
      const ce = cur.getAttribute ? cur.getAttribute('contenteditable') : null;
      if (cur.isContentEditable || ce === '' || ce === 'true' || ce === 'plaintext-only') {
        editableRoot = cur;
      } else if (editableRoot) {
        break;
      }
      cur = cur.parentElement;
    }
    return editableRoot;
  }

  function findEditableTarget(event) {
    const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
    for (const node of path) {
      if (!node || node.nodeType !== 1) continue;
      // Ignore paste events originating inside our own Shadow DOM overlay
      if (node.id === HOST_ID) return null;
      if (isTextInputElement(node)) {
        return { element: node, kind: 'input' };
      }
      const ceRoot = findContentEditableRoot(node);
      if (ceRoot) {
        return { element: ceRoot, kind: 'contenteditable' };
      }
    }

    const active = document.activeElement;
    if (active && active.id !== HOST_ID) {
      if (isTextInputElement(active)) {
        return { element: active, kind: 'input' };
      }
      const ceRoot = findContentEditableRoot(active);
      if (ceRoot) {
        return { element: ceRoot, kind: 'contenteditable' };
      }
    }

    return null;
  }

  function captureSelection(targetInfo) {
    const { element, kind } = targetInfo;
    if (kind === 'input') {
      const len = (element.value || '').length;
      const start = typeof element.selectionStart === 'number' ? element.selectionStart : len;
      const end = typeof element.selectionEnd === 'number' ? element.selectionEnd : start;
      return { kind: 'input', start, end };
    }

    let range = null;
    try {
      const sel = global.getSelection ? global.getSelection() : null;
      if (sel && sel.rangeCount > 0) {
        const candidate = sel.getRangeAt(0);
        if (element.contains(candidate.commonAncestorContainer)) {
          range = candidate.cloneRange();
        }
      }
    } catch {
      range = null;
    }
    return { kind: 'contenteditable', range };
  }

  function setNativeInputValue(element, nextValue) {
    const proto =
      element.tagName === 'TEXTAREA'
        ? global.HTMLTextAreaElement && global.HTMLTextAreaElement.prototype
        : global.HTMLInputElement && global.HTMLInputElement.prototype;
    const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : null;
    if (descriptor && typeof descriptor.set === 'function') {
      descriptor.set.call(element, nextValue);
    } else {
      element.value = nextValue;
    }
  }

  function insertTextIntoEditable(targetInfo, text, savedSelection) {
    const { element, kind } = targetInfo;
    state.isInternalInsert = true;
    try {
      element.focus();

      if (kind === 'input') {
        const currentVal = String(element.value || '');
        const start = Math.max(0, Math.min(savedSelection ? savedSelection.start : currentVal.length, currentVal.length));
        const end = Math.max(start, Math.min(savedSelection ? savedSelection.end : start, currentVal.length));

        try {
          element.setSelectionRange(start, end);
        } catch {
          // Some input types do not support selection range
        }

        const expected = currentVal.slice(0, start) + text + currentVal.slice(end);
        let inserted = false;
        try {
          if (typeof document.execCommand === 'function') {
            inserted = document.execCommand('insertText', false, text) && element.value === expected;
          }
        } catch {
          inserted = false;
        }

        if (!inserted) {
          setNativeInputValue(element, expected);
          const nextCaret = start + text.length;
          try {
            element.setSelectionRange(nextCaret, nextCaret);
          } catch {
            // Ignore
          }
          try {
            element.dispatchEvent(
              new InputEvent('input', {
                bubbles: true,
                composed: true,
                inputType: 'insertFromPaste',
                data: text,
              })
            );
          } catch {
            element.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
          }
          element.dispatchEvent(new Event('change', { bubbles: true }));
        }
        return;
      }

      // contenteditable="true" (ProseMirror / ChatGPT / Claude / Kimi / Gemini / Doubao)
      const sel = global.getSelection ? global.getSelection() : null;
      let activeRange = null;

      if (savedSelection && savedSelection.range) {
        try {
          if (element.contains(savedSelection.range.commonAncestorContainer)) {
            activeRange = savedSelection.range.cloneRange();
          }
        } catch {
          activeRange = null;
        }
      }

      if (!activeRange) {
        activeRange = document.createRange();
        activeRange.selectNodeContents(element);
        activeRange.collapse(false);
      }

      if (sel) {
        sel.removeAllRanges();
        sel.addRange(activeRange);
      }

      const beforeText = element.textContent || '';
      let insertedViaExec = false;
      try {
        if (typeof document.execCommand === 'function') {
          insertedViaExec = document.execCommand('insertText', false, text);
        }
      } catch {
        insertedViaExec = false;
      }

      const afterText = element.textContent || '';
      const firstLine = text.split(/\r?\n/)[0] || text;
      const didChange = afterText !== beforeText && (!firstLine || afterText.includes(firstLine));

      if (!insertedViaExec || !didChange) {
        activeRange.deleteContents();
        const frag = document.createDocumentFragment();
        const lines = text.split(/\r?\n/);
        let lastNode = null;
        for (let i = 0; i < lines.length; i++) {
          if (i > 0) {
            const br = document.createElement('br');
            frag.appendChild(br);
            lastNode = br;
          }
          const txtNode = document.createTextNode(lines[i]);
          frag.appendChild(txtNode);
          lastNode = txtNode;
        }
        activeRange.insertNode(frag);
        if (lastNode) {
          const endRange = document.createRange();
          endRange.setStartAfter(lastNode);
          endRange.collapse(true);
          if (sel) {
            sel.removeAllRanges();
            sel.addRange(endRange);
          }
        }
        try {
          element.dispatchEvent(
            new InputEvent('input', {
              bubbles: true,
              composed: true,
              inputType: 'insertFromPaste',
              data: text,
            })
          );
        } catch {
          element.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
        }
      }
    } finally {
      state.isInternalInsert = false;
    }
  }

  function getShadowStyles() {
    return `
      :host {
        all: initial;
        position: fixed;
        top: 0;
        left: 0;
        width: 0;
        height: 0;
        z-index: 2147483647;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
        color: #e2e8f0;
        pointer-events: none;
      }

      *, *::before, *::after {
        box-sizing: border-box;
      }

      .ss-card {
        position: fixed;
        width: 448px;
        max-width: calc(100vw - 24px);
        background: linear-gradient(180deg, #0d1629 0%, #091020 100%);
        border: 1px solid rgba(56, 189, 248, 0.34);
        border-radius: 14px;
        box-shadow:
          0 20px 52px rgba(2, 6, 23, 0.78),
          0 0 0 1px rgba(16, 185, 129, 0.14),
          0 0 28px rgba(14, 165, 233, 0.14);
        overflow: hidden;
        pointer-events: auto;
        animation: ssSlideIn 140ms cubic-bezier(0.16, 1, 0.3, 1);
      }

      @keyframes ssSlideIn {
        from {
          opacity: 0;
          transform: translateY(8px) scale(0.985);
        }
        to {
          opacity: 1;
          transform: translateY(0) scale(1);
        }
      }

      .ss-accent-bar {
        height: 3px;
        width: 100%;
        background: linear-gradient(90deg, #38bdf8 0%, #10b981 60%, #34d399 100%);
      }

      .ss-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 10px;
        padding: 13px 15px 10px;
        border-bottom: 1px solid rgba(148, 163, 184, 0.12);
      }

      .ss-header-left {
        display: flex;
        align-items: center;
        gap: 10px;
        min-width: 0;
      }

      .ss-shield-icon {
        width: 32px;
        height: 32px;
        flex-shrink: 0;
        border-radius: 9px;
        background: linear-gradient(135deg, rgba(56, 189, 248, 0.16), rgba(16, 185, 129, 0.2));
        border: 1px solid rgba(56, 189, 248, 0.32);
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .ss-title-wrap {
        min-width: 0;
      }

      .ss-title-row {
        display: flex;
        align-items: center;
        gap: 7px;
        flex-wrap: wrap;
      }

      .ss-title {
        font-size: 13.5px;
        font-weight: 700;
        color: #f8fafc;
        letter-spacing: -0.01em;
        line-height: 1.25;
      }

      .ss-offline-badge {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        padding: 2px 7px;
        border-radius: 999px;
        font-size: 10px;
        font-weight: 600;
        color: #6ee7b7;
        background: rgba(16, 185, 129, 0.13);
        border: 1px solid rgba(16, 185, 129, 0.3);
      }

      .ss-offline-dot {
        width: 5px;
        height: 5px;
        border-radius: 50%;
        background: #34d399;
      }

      .ss-subtitle {
        margin-top: 3px;
        font-size: 11.5px;
        color: #94a3b8;
        line-height: 1.35;
      }

      .ss-close-btn {
        appearance: none;
        border: none;
        background: transparent;
        color: #64748b;
        width: 26px;
        height: 26px;
        border-radius: 7px;
        font-size: 17px;
        line-height: 1;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        transition: background 120ms ease, color 120ms ease;
        flex-shrink: 0;
      }

      .ss-close-btn:hover {
        background: rgba(148, 163, 184, 0.14);
        color: #f8fafc;
      }

      .ss-findings {
        padding: 10px 15px;
        max-height: 210px;
        overflow-y: auto;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .ss-findings::-webkit-scrollbar {
        width: 6px;
      }

      .ss-findings::-webkit-scrollbar-thumb {
        background: rgba(148, 163, 184, 0.25);
        border-radius: 999px;
      }

      .ss-finding-row {
        background: rgba(15, 23, 42, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.15);
        border-radius: 9px;
        padding: 8px 10px;
        display: flex;
        flex-direction: column;
        gap: 6px;
      }

      .ss-finding-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }

      .ss-finding-name {
        font-size: 12px;
        font-weight: 600;
        color: #e2e8f0;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      .ss-badges {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        flex-shrink: 0;
      }

      .ss-occ {
        font-size: 10px;
        font-weight: 600;
        color: #94a3b8;
        background: rgba(148, 163, 184, 0.12);
        padding: 1px 5px;
        border-radius: 5px;
      }

      .ss-sev {
        font-size: 9.5px;
        font-weight: 700;
        letter-spacing: 0.04em;
        padding: 2px 6px;
        border-radius: 5px;
        text-transform: uppercase;
      }

      .ss-sev-critical {
        color: #fda4af;
        background: rgba(244, 63, 94, 0.16);
        border: 1px solid rgba(244, 63, 94, 0.34);
      }

      .ss-sev-high {
        color: #fcd34d;
        background: rgba(245, 158, 11, 0.15);
        border: 1px solid rgba(245, 158, 11, 0.32);
      }

      .ss-sev-medium {
        color: #7dd3fc;
        background: rgba(56, 189, 248, 0.14);
        border: 1px solid rgba(56, 189, 248, 0.3);
      }

      .ss-preview-line {
        display: flex;
        align-items: center;
        gap: 6px;
        flex-wrap: wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 11px;
      }

      .ss-masked {
        color: #fda4af;
        background: rgba(244, 63, 94, 0.1);
        border: 1px solid rgba(244, 63, 94, 0.2);
        padding: 2px 6px;
        border-radius: 5px;
        max-width: 145px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      .ss-arrow {
        color: #64748b;
        font-weight: 700;
      }

      .ss-placeholder {
        color: #6ee7b7;
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid rgba(16, 185, 129, 0.28);
        padding: 2px 6px;
        border-radius: 5px;
        font-weight: 600;
      }

      .ss-actions {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 11px 15px 12px;
        border-top: 1px solid rgba(148, 163, 184, 0.12);
        background: rgba(6, 11, 24, 0.55);
      }

      .ss-btn {
        appearance: none;
        border-radius: 8px;
        font-family: inherit;
        font-size: 12px;
        font-weight: 600;
        padding: 8px 12px;
        cursor: pointer;
        transition: transform 80ms ease, filter 120ms ease, background 120ms ease, border-color 120ms ease;
        white-space: nowrap;
      }

      .ss-btn:active {
        transform: scale(0.98);
      }

      .ss-btn-primary {
        flex: 1 1 auto;
        border: 1px solid rgba(52, 211, 153, 0.55);
        background: linear-gradient(135deg, #10b981 0%, #059669 100%);
        color: #031510;
        font-weight: 700;
        box-shadow: 0 4px 14px rgba(16, 185, 129, 0.32);
      }

      .ss-btn-primary:hover {
        filter: brightness(1.08);
      }

      .ss-btn-secondary {
        border: 1px solid rgba(148, 163, 184, 0.24);
        background: rgba(30, 41, 59, 0.72);
        color: #cbd5e1;
      }

      .ss-btn-secondary:hover {
        background: rgba(51, 65, 85, 0.85);
        color: #f8fafc;
        border-color: rgba(148, 163, 184, 0.4);
      }

      .ss-btn-ghost {
        border: 1px solid transparent;
        background: transparent;
        color: #94a3b8;
        padding: 8px 10px;
      }

      .ss-btn-ghost:hover {
        background: rgba(148, 163, 184, 0.12);
        color: #f8fafc;
      }

      .ss-footer-note {
        padding: 0 15px 10px;
        font-size: 10.5px;
        color: #64748b;
        background: rgba(6, 11, 24, 0.55);
      }

      /* Compact Toast Banner */
      .ss-toast {
        position: fixed;
        display: flex;
        align-items: center;
        gap: 10px;
        max-width: calc(100vw - 24px);
        padding: 9px 12px;
        border-radius: 11px;
        background: rgba(10, 18, 34, 0.96);
        border: 1px solid rgba(16, 185, 129, 0.42);
        box-shadow: 0 14px 36px rgba(2, 6, 23, 0.65);
        color: #e2e8f0;
        font-size: 12px;
        pointer-events: auto;
        animation: ssSlideIn 140ms cubic-bezier(0.16, 1, 0.3, 1);
      }

      .ss-toast-icon {
        width: 20px;
        height: 20px;
        border-radius: 6px;
        background: rgba(16, 185, 129, 0.18);
        color: #34d399;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        font-weight: 700;
        flex-shrink: 0;
      }

      .ss-toast-msg {
        font-weight: 500;
        color: #f1f5f9;
      }

      .ss-toast-undo {
        appearance: none;
        border: 1px solid rgba(148, 163, 184, 0.28);
        background: rgba(30, 41, 59, 0.75);
        color: #cbd5e1;
        border-radius: 6px;
        padding: 4px 8px;
        font-size: 11px;
        font-weight: 600;
        cursor: pointer;
        flex-shrink: 0;
      }

      .ss-toast-undo:hover {
        background: rgba(51, 65, 85, 0.9);
        color: #f8fafc;
      }
    `;
  }

  function ensureShadowHost() {
    let host = document.getElementById(HOST_ID);
    if (!host) {
      host = document.createElement('div');
      host.id = HOST_ID;
      host.setAttribute('data-secretshield-guard', '1.0.0');
      const rootEl = document.documentElement || document.body;
      rootEl.appendChild(host);
    }
    let shadow = host.shadowRoot;
    if (!shadow) {
      shadow = host.attachShadow({ mode: 'open' });
    }
    return { host, shadow };
  }

  function clearOverlay() {
    if (state.toastTimer) {
      clearTimeout(state.toastTimer);
      state.toastTimer = null;
    }
    state.activeSession = null;
    const host = document.getElementById(HOST_ID);
    if (host && host.shadowRoot) {
      host.shadowRoot.innerHTML = '';
    }
  }

  function positionFloatingBox(boxEl, anchorEl) {
    const vw = global.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = global.innerHeight || document.documentElement.clientHeight || 800;
    const margin = 12;

    const anchorRect = anchorEl && typeof anchorEl.getBoundingClientRect === 'function'
      ? anchorEl.getBoundingClientRect()
      : { left: vw / 2 - 220, right: vw / 2 + 220, top: vh - 120, bottom: vh - 40, width: 440, height: 80 };

    const boxRect = boxEl.getBoundingClientRect();
    const boxW = boxRect.width || 448;
    const boxH = boxRect.height || 260;

    // Prefer right above the composer, horizontally centered to composer
    let left = anchorRect.left + (anchorRect.width - boxW) / 2;
    left = Math.max(margin, Math.min(left, vw - boxW - margin));

    let top = anchorRect.top - boxH - 12;
    if (top < margin) {
      // If composer is near top of viewport, place cleanly below it
      const belowTop = anchorRect.bottom + 12;
      if (belowTop + boxH <= vh - margin) {
        top = belowTop;
      } else {
        top = Math.max(margin, vh - boxH - margin);
      }
    }

    boxEl.style.left = `${Math.round(left)}px`;
    boxEl.style.top = `${Math.round(top)}px`;
  }

  function createShieldSvg() {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', '18');
    svg.setAttribute('height', '18');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');

    const shieldPath = document.createElementNS(svgNS, 'path');
    shieldPath.setAttribute('d', 'M12 2.5L4.5 5.8V11.6C4.5 16.5 7.7 20.8 12 22C16.3 20.8 19.5 16.5 19.5 11.6V5.8L12 2.5Z');
    shieldPath.setAttribute('stroke', '#38bdf8');
    shieldPath.setAttribute('stroke-width', '1.9');
    shieldPath.setAttribute('fill', 'rgba(16, 185, 129, 0.14)');
    svg.appendChild(shieldPath);

    const checkPath = document.createElementNS(svgNS, 'path');
    checkPath.setAttribute('d', 'M9 12.2L11.1 14.3L15.4 9.8');
    checkPath.setAttribute('stroke', '#34d399');
    checkPath.setAttribute('stroke-width', '2');
    checkPath.setAttribute('stroke-linecap', 'round');
    checkPath.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(checkPath);

    return svg;
  }

  function showToast(anchorEl, message, undoCallback) {
    clearOverlay();
    const { shadow } = ensureShadowHost();
    const strings = getStrings();

    const styleEl = document.createElement('style');
    styleEl.textContent = getShadowStyles();
    shadow.appendChild(styleEl);

    const toast = document.createElement('div');
    toast.className = 'ss-toast';
    toast.setAttribute('role', 'status');
    toast.setAttribute('data-secretshield-toast', 'true');

    const icon = document.createElement('span');
    icon.className = 'ss-toast-icon';
    icon.textContent = '✓';
    toast.appendChild(icon);

    const msg = document.createElement('span');
    msg.className = 'ss-toast-msg';
    msg.textContent = message;
    toast.appendChild(msg);

    if (typeof undoCallback === 'function') {
      const undoBtn = document.createElement('button');
      undoBtn.type = 'button';
      undoBtn.className = 'ss-toast-undo';
      undoBtn.setAttribute('data-action', 'undo-original');
      undoBtn.textContent = strings.undoOriginal;
      undoBtn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        clearOverlay();
        undoCallback();
      });
      toast.appendChild(undoBtn);
    }

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'ss-close-btn';
    closeBtn.setAttribute('aria-label', strings.closeLabel);
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      clearOverlay();
    });
    toast.appendChild(closeBtn);

    shadow.appendChild(toast);
    positionFloatingBox(toast, anchorEl);

    state.toastTimer = setTimeout(() => {
      clearOverlay();
    }, TOAST_DURATION_MS);
  }

  function showGuardCard(session) {
    clearOverlay();
    state.activeSession = session;

    const { shadow } = ensureShadowHost();
    const strings = getStrings();
    const isZh = state.settings.lang === 'zh';

    const styleEl = document.createElement('style');
    styleEl.textContent = getShadowStyles();
    shadow.appendChild(styleEl);

    const card = document.createElement('div');
    card.className = 'ss-card';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-label', strings.brand);
    card.setAttribute('data-secretshield-card', 'true');

    const accent = document.createElement('div');
    accent.className = 'ss-accent-bar';
    card.appendChild(accent);

    // Header
    const header = document.createElement('div');
    header.className = 'ss-header';

    const headerLeft = document.createElement('div');
    headerLeft.className = 'ss-header-left';

    const iconWrap = document.createElement('div');
    iconWrap.className = 'ss-shield-icon';
    iconWrap.appendChild(createShieldSvg());
    headerLeft.appendChild(iconWrap);

    const titleWrap = document.createElement('div');
    titleWrap.className = 'ss-title-wrap';

    const titleRow = document.createElement('div');
    titleRow.className = 'ss-title-row';

    const titleEl = document.createElement('span');
    titleEl.className = 'ss-title';
    titleEl.textContent = strings.brand;
    titleRow.appendChild(titleEl);

    const offlineBadge = document.createElement('span');
    offlineBadge.className = 'ss-offline-badge';
    const dot = document.createElement('span');
    dot.className = 'ss-offline-dot';
    offlineBadge.appendChild(dot);
    offlineBadge.appendChild(document.createTextNode(strings.offlinePill));
    titleRow.appendChild(offlineBadge);

    titleWrap.appendChild(titleRow);

    const subtitleEl = document.createElement('div');
    subtitleEl.className = 'ss-subtitle';
    subtitleEl.textContent = strings.subtitle(session.result.count);
    titleWrap.appendChild(subtitleEl);

    headerLeft.appendChild(titleWrap);
    header.appendChild(headerLeft);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'ss-close-btn';
    closeBtn.setAttribute('data-action', 'cancel');
    closeBtn.setAttribute('aria-label', strings.closeLabel);
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      cancelSession();
    });
    header.appendChild(closeBtn);

    card.appendChild(header);

    // Findings list
    const findingsList = document.createElement('div');
    findingsList.className = 'ss-findings';

    for (const item of session.result.replacements) {
      const row = document.createElement('div');
      row.className = 'ss-finding-row';
      row.setAttribute('data-rule-id', item.ruleId);

      const topRow = document.createElement('div');
      topRow.className = 'ss-finding-top';

      const nameEl = document.createElement('span');
      nameEl.className = 'ss-finding-name';
      nameEl.textContent = isZh ? (item.ruleNameZh || item.ruleName) : item.ruleName;
      topRow.appendChild(nameEl);

      const badges = document.createElement('span');
      badges.className = 'ss-badges';

      if (item.occurrences > 1) {
        const occEl = document.createElement('span');
        occEl.className = 'ss-occ';
        occEl.textContent = strings.occurrences(item.occurrences);
        badges.appendChild(occEl);
      }

      const sevEl = document.createElement('span');
      const sevClass = `ss-sev-${String(item.severity || 'Medium').toLowerCase()}`;
      sevEl.className = `ss-sev ${sevClass}`;
      sevEl.textContent = strings.severity[item.severity] || item.severity;
      badges.appendChild(sevEl);

      topRow.appendChild(badges);
      row.appendChild(topRow);

      const previewLine = document.createElement('div');
      previewLine.className = 'ss-preview-line';

      const masked = document.createElement('span');
      masked.className = 'ss-masked';
      masked.textContent = item.maskedPreview;
      previewLine.appendChild(masked);

      const arrow = document.createElement('span');
      arrow.className = 'ss-arrow';
      arrow.textContent = '→';
      previewLine.appendChild(arrow);

      const placeholder = document.createElement('span');
      placeholder.className = 'ss-placeholder';
      placeholder.textContent = item.placeholder;
      previewLine.appendChild(placeholder);

      row.appendChild(previewLine);
      findingsList.appendChild(row);
    }

    card.appendChild(findingsList);

    // Action Buttons
    const actions = document.createElement('div');
    actions.className = 'ss-actions';

    const btnRedacted = document.createElement('button');
    btnRedacted.type = 'button';
    btnRedacted.className = 'ss-btn ss-btn-primary';
    btnRedacted.setAttribute('data-action', 'paste-redacted');
    btnRedacted.textContent = strings.pasteRedacted;
    btnRedacted.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      applyRedactedSession();
    });
    actions.appendChild(btnRedacted);

    const btnOriginal = document.createElement('button');
    btnOriginal.type = 'button';
    btnOriginal.className = 'ss-btn ss-btn-secondary';
    btnOriginal.setAttribute('data-action', 'paste-original');
    btnOriginal.textContent = strings.pasteOriginal;
    btnOriginal.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      applyOriginalSession();
    });
    actions.appendChild(btnOriginal);

    const btnCancel = document.createElement('button');
    btnCancel.type = 'button';
    btnCancel.className = 'ss-btn ss-btn-ghost';
    btnCancel.setAttribute('data-action', 'cancel');
    btnCancel.textContent = strings.cancel;
    btnCancel.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      cancelSession();
    });
    actions.appendChild(btnCancel);

    card.appendChild(actions);

    const footer = document.createElement('div');
    footer.className = 'ss-footer-note';
    footer.textContent = strings.footerNote;
    card.appendChild(footer);

    shadow.appendChild(card);
    positionFloatingBox(card, session.targetInfo.element);
  }

  function applyRedactedSession() {
    const session = state.activeSession;
    if (!session) return;
    clearOverlay();
    insertTextIntoEditable(session.targetInfo, session.result.redactedText, session.savedSelection);
    recordSecretsBlocked(session.result.count);
    const strings = getStrings();
    showToast(session.targetInfo.element, strings.redactedToast(session.result.count));
  }

  function applyOriginalSession() {
    const session = state.activeSession;
    if (!session) return;
    clearOverlay();
    insertTextIntoEditable(session.targetInfo, session.originalText, session.savedSelection);
  }

  function cancelSession() {
    const session = state.activeSession;
    clearOverlay();
    if (session && session.targetInfo && session.targetInfo.element) {
      try {
        session.targetInfo.element.focus();
      } catch {
        // Ignore
      }
    }
  }

  function handlePaste(event) {
    if (state.isInternalInsert) return;
    if (state.settings.enabled === false) return;

    const detector = getDetector();
    if (!detector || typeof detector.redactText !== 'function') return;

    const targetInfo = findEditableTarget(event);
    if (!targetInfo) return;

    const clipboard = event.clipboardData || global.clipboardData;
    if (!clipboard || typeof clipboard.getData !== 'function') return;

    const pastedText = clipboard.getData('text/plain') || clipboard.getData('text') || '';
    if (!pastedText) return;

    const result = detector.redactText(pastedText, {
      detectPii: state.settings.detectPii !== false,
    });

    if (!result || result.count === 0) {
      return;
    }

    // Intercept raw secret paste immediately in capture phase!
    event.preventDefault();
    event.stopImmediatePropagation();

    const savedSelection = captureSelection(targetInfo);

    if (state.settings.autoRedact === true) {
      const beforeSnapshot =
        targetInfo.kind === 'input'
          ? { value: targetInfo.element.value }
          : { html: targetInfo.element.innerHTML };

      insertTextIntoEditable(targetInfo, result.redactedText, savedSelection);
      recordSecretsBlocked(result.count);

      const strings = getStrings();
      showToast(targetInfo.element, strings.autoRedactedToast(result.count), () => {
        if (targetInfo.kind === 'input') {
          setNativeInputValue(targetInfo.element, beforeSnapshot.value);
          insertTextIntoEditable(targetInfo, pastedText, savedSelection);
        } else {
          targetInfo.element.innerHTML = beforeSnapshot.html;
          insertTextIntoEditable(targetInfo, pastedText, null);
        }
      });
      return;
    }

    showGuardCard({
      targetInfo,
      savedSelection,
      originalText: pastedText,
      result,
    });
  }

  function handleGlobalKeydown(event) {
    if (!state.activeSession) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      cancelSession();
    }
  }

  function handleGlobalPointerDown(event) {
    if (!state.activeSession) return;
    const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
    for (const node of path) {
      if (node && node.id === HOST_ID) {
        return;
      }
    }
    cancelSession();
  }

  loadSettings();

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('paste', handlePaste, true);
    document.addEventListener('keydown', handleGlobalKeydown, true);
    document.addEventListener('mousedown', handleGlobalPointerDown, true);
  }

  // Lightweight inspection/testing API (zero sensitive data exposed)
  global.__SECRETSHIELD_WEB_GUARD__ = {
    HOST_ID,
    getSettings() {
      return Object.assign({}, state.settings);
    },
    updateSettings(partial) {
      if (partial && typeof partial === 'object') {
        state.settings = Object.assign({}, state.settings, partial);
      }
      return Object.assign({}, state.settings);
    },
    clearOverlay,
    hasActiveCard() {
      return Boolean(state.activeSession);
    },
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);
