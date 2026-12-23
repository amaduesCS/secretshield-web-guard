'use strict';

/**
 * SecretShield Web Guard — Manifest V3 Background Service Worker
 *
 * 100% offline, zero network requests.
 * Keeps local storage defaults initialized and updates the extension toolbar badge
 * with the cumulative count of secrets/PII blocked locally.
 */

const DEFAULT_SETTINGS = Object.freeze({
  enabled: true,
  autoRedact: false,
  detectPii: true,
  lang: 'en',
  secretsBlockedCount: 0,
  lastBlockedAt: null,
});

const BADGE_BG_ACTIVE = '#10b981';
const BADGE_BG_PAUSED = '#64748b';
const BADGE_TEXT_DARK = '#04111d';

function formatBadgeCount(count) {
  const n = Number(count) || 0;
  if (n <= 0) return '';
  if (n > 999) return '999+';
  return String(n);
}

async function syncBadgeFromStorage() {
  if (typeof chrome === 'undefined' || !chrome.storage || !chrome.action) {
    return;
  }
  try {
    const data = await chrome.storage.local.get(DEFAULT_SETTINGS);
    const enabled = data.enabled !== false;
    const count = Number(data.secretsBlockedCount) || 0;

    if (!enabled) {
      await chrome.action.setBadgeText({ text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ color: BADGE_BG_PAUSED });
      if (typeof chrome.action.setBadgeTextColor === 'function') {
        await chrome.action.setBadgeTextColor({ color: '#f8fafc' });
      }
      return;
    }

    await chrome.action.setBadgeText({ text: formatBadgeCount(count) });
    await chrome.action.setBadgeBackgroundColor({ color: BADGE_BG_ACTIVE });
    if (typeof chrome.action.setBadgeTextColor === 'function') {
      await chrome.action.setBadgeTextColor({ color: BADGE_TEXT_DARK });
    }
  } catch {
    // Ignore transient service worker wake errors
  }
}

async function ensureDefaults() {
  if (typeof chrome === 'undefined' || !chrome.storage) return;
  try {
    const existing = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
    const missing = {};
    for (const [k, v] of Object.entries(DEFAULT_SETTINGS)) {
      if (existing[k] === undefined) {
        missing[k] = v;
      }
    }
    if (Object.keys(missing).length > 0) {
      await chrome.storage.local.set(missing);
    }
  } catch {
    // Ignore
  }
  await syncBadgeFromStorage();
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(() => {
    ensureDefaults();
  });

  chrome.runtime.onStartup.addListener(() => {
    syncBadgeFromStorage();
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local') return;
    if (changes.secretsBlockedCount || changes.enabled) {
      syncBadgeFromStorage();
    }
  });

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== 'object') return false;

    if (message.type === 'SECRETS_BLOCKED') {
      const increment = Math.max(0, Number(message.count) || 0);
      chrome.storage.local.get({ secretsBlockedCount: 0 }).then(async (current) => {
        const nextCount = (Number(current.secretsBlockedCount) || 0) + increment;
        await chrome.storage.local.set({
          secretsBlockedCount: nextCount,
          lastBlockedAt: Date.now(),
        });
        await syncBadgeFromStorage();
        sendResponse({ ok: true, secretsBlockedCount: nextCount });
      }).catch(() => {
        sendResponse({ ok: false });
      });
      return true;
    }

    if (message.type === 'SYNC_BADGE') {
      syncBadgeFromStorage().then(() => sendResponse({ ok: true })).catch(() => sendResponse({ ok: false }));
      return true;
    }

    return false;
  });

  // Sync badge when worker wakes up
  syncBadgeFromStorage();
}

if (typeof module === 'object' && module && module.exports) {
  module.exports = {
    DEFAULT_SETTINGS,
    formatBadgeCount,
    syncBadgeFromStorage,
    ensureDefaults,
  };
}
