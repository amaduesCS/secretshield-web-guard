(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === 'object') {
    root.SecretShieldDetector = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /**
   * SecretShield Web Guard — Zero-Dependency Offline Secret & PII Detection + Redaction Engine
   *
   * Faithfully ported from SecretShield AI (VS Code / Cursor) for Browser MV3 + Node.js.
   * Detects 12 built-in secret/PII categories with Shannon entropy filtering,
   * obvious-placeholder filtering, context-aware EVM hex verification, and
   * deterministic [REDACTED_*_N] placeholders that preserve LLM debugging context.
   */

  const SEVERITY_RANK = Object.freeze({
    Critical: 3,
    High: 2,
    Medium: 1,
  });

  const PII_RULE_IDS = Object.freeze([
    'email_address',
    'phone_number',
  ]);

  const ASSET_EXTENSION_TLDS = new Set([
    'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'bmp', 'tiff', 'avif',
    'css', 'scss', 'less', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'json',
    'md', 'mdx', 'lock', 'yml', 'yaml', 'xml', 'html', 'htm', 'pdf', 'zip',
    'gz', 'tar', 'tgz', 'map', 'wasm', 'min', 'txt', 'csv', 'log', 'env',
    'py', 'go', 'rs', 'java', 'rb', 'php', 'swift', 'kt', 'sh', 'bat',
  ]);

  const DUMMY_SUBSTRINGS = [
    'your_api_key',
    'your-api-key',
    'your_key_here',
    'your-key-here',
    'placeholder',
    'replace_me',
    'replace-me',
    'insert_here',
    'insert-here',
    'dummy_secret',
    'dummy-secret',
    'changeme',
    'change_me',
    'test_key_only',
    'xxxxxxxx',
    '00000000',
    '11111111',
    'aaaaaaaa',
  ];

  const EVM_NEGATIVE_CONTEXT =
    /(?<![A-Za-z0-9])(sha[-_]?256|sha[-_]?512|sha[-_]?1|md5|hash|tx[-_]?hash|transaction[-_]?hash|block[-_]?hash|parent[-_]?hash|state[-_]?root|merkle|keccak|commit|checksum|digest|integrity|fingerprint|content[-_]?id|cid|topic\d?|public[-_]?key|pubkey|pub[-_]?key|bytecode|init[-_]?code|signature|sig)(?![A-Za-z0-9])/i;

  const EVM_POSITIVE_CONTEXT =
    /(?<![A-Za-z0-9])(private[-_]?key|priv[-_]?key|privkey|private|secret[-_]?key|secret|wallet[-_]?key|signer[-_]?key|signer|deployer[-_]?key|owner[-_]?key|evm[-_]?key|eth[-_]?key|mnemonic|pk)(?![A-Za-z0-9])|(?<![A-Za-z0-9_])key\s*[:=]/i;

  /**
   * Compute Shannon entropy (bits per character) of a string.
   * @param {string} value
   * @returns {number}
   */
  function shannonEntropy(value) {
    if (!value || value.length === 0) {
      return 0;
    }
    const counts = Object.create(null);
    for (let i = 0; i < value.length; i++) {
      const ch = value[i];
      counts[ch] = (counts[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = value.length;
    for (const ch in counts) {
      const p = counts[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  /**
   * Check whether a candidate secret looks like an obvious repeated/placeholder dummy.
   * @param {string} value
   * @returns {boolean}
   */
  function isObviousPlaceholder(value) {
    if (!value) return true;
    const lower = value.toLowerCase();
    for (const marker of DUMMY_SUBSTRINGS) {
      if (lower.includes(marker)) {
        return true;
      }
    }
    const counts = Object.create(null);
    let maxCount = 0;
    for (let i = 0; i < lower.length; i++) {
      const ch = lower[i];
      const next = (counts[ch] || 0) + 1;
      counts[ch] = next;
      if (next > maxCount) maxCount = next;
    }
    if (lower.length >= 8 && maxCount / lower.length >= 0.7) {
      return true;
    }
    if (lower.length >= 12) {
      for (let unitLen = 1; unitLen <= 4; unitLen++) {
        const unit = lower.slice(0, unitLen);
        const repeated = unit.repeat(Math.ceil(lower.length / unitLen)).slice(0, lower.length);
        if (repeated === lower) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Safely decode a Base64URL string into UTF-8 (works natively in both Browser MV3 & Node.js).
   * @param {string} segment
   * @returns {string|null}
   */
  function decodeBase64Url(segment) {
    try {
      if (typeof segment !== 'string' || !segment) return null;
      const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
      const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
      const b64 = normalized + pad;

      if (typeof atob === 'function') {
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        if (typeof TextDecoder === 'function') {
          return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        }
        return binary;
      }

      if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
        return Buffer.from(b64, 'base64').toString('utf8');
      }

      return null;
    } catch {
      return null;
    }
  }

  /**
   * Strip common trailing code/prose punctuation from matched URI tokens.
   * @param {string} raw
   * @returns {string}
   */
  function trimTrailingDelimiters(raw) {
    let end = raw.length;
    while (end > 0) {
      const ch = raw[end - 1];
      if (ch === ',' || ch === ';' || ch === ')' || ch === ']' || ch === '}' || ch === '.') {
        end--;
      } else {
        break;
      }
    }
    return raw.slice(0, end);
  }

  /**
   * Find the starting index of the last match of a regex in a string.
   * @param {RegExp} regex
   * @param {string} str
   * @returns {number}
   */
  function lastMatchIndex(regex, str) {
    if (!str) return -1;
    const flags = regex.flags.includes('g') ? regex.flags : regex.flags + 'g';
    const gRegex = new RegExp(regex.source, flags);
    let lastIdx = -1;
    let m;
    while ((m = gRegex.exec(str)) !== null) {
      lastIdx = m.index;
      if (m[0].length === 0) gRegex.lastIndex++;
    }
    return lastIdx;
  }

  /**
   * The 12 built-in SecretShield detection rules.
   */
  const BUILTIN_RULES = [
    {
      id: 'ai_provider_key',
      name: 'AI Provider API Key (OpenAI / Anthropic / MiniMax)',
      nameZh: 'AI 服务商密钥 (OpenAI / Anthropic / MiniMax)',
      severity: 'Critical',
      description: 'Live LLM / AI provider secret key that can incur unauthorized API billing or data access.',
      regex: /(?<![A-Za-z0-9_-])(sk-(?:proj|ant-api\d{2}|ant|cp|svcacct|or-v1|None)-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g,
      classify(match) {
        if (match.startsWith('sk-ant-')) {
          return { placeholder: 'ANTHROPIC_KEY', suggestedEnvVar: 'ANTHROPIC_API_KEY' };
        }
        if (match.startsWith('sk-cp-')) {
          return { placeholder: 'MINIMAX_KEY', suggestedEnvVar: 'MINIMAX_API_KEY' };
        }
        return { placeholder: 'OPENAI_KEY', suggestedEnvVar: 'OPENAI_API_KEY' };
      },
      validate(match) {
        const suffix = match.replace(/^sk-(?:proj|ant-api\d{2}|ant|cp|svcacct|or-v1|None)-|^sk-/, '');
        if (suffix.length < 16) return false;
        if (isObviousPlaceholder(suffix)) return false;
        return shannonEntropy(suffix) >= 2.8;
      },
    },
    {
      id: 'zhipu_glm_key',
      name: 'Zhipu GLM API Key',
      nameZh: '智谱 GLM API 密钥',
      severity: 'Critical',
      description: 'Zhipu AI (GLM) composite API key (<32-hex-id>.<secret>).',
      regex: /(?<![0-9a-fA-F])([0-9a-f]{32}\.[A-Za-z0-9]{12,24})(?![A-Za-z0-9_])/g,
      classify() {
        return { placeholder: 'ZHIPU_GLM_KEY', suggestedEnvVar: 'ZHIPU_API_KEY' };
      },
      validate(match) {
        const [idPart, secretPart] = match.split('.');
        if (!idPart || !secretPart) return false;
        if (isObviousPlaceholder(idPart) || isObviousPlaceholder(secretPart)) return false;
        return shannonEntropy(idPart) >= 2.5 && shannonEntropy(secretPart) >= 2.5;
      },
    },
    {
      id: 'github_token',
      name: 'GitHub Access Token',
      nameZh: 'GitHub 访问令牌',
      severity: 'Critical',
      description: 'GitHub personal, OAuth, or fine-grained access token granting repository or account access.',
      regex: /(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g,
      classify() {
        return { placeholder: 'GITHUB_TOKEN', suggestedEnvVar: 'GITHUB_TOKEN' };
      },
      validate(match) {
        const suffix = match.replace(/^(?:gh[pousr]_|github_pat_)/, '');
        if (isObviousPlaceholder(suffix)) return false;
        return shannonEntropy(suffix) >= 2.8;
      },
    },
    {
      id: 'cloud_api_key',
      name: 'AWS / Google Cloud API Key',
      nameZh: 'AWS / Google Cloud 云密钥',
      severity: 'Critical',
      description: 'AWS IAM access key ID (AKIA/ASIA) or Google Cloud/Firebase API key (AIza).',
      regex: /(?<![A-Za-z0-9_-])((?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
      classify(match) {
        if (match.startsWith('AIza')) {
          return { placeholder: 'GOOGLE_API_KEY', suggestedEnvVar: 'GOOGLE_API_KEY' };
        }
        return { placeholder: 'AWS_ACCESS_KEY', suggestedEnvVar: 'AWS_ACCESS_KEY_ID' };
      },
      validate(match) {
        const suffix = match.slice(4);
        if (isObviousPlaceholder(suffix)) return false;
        const minEntropy = match.startsWith('AIza') ? 3.0 : 2.5;
        return shannonEntropy(suffix) >= minEntropy;
      },
    },
    {
      id: 'payment_chat_secret',
      name: 'Stripe / Slack / Webhook Secret',
      nameZh: 'Stripe / Slack / Webhook 密钥',
      severity: 'Critical',
      description: 'Live Stripe API key, Slack bot/user token, or webhook signing secret.',
      regex: /(?<![A-Za-z0-9_-])((?:sk|rk)_live_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|whsec_[0-9A-Za-z]{16,})(?![A-Za-z0-9_-])/g,
      classify(match) {
        if (match.startsWith('xox')) {
          return { placeholder: 'SLACK_TOKEN', suggestedEnvVar: 'SLACK_BOT_TOKEN' };
        }
        if (match.startsWith('whsec_')) {
          return { placeholder: 'WEBHOOK_SECRET', suggestedEnvVar: 'WEBHOOK_SIGNING_SECRET' };
        }
        return { placeholder: 'STRIPE_KEY', suggestedEnvVar: 'STRIPE_SECRET_KEY' };
      },
      validate(match) {
        const suffix = match.replace(/^(?:(?:sk|rk)_live_|xox[baprs]-|whsec_)/, '');
        if (isObviousPlaceholder(suffix)) return false;
        return shannonEntropy(suffix) >= 2.5;
      },
    },
    {
      id: 'jwt_token',
      name: 'JSON Web Token (JWT)',
      nameZh: 'JSON Web Token (JWT 鉴权令牌)',
      severity: 'High',
      description: 'Signed bearer JWT that may expose session claims or grant authenticated access.',
      regex: /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g,
      classify() {
        return { placeholder: 'JWT_TOKEN', suggestedEnvVar: 'AUTH_JWT_TOKEN' };
      },
      validate(match) {
        const parts = match.split('.');
        if (parts.length !== 3) return false;
        const headerStr = decodeBase64Url(parts[0]);
        const payloadStr = decodeBase64Url(parts[1]);
        if (!headerStr || !payloadStr) return false;
        try {
          const header = JSON.parse(headerStr);
          const payload = JSON.parse(payloadStr);
          return Boolean(header && typeof header === 'object' && payload && typeof payload === 'object');
        } catch {
          return false;
        }
      },
    },
    {
      id: 'pem_private_key',
      name: 'PEM Private Key',
      nameZh: 'PEM 加密私钥',
      severity: 'Critical',
      description: 'Cryptographic private key material (RSA, EC, OpenSSH, PKCS8, or PGP).',
      regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----(?:(?:[\r\n]+|\\n)[\s\S]{0,8192}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----)?/g,
      classify() {
        return { placeholder: 'PRIVATE_KEY', suggestedEnvVar: 'PRIVATE_KEY_PEM' };
      },
      validate() {
        return true;
      },
    },
    {
      id: 'database_uri',
      name: 'Database Connection URI with Credentials',
      nameZh: '含密码数据库连接串 (DB URI)',
      severity: 'Critical',
      description: 'Database or broker URI containing an embedded password.',
      regex: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/[^\s'"`<>]*:[^\s'"`<>@]+@[^\s'"`<>]+)/gi,
      transformMatch(match) {
        return trimTrailingDelimiters(match);
      },
      classify() {
        return { placeholder: 'DATABASE_URI', suggestedEnvVar: 'DATABASE_URL' };
      },
      validate(match) {
        const schemeEnd = match.indexOf('://');
        if (schemeEnd === -1) return false;
        const rest = match.slice(schemeEnd + 3);
        const atIdx = rest.lastIndexOf('@');
        if (atIdx === -1) return false;
        const creds = rest.slice(0, atIdx);
        const colonIdx = creds.indexOf(':');
        if (colonIdx === -1) return false;
        const password = creds.slice(colonIdx + 1);
        if (!password) return false;
        if (
          password.includes('${') ||
          password.includes('{{') ||
          (password.startsWith('<') && password.endsWith('>')) ||
          password.startsWith('$') ||
          password.includes('process.env') ||
          password.includes('os.environ')
        ) {
          return false;
        }
        const hostPart = rest.slice(atIdx + 1);
        return hostPart.length > 0;
      },
    },
    {
      id: 'evm_private_key',
      name: 'EVM / Hex Private Key (Context-Aware)',
      nameZh: 'EVM 64位十六进制私钥',
      severity: 'Critical',
      description: '64-hex-character private key detected alongside private/secret/key context.',
      regex: /(?<![0-9a-fA-F])((?:0x)?[0-9a-fA-F]{64})(?![0-9a-fA-F])/g,
      classify() {
        return { placeholder: 'EVM_PRIVATE_KEY', suggestedEnvVar: 'EVM_PRIVATE_KEY' };
      },
      validate(match, context) {
        const hexBody = match.startsWith('0x') || match.startsWith('0X') ? match.slice(2) : match;
        if (isObviousPlaceholder(hexBody)) return false;
        if (shannonEntropy(hexBody.toLowerCase()) < 3.0) return false;

        const lineStart = context.text.lastIndexOf('\n', Math.max(0, context.startOffset - 1)) + 1;
        const sameLineBefore = context.text.slice(lineStart, context.startOffset);
        const widerBefore = context.text.slice(Math.max(0, context.startOffset - 100), context.startOffset);

        const sameLineNeg = lastMatchIndex(EVM_NEGATIVE_CONTEXT, sameLineBefore);
        const sameLinePos = lastMatchIndex(EVM_POSITIVE_CONTEXT, sameLineBefore);

        if (sameLineNeg !== -1 && sameLineNeg >= sameLinePos) {
          return false;
        }
        if (sameLinePos !== -1) {
          return true;
        }

        const widerNeg = lastMatchIndex(EVM_NEGATIVE_CONTEXT, widerBefore);
        const widerPos = lastMatchIndex(EVM_POSITIVE_CONTEXT, widerBefore);
        if (widerNeg !== -1 && widerNeg >= widerPos) {
          return false;
        }
        return widerPos !== -1;
      },
    },
    {
      id: 'email_address',
      name: 'Email Address (PII)',
      nameZh: '电子邮箱地址 (PII)',
      severity: 'Medium',
      description: 'Personal or corporate email address exposed in prompts, logs, or configs.',
      regex: /(?<![A-Za-z0-9._%+-])([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,12})(?![A-Za-z0-9._%+-])/g,
      classify() {
        return { placeholder: 'EMAIL', suggestedEnvVar: 'CONTACT_EMAIL' };
      },
      validate(match) {
        const [local, domain] = match.split('@');
        if (!local || !domain) return false;
        if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
        const tld = domain.slice(domain.lastIndexOf('.') + 1).toLowerCase();
        if (ASSET_EXTENSION_TLDS.has(tld)) return false;
        return true;
      },
    },
    {
      id: 'phone_number',
      name: 'Phone Number (CN +86 / International PII)',
      nameZh: '手机 / 电话号码 (+86 / 国际 PII)',
      severity: 'Medium',
      description: 'China mobile (+86 / 11-digit) or international telephone number.',
      regex: /(?<![0-9A-Za-z_.-])(\+86[\s-]?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}|1[3-9]\d{9}|\+[1-9]\d{0,2}[\s.-](?:\(?\d{2,4}\)?[\s.-]){1,3}\d{3,4}|\+[1-9]\d{9,14}|\(\d{3}\)\s?\d{3}[-.\s]\d{4}|[2-9]\d{2}-\d{3}-\d{4})(?![0-9A-Za-z_.-])/g,
      classify() {
        return { placeholder: 'PHONE', suggestedEnvVar: 'CONTACT_PHONE' };
      },
      validate(match, context) {
        const digits = match.replace(/\D/g, '');
        if (digits.length < 10 || digits.length > 15) return false;
        if (/^(\d)\1{9,}$/.test(digits)) return false;
        if (/^1[3-9]\d{9}$/.test(match)) {
          const prev = context.startOffset > 0 ? context.text[context.startOffset - 1] : '';
          if (prev === '.') return false;
        }
        return true;
      },
    },
    {
      id: 'private_ipv4',
      name: 'Private / Internal IPv4 Address',
      nameZh: '内网 / 私有 IPv4 地址',
      severity: 'Medium',
      description: 'Internal network IPv4 address (RFC 1918, CGNAT, or Link-Local; excludes 127.0.0.1 and 0.0.0.0).',
      regex: /(?<![0-9A-Za-z._-])((?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![0-9A-Za-z._-])/g,
      classify() {
        return { placeholder: 'PRIVATE_IP', suggestedEnvVar: 'INTERNAL_HOST_IP' };
      },
      validate(match) {
        return match !== '127.0.0.1' && match !== '0.0.0.0';
      },
    },
  ];

  function computeLineStarts(text) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) {
        starts.push(i + 1);
      }
    }
    return starts;
  }

  function offsetToPosition(lineStarts, offset) {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (lineStarts[mid] <= offset) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    const line = Math.max(0, hi);
    return { line, column: offset - lineStarts[line] };
  }

  function parseInlineIgnores(lines) {
    const ignored = new Map();
    const nextLineRe = /secretshield-ignore-next-line(?:\s*:\s*([a-zA-Z0-9_,\s-]+))?/i;
    const sameLineRe = /secretshield-ignore(?!-next-line)(?:\s*:\s*([a-zA-Z0-9_,\s-]+))?/i;

    const addIgnore = (lineIdx, rawRuleList) => {
      if (lineIdx < 0 || lineIdx >= lines.length) return;
      if (!rawRuleList || !rawRuleList.trim()) {
        ignored.set(lineIdx, '*');
        return;
      }
      const existing = ignored.get(lineIdx);
      if (existing === '*') return;
      const target = existing || new Set();
      for (const part of rawRuleList.split(/[,\s]+/)) {
        const cleaned = part.trim().toLowerCase();
        if (cleaned) target.add(cleaned);
      }
      ignored.set(lineIdx, target);
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.toLowerCase().includes('secretshield-ignore')) continue;
      const nextMatch = nextLineRe.exec(line);
      if (nextMatch) {
        addIgnore(i + 1, nextMatch[1]);
      }
      const sameMatch = sameLineRe.exec(line);
      if (sameMatch) {
        addIgnore(i, sameMatch[1]);
      }
    }

    return ignored;
  }

  function isLineIgnored(inlineIgnores, line, ruleId) {
    const entry = inlineIgnores.get(line);
    if (!entry) return false;
    if (entry === '*') return true;
    return entry.has(ruleId.toLowerCase());
  }

  function compileCustomRules(customRules) {
    if (!Array.isArray(customRules) || customRules.length === 0) return [];
    const compiled = [];
    for (const raw of customRules) {
      if (!raw || typeof raw.pattern !== 'string' || !raw.pattern.trim()) continue;
      if (raw.pattern.length > 512) continue;
      try {
        const baseFlags = typeof raw.flags === 'string' ? raw.flags.replace(/[^gimsuy]/g, '') : '';
        const flags = baseFlags.includes('g') ? baseFlags : baseFlags + 'g';
        const regex = new RegExp(raw.pattern, flags);
        const id = String(raw.id || `custom_${compiled.length + 1}`).trim();
        const name = String(raw.name || id).trim();
        const severity = SEVERITY_RANK[raw.severity] ? raw.severity : 'High';
        const placeholder = String(raw.placeholder || 'CUSTOM_SECRET')
          .toUpperCase()
          .replace(/[^A-Z0-9_]/g, '_');
        const suggestedEnvVar = String(raw.suggestedEnvVar || placeholder)
          .toUpperCase()
          .replace(/[^A-Z0-9_]/g, '_');
        compiled.push({
          id,
          name,
          nameZh: raw.nameZh || name,
          severity,
          description: raw.description || `Custom rule: ${name}`,
          regex,
          isCustom: true,
          classify() {
            return { placeholder, suggestedEnvVar };
          },
          validate() {
            return true;
          },
        });
      } catch {
        // Ignore invalid custom regex
      }
    }
    return compiled;
  }

  /**
   * Mask a secret value for safe display (never exposes full secret).
   * @param {string} value
   * @returns {string}
   */
  function maskSecretPreview(value) {
    if (!value) return '***';
    const singleLine = value.replace(/\r?\n/g, ' ');
    if (singleLine.length <= 8) {
      return `${singleLine.slice(0, 2)}***${singleLine.slice(-1)}`;
    }
    return `${singleLine.slice(0, 4)}...${singleLine.slice(-4)}`;
  }

  /**
   * Scan text for secrets & PII across all 12 built-in rules.
   *
   * @param {string} text
   * @param {object} [options]
   * @param {'Medium'|'High'|'Critical'} [options.severityThreshold='Medium']
   * @param {Array<object>} [options.customRules=[]]
   * @param {Set<string>|string[]} [options.disabledRules]
   * @param {boolean} [options.detectPii=true] When false, skips email_address & phone_number rules
   * @param {boolean} [options.respectInlineIgnore=true]
   * @returns {Array<object>}
   */
  function scanText(text, options = {}) {
    if (typeof text !== 'string' || text.length === 0) {
      return [];
    }

    const minRank = SEVERITY_RANK[options.severityThreshold] || SEVERITY_RANK.Medium;
    const disabledSet = new Set(options.disabledRules || []);
    if (options.detectPii === false) {
      for (const id of PII_RULE_IDS) {
        disabledSet.add(id);
      }
    }
    const respectInlineIgnore = options.respectInlineIgnore !== false;

    const lineStarts = computeLineStarts(text);
    const lines = text.split('\n');
    const inlineIgnores = respectInlineIgnore ? parseInlineIgnores(lines) : new Map();

    const rules = [...BUILTIN_RULES, ...compileCustomRules(options.customRules)];
    const rawFindings = [];

    for (const rule of rules) {
      if (disabledSet.has(rule.id)) continue;
      if ((SEVERITY_RANK[rule.severity] || 1) < minRank) continue;

      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let m;
      while ((m = regex.exec(text)) !== null) {
        let matchedText = m[1] !== undefined ? m[1] : m[0];
        if (!matchedText) {
          if (m[0].length === 0) regex.lastIndex++;
          continue;
        }

        const relativeIdx = m[0].indexOf(matchedText);
        const startOffset = m.index + (relativeIdx >= 0 ? relativeIdx : 0);

        if (typeof rule.transformMatch === 'function') {
          matchedText = rule.transformMatch(matchedText);
        }
        if (!matchedText) continue;

        const endOffset = startOffset + matchedText.length;
        const startPos = offsetToPosition(lineStarts, startOffset);
        const endPos = offsetToPosition(lineStarts, endOffset);

        if (respectInlineIgnore && isLineIgnored(inlineIgnores, startPos.line, rule.id)) {
          continue;
        }

        if (typeof rule.validate === 'function') {
          const ok = rule.validate(matchedText, { text, startOffset, endOffset, startPos, endPos });
          if (!ok) continue;
        }

        const classification = rule.classify(matchedText);
        rawFindings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleNameZh: rule.nameZh || rule.name,
          severity: rule.severity,
          severityRank: SEVERITY_RANK[rule.severity] || 1,
          description: rule.description,
          isCustom: Boolean(rule.isCustom),
          match: matchedText,
          maskedPreview: maskSecretPreview(matchedText),
          placeholderKey: classification.placeholder,
          suggestedEnvVar: classification.suggestedEnvVar,
          startOffset,
          endOffset,
          startLine: startPos.line,
          startColumn: startPos.column,
          endLine: endPos.line,
          endColumn: endPos.column,
          line: startPos.line + 1,
          column: startPos.column + 1,
        });

        if (m[0].length === 0) {
          regex.lastIndex++;
        }
      }
    }

    rawFindings.sort((a, b) => {
      if (b.severityRank !== a.severityRank) return b.severityRank - a.severityRank;
      const lenDiff = (b.endOffset - b.startOffset) - (a.endOffset - a.startOffset);
      if (lenDiff !== 0) return lenDiff;
      return a.startOffset - b.startOffset;
    });

    const accepted = [];
    for (const candidate of rawFindings) {
      const overlaps = accepted.some(
        (existing) => candidate.startOffset < existing.endOffset && candidate.endOffset > existing.startOffset
      );
      if (!overlaps) {
        accepted.push(candidate);
      }
    }

    accepted.sort((a, b) => a.startOffset - b.startOffset);
    return accepted;
  }

  /**
   * Redact all detected secrets in text using deterministic, placeholder-preserving tokens
   * (e.g. [REDACTED_ZHIPU_GLM_KEY_1], [REDACTED_OPENAI_KEY_1], [REDACTED_PHONE_1]).
   * Identical secret values map to the exact same placeholder so LLM debugging context is preserved.
   *
   * @param {string} text
   * @param {object} [options]
   * @returns {{ redactedText: string, findings: Array<object>, replacements: Array<object>, count: number }}
   */
  function redactText(text, options = {}) {
    const findings = scanText(text, options);
    if (findings.length === 0) {
      return {
        redactedText: text,
        findings: [],
        replacements: [],
        count: 0,
      };
    }

    const countersByKey = Object.create(null);
    const valueToPlaceholder = new Map();
    const placeholderMeta = new Map();

    for (const finding of findings) {
      let placeholder = valueToPlaceholder.get(finding.match);
      if (!placeholder) {
        const key = finding.placeholderKey || 'SECRET';
        countersByKey[key] = (countersByKey[key] || 0) + 1;
        placeholder = `[REDACTED_${key}_${countersByKey[key]}]`;
        valueToPlaceholder.set(finding.match, placeholder);
        placeholderMeta.set(placeholder, {
          placeholder,
          ruleId: finding.ruleId,
          ruleName: finding.ruleName,
          ruleNameZh: finding.ruleNameZh,
          severity: finding.severity,
          maskedPreview: finding.maskedPreview,
          occurrences: 0,
        });
      }
      finding.placeholder = placeholder;
      placeholderMeta.get(placeholder).occurrences += 1;
    }

    let result = '';
    let cursor = 0;
    for (const finding of findings) {
      result += text.slice(cursor, finding.startOffset);
      result += finding.placeholder;
      cursor = finding.endOffset;
    }
    result += text.slice(cursor);

    return {
      redactedText: result,
      findings,
      replacements: Array.from(placeholderMeta.values()),
      count: findings.length,
    };
  }

  return {
    BUILTIN_RULES,
    SEVERITY_RANK,
    PII_RULE_IDS,
    shannonEntropy,
    isObviousPlaceholder,
    decodeBase64Url,
    maskSecretPreview,
    scanText,
    redactText,
    compileCustomRules,
  };
});
