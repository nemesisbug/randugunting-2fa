'use strict';

/* Randugunting 2FA — client-side TOTP generator.
   The secret never leaves this page: no network calls, no storage. */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function normalizeBase32(value) {
  return String(value || '')
    .toUpperCase()
    .replace(/[\s-]+/g, '')
    .replace(/=+$/, '');
}

function looksLikeBase32(value) {
  const normalized = normalizeBase32(value);
  return normalized.length >= 16 && /^[A-Z2-7]+$/.test(normalized);
}

function parseInput(raw) {
  const input = String(raw || '').trim();
  if (!input) return null;

  const config = { secret: '', algorithm: 'SHA-1', digits: 6, period: 30, source: 'secret' };

  if (/^otpauth:\/\//i.test(input)) {
    let url;
    try {
      url = new URL(input);
    } catch {
      throw new Error('That otpauth link could not be read. Check it and try again.');
    }
    const secret = url.searchParams.get('secret') || '';
    if (!looksLikeBase32(secret)) {
      throw new Error('No valid Base32 secret was found in that otpauth link.');
    }
    const algorithm = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
    const algorithmMap = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
    if (!algorithmMap[algorithm]) {
      throw new Error('Unsupported algorithm in that otpauth link: ' + algorithm + '.');
    }
    const digits = Number(url.searchParams.get('digits') || 6);
    const period = Number(url.searchParams.get('period') || 30);
    if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
      throw new Error('Unsupported code length in that otpauth link.');
    }
    if (!Number.isInteger(period) || period < 5 || period > 300) {
      throw new Error('Unsupported period in that otpauth link.');
    }
    config.secret = normalizeBase32(secret);
    config.algorithm = algorithmMap[algorithm];
    config.digits = digits;
    config.period = period;
    config.source = 'otpauth link';
    return config;
  }

  // A plain secret, possibly grouped with spaces or hyphens.
  if (looksLikeBase32(input)) {
    config.secret = normalizeBase32(input);
    return config;
  }

  // An account line such as email----password----SECRET (or | separated).
  // Take the last segment that is a valid Base32 secret; the rest is ignored
  // and never stored or sent anywhere.
  const segments = input.split(/----|\||\t|;/).map((part) => part.trim()).filter(Boolean);
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    if (looksLikeBase32(segments[i])) {
      config.secret = normalizeBase32(segments[i]);
      config.source = 'account line';
      return config;
    }
  }

  // Last resort: scan whitespace-separated tokens, preferring the last match.
  const tokens = input.split(/\s+/).filter(Boolean);
  for (let i = tokens.length - 1; i >= 0; i -= 1) {
    if (looksLikeBase32(tokens[i])) {
      config.secret = normalizeBase32(tokens[i]);
      config.source = 'account line';
      return config;
    }
  }

  throw new Error(
    'No valid secret found. Paste a Base32 secret (letters A-Z and digits 2-7), ' +
    'an otpauth link, or a full account line ending with the secret.'
  );
}

function base32Decode(secret) {
  const normalized = normalizeBase32(secret);
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw new Error('The secret contains characters outside the Base32 alphabet (A-Z, 2-7).');
  }
  const remainder = normalized.length % 8;
  if ([1, 3, 6].includes(remainder)) {
    throw new Error('The secret length is not valid Base32. Check for missing or extra characters.');
  }
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of normalized) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  if (!bytes.length) throw new Error('The secret is empty after decoding.');
  return new Uint8Array(bytes);
}

async function totpCode(config, timeMs) {
  const keyBytes = base32Decode(config.secret);
  const counter = Math.floor(timeMs / 1000 / config.period);
  const counterBytes = new ArrayBuffer(8);
  const view = new DataView(counterBytes);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);

  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: config.algorithm },
    false,
    ['sign']
  );
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);
  const code = binary % 10 ** config.digits;
  return String(code).padStart(config.digits, '0');
}

function secondsRemaining(period, timeMs) {
  const elapsed = Math.floor(timeMs / 1000) % period;
  return period - elapsed;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { parseInput, base32Decode, totpCode, secondsRemaining, normalizeBase32 };
}

if (typeof document !== 'undefined') {
  const input = document.getElementById('secret-input');
  const codeEl = document.getElementById('code');
  const countdownEl = document.getElementById('countdown');
  const barEl = document.getElementById('countdown-bar');
  const statusEl = document.getElementById('status');
  const copyBtn = document.getElementById('copy-btn');
  const clearBtn = document.getElementById('clear-btn');

  if (input && codeEl) {
    let currentConfig = null;
    let currentCode = '';
    let lastCounter = -1;
    let generation = 0;

    function setStatus(message, isError) {
      statusEl.textContent = message || '';
      statusEl.classList.toggle('error', Boolean(isError));
    }

    function renderPlaceholder() {
      currentCode = '';
      codeEl.textContent = '------';
      codeEl.classList.add('placeholder');
      countdownEl.textContent = '';
      barEl.style.width = '0%';
      copyBtn.disabled = true;
    }

    async function refresh() {
      if (!currentConfig) return;
      const now = Date.now();
      const remaining = secondsRemaining(currentConfig.period, now);
      countdownEl.textContent = remaining + 's';
      barEl.style.width = ((remaining / currentConfig.period) * 100).toFixed(1) + '%';
      barEl.classList.toggle('urgent', remaining <= 5);

      const counter = Math.floor(now / 1000 / currentConfig.period);
      if (counter === lastCounter && currentCode) return;
      lastCounter = counter;
      const myGeneration = generation;
      try {
        const code = await totpCode(currentConfig, now);
        if (myGeneration !== generation || !currentConfig) return;
        currentCode = code;
        codeEl.textContent =
          code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code;
        codeEl.classList.remove('placeholder');
        copyBtn.disabled = false;
      } catch (error) {
        if (myGeneration !== generation) return;
        renderPlaceholder();
        setStatus(error.message, true);
      }
    }

    function onInput() {
      generation += 1;
      lastCounter = -1;
      const value = input.value.trim();
      if (!value) {
        currentConfig = null;
        renderPlaceholder();
        setStatus('');
        return;
      }
      try {
        currentConfig = parseInput(value);
        const note =
          currentConfig.source === 'account line'
            ? 'Secret detected from the account line. The email and password were ignored and are not stored.'
            : 'Secret detected. The code refreshes every ' + currentConfig.period + ' seconds.';
        setStatus(note, false);
        refresh();
      } catch (error) {
        currentConfig = null;
        renderPlaceholder();
        setStatus(error.message, true);
      }
    }

    async function copyCode() {
      if (!currentCode) return;
      try {
        await navigator.clipboard.writeText(currentCode);
        setStatus('Code copied. Paste it into the authenticator-app field, not the backup-code field.', false);
      } catch {
        setStatus('Copy failed in this browser. Type the 6 digits manually.', true);
      }
    }

    input.addEventListener('input', onInput);
    copyBtn.addEventListener('click', copyCode);
    codeEl.addEventListener('click', copyCode);
    clearBtn.addEventListener('click', () => {
      input.value = '';
      currentConfig = null;
      generation += 1;
      lastCounter = -1;
      renderPlaceholder();
      setStatus('Cleared. Nothing was stored on this page.', false);
      input.focus();
    });

    renderPlaceholder();
    setInterval(refresh, 250);
  }
}
