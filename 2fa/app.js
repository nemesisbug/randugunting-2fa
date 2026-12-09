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


/* Pure-JS HMAC fallback for non-secure contexts (plain HTTP), where
   crypto.subtle is unavailable. Same RFC 4226/6238 math, still local. */
function padMessage(bytes, blockSize, lengthBytes) {
  const bitLen = bytes.length * 8;
  const total = Math.ceil((bytes.length + 1 + lengthBytes) / blockSize) * blockSize;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[bytes.length] = 0x80;
  const view = new DataView(out.buffer);
  view.setUint32(total - 4, bitLen >>> 0);
  view.setUint32(total - 8, Math.floor(bitLen / 0x100000000));
  return out;
}
const rotl32 = (x, n) => (x << n) | (x >>> (32 - n));
const rotr32 = (x, n) => (x >>> n) | (x << (32 - n));

function sha1(bytes) {
  const data = padMessage(bytes, 64, 8);
  const view = new DataView(data.buffer);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Int32Array(80);
  for (let chunk = 0; chunk < data.length; chunk += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(chunk + i * 4);
    for (let i = 16; i < 80; i++) w[i] = rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    let a=h0,b=h1,c=h2,d=h3,e=h4;
    for (let i = 0; i < 80; i++) {
      let f,k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const tmp = (rotl32(a,5) + f + e + k + w[i]) | 0;
      e=d; d=c; c=rotl32(b,30); b=a; a=tmp;
    }
    h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0; h4=(h4+e)|0;
  }
  const out = new Uint8Array(20); const ov = new DataView(out.buffer);
  [h0,h1,h2,h3,h4].forEach((h,i)=>ov.setInt32(i*4,h));
  return out;
}

const SHA256_K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function sha256(bytes) {
  const data = padMessage(bytes, 64, 8);
  const view = new DataView(data.buffer);
  const h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const w = new Int32Array(64);
  for (let chunk = 0; chunk < data.length; chunk += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(chunk + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >>> 3);
      const s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    h[0]=(h[0]+a)|0; h[1]=(h[1]+b)|0; h[2]=(h[2]+c)|0; h[3]=(h[3]+d)|0;
    h[4]=(h[4]+e)|0; h[5]=(h[5]+f)|0; h[6]=(h[6]+g)|0; h[7]=(h[7]+hh)|0;
  }
  const out = new Uint8Array(32); const ov = new DataView(out.buffer);
  h.forEach((x,i)=>ov.setInt32(i*4,x));
  return out;
}

const SHA512_K = ['428a2f98d728ae22','7137449123ef65cd','b5c0fbcfec4d3b2f','e9b5dba58189dbbc','3956c25bf348b538','59f111f1b605d019','923f82a4af194f9b','ab1c5ed5da6d8118','d807aa98a3030242','12835b0145706fbe','243185be4ee4b28c','550c7dc3d5ffb4e2','72be5d74f27b896f','80deb1fe3b1696b1','9bdc06a725c71235','c19bf174cf692694','e49b69c19ef14ad2','efbe4786384f25e3','0fc19dc68b8cd5b5','240ca1cc77ac9c65','2de92c6f592b0275','4a7484aa6ea6e483','5cb0a9dcbd41fbd4','76f988da831153b5','983e5152ee66dfab','a831c66d2db43210','b00327c898fb213f','bf597fc7beef0ee4','c6e00bf33da88fc2','d5a79147930aa725','06ca6351e003826f','142929670a0e6e70','27b70a8546d22ffc','2e1b21385c26c926','4d2c6dfc5ac42aed','53380d139d95b3df','650a73548baf63de','766a0abb3c77b2a8','81c2c92e47edaee6','92722c851482353b','a2bfe8a14cf10364','a81a664bbc423001','c24b8b70d0f89791','c76c51a30654be30','d192e819d6ef5218','d69906245565a910','f40e35855771202a','106aa07032bbd1b8','19a4c116b8d2d0c8','1e376c085141ab53','2748774cdf8eeb99','34b0bcb5e19b48a8','391c0cb3c5c95a63','4ed8aa4ae3418acb','5b9cca4f7763e373','682e6ff3d6b2b8a3','748f82ee5defb2fc','78a5636f43172f60','84c87814a1f0ab72','8cc702081a6439ec','90befffa23631e28','a4506cebde82bde9','bef9a3f7b2c67915','c67178f2e372532b','ca273eceea26619c','d186b8c721c0c207','eada7dd6cde0eb1e','f57d4f7fee6ed178','06f067aa72176fba','0a637dc5a2c898a6','113f9804bef90dae','1b710b35131c471b','28db77f523047d84','32caab7b40c72493','3c9ebe0a15c9bebc','431d67c49c100d4c','4cc5d4becb3e42b6','597f299cfc657e2a','5fcb6fab3ad6faec','6c44198c4a475817'].map(x=>BigInt('0x'+x));
function sha512(bytes) {
  const MASK = (1n << 64n) - 1n;
  const rotr = (x,n) => ((x >> BigInt(n)) | (x << BigInt(64-n))) & MASK;
  const data = padMessage(bytes, 128, 16);
  const view = new DataView(data.buffer);
  const h = ['6a09e667f3bcc908','bb67ae8584caa73b','3c6ef372fe94f82b','a54ff53a5f1d36f1','510e527fade682d1','9b05688c2b3e6c1f','1f83d9abfb41bd6b','5be0cd19137e2179'].map(x=>BigInt('0x'+x));
  const w = new Array(80);
  for (let chunk = 0; chunk < data.length; chunk += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(chunk + i * 8);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr(w[i-15],1) ^ rotr(w[i-15],8) ^ (w[i-15] >> 7n);
      const s1 = rotr(w[i-2],19) ^ rotr(w[i-2],61) ^ (w[i-2] >> 6n);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) & MASK;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr(e,14) ^ rotr(e,18) ^ rotr(e,41);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA512_K[i] + w[i]) & MASK;
      const S0 = rotr(a,28) ^ rotr(a,34) ^ rotr(a,39);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK;
      hh=g; g=f; f=e; e=(d+t1)&MASK; d=c; c=b; b=a; a=(t1+t2)&MASK;
    }
    h[0]=(h[0]+a)&MASK; h[1]=(h[1]+b)&MASK; h[2]=(h[2]+c)&MASK; h[3]=(h[3]+d)&MASK;
    h[4]=(h[4]+e)&MASK; h[5]=(h[5]+f)&MASK; h[6]=(h[6]+g)&MASK; h[7]=(h[7]+hh)&MASK;
  }
  const out = new Uint8Array(64); const ov = new DataView(out.buffer);
  h.forEach((x,i)=>ov.setBigUint64(i*8,x));
  return out;
}

function hmacPure(algorithm, keyBytes, messageBytes) {
  const hashes = { 'SHA-1': [sha1,64], 'SHA-256': [sha256,64], 'SHA-512': [sha512,128] };
  const [hash, blockSize] = hashes[algorithm];
  let key = keyBytes;
  if (key.length > blockSize) key = hash(key);
  const inner = new Uint8Array(blockSize + messageBytes.length);
  const outerPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const k = i < key.length ? key[i] : 0;
    inner[i] = k ^ 0x36;
    outerPad[i] = k ^ 0x5c;
  }
  inner.set(messageBytes, blockSize);
  const innerHash = hash(inner);
  const outer = new Uint8Array(blockSize + innerHash.length);
  outer.set(outerPad);
  outer.set(innerHash, blockSize);
  return hash(outer);
}

async function totpCode(config, timeMs) {
  const keyBytes = base32Decode(config.secret);
  const counter = Math.floor(timeMs / 1000 / config.period);
  const counterBytes = new ArrayBuffer(8);
  const view = new DataView(counterBytes);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);

  let signature;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: config.algorithm },
      false,
      ['sign']
    );
    signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes));
  } else {
    signature = hmacPure(config.algorithm, keyBytes, new Uint8Array(counterBytes));
  }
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
