/* ═══════════════════════════════════════════════════════════
   Cipher Lab — app.js
   Algorithms: AES-256-CBC (Web Crypto), DES, 3DES (CryptoJS), RSA-OAEP (Web Crypto)
   ═══════════════════════════════════════════════════════════ */

'use strict';

// ── State ────────────────────────────────────────────────────
let currentMode = 'encrypt';   // 'encrypt' | 'decrypt'
let currentAlgo = 'AES';       // 'AES' | 'DES' | '3DES' | 'RSA'

// Persisted RSA CryptoKey objects
let rsaKeyPair = null;

// ── Init ─────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  renderKeySection();
});

// ── Mode & Algorithm ─────────────────────────────────────────
function setMode(mode) {
  currentMode = mode;
  document.getElementById('btn-encrypt').classList.toggle('active', mode === 'encrypt');
  document.getElementById('btn-decrypt').classList.toggle('active', mode === 'decrypt');
  document.getElementById('input-label').textContent  = mode === 'encrypt' ? 'Plaintext'  : 'Ciphertext';
  document.getElementById('output-label').textContent = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
  document.getElementById('action-label').textContent = mode === 'encrypt' ? 'Encrypt'    : 'Decrypt';
  document.getElementById('input-text').placeholder   = mode === 'encrypt'
    ? 'Enter text to encrypt…'
    : 'Paste ciphertext here…';
  hideOutput();
  hideError();
}

function setAlgo(btn) {
  document.querySelectorAll('.algo-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentAlgo = btn.dataset.algo;
  renderKeySection();
  hideOutput();
  hideError();
}

// ── Key Section Renderer ─────────────────────────────────────
function renderKeySection() {
  const sec = document.getElementById('key-section');
  const rsaSec = document.getElementById('rsa-key-section');

  if (currentAlgo === 'RSA') {
    sec.classList.add('hidden');
    rsaSec.classList.remove('hidden');
    return;
  }

  rsaSec.classList.add('hidden');
  sec.classList.remove('hidden');

  if (currentAlgo === 'AES') {
    sec.innerHTML = `
      <label class="card-label">Key & Options</label>
      <div class="field-row two-col">
        <div class="field-group">
          <label>Secret Key</label>
          <input type="password" id="sym-key" placeholder="Enter a passphrase…" autocomplete="off" />
        </div>
        <div class="field-group">
          <label>AES Key Size</label>
          <select id="aes-bits">
            <option value="256" selected>256-bit</option>
            <option value="192">192-bit</option>
            <option value="128">128-bit</option>
          </select>
        </div>
      </div>
      <div class="field-group" id="iv-row-wrap">
        <label>IV (hex) — leave blank to auto-generate on encrypt</label>
        <input type="text" id="iv-input" placeholder="16-byte hex e.g. a1b2c3d4e5f60718…" autocomplete="off" />
      </div>`;
  } else {
    // DES / 3DES
    const bits = currentAlgo === 'DES' ? '8-character (64-bit)' : '24-character (192-bit)';
    sec.innerHTML = `
      <label class="card-label">Key</label>
      <div class="field-group">
        <label>Secret Key <span style="color:var(--muted);font-weight:400">(${bits})</span></label>
        <input type="password" id="sym-key" placeholder="Enter key…" autocomplete="off" />
      </div>`;
  }
}

// ── RSA Key Generation ───────────────────────────────────────
async function generateRSAKeys() {
  hideError();
  try {
    rsaKeyPair = await window.crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['encrypt', 'decrypt']
    );

    const pubDer  = await window.crypto.subtle.exportKey('spki',  rsaKeyPair.publicKey);
    const privDer = await window.crypto.subtle.exportKey('pkcs8', rsaKeyPair.privateKey);

    document.getElementById('rsa-public').value  = derToPem(pubDer,  'PUBLIC KEY');
    document.getElementById('rsa-private').value = derToPem(privDer, 'PRIVATE KEY');

    const status = document.getElementById('rsa-status');
    status.textContent = '✓ 2048-bit key pair ready';
    status.classList.add('ok');
  } catch (e) {
    showError('Key generation failed: ' + e.message);
  }
}

// ── Main Run ─────────────────────────────────────────────────
async function run() {
  hideError();
  hideOutput();

  const input = document.getElementById('input-text').value.trim();
  if (!input) { showError('Please enter some text first.'); return; }

  try {
    let result;
    if      (currentAlgo === 'AES')  result = await runAES(input);
    else if (currentAlgo === 'DES')  result = runDES(input);
    else if (currentAlgo === '3DES') result = run3DES(input);
    else if (currentAlgo === 'RSA')  result = await runRSA(input);

    document.getElementById('output-text').value = result.output;
    if (result.meta) {
      const m = document.getElementById('meta-section');
      m.innerHTML = result.meta;
      m.classList.remove('hidden');
    }
    document.getElementById('output-section').classList.remove('hidden');
  } catch (e) {
    showError(e.message);
  }
}

// ── AES (Web Crypto API — AES-CBC) ───────────────────────────
async function runAES(input) {
  const keyStr  = document.getElementById('sym-key')?.value;
  if (!keyStr)  throw new Error('A secret key is required for AES.');

  const bits    = parseInt(document.getElementById('aes-bits').value, 10);
  const ivInput = document.getElementById('iv-input')?.value.trim();

  // Derive a fixed-length key from the passphrase via SHA-256/384/512
  const hashName  = bits === 128 ? 'SHA-256' : bits === 192 ? 'SHA-384' : 'SHA-512';
  const keyBytes  = await sha(keyStr, hashName, bits / 8);
  const cryptoKey = await window.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false,
    currentMode === 'encrypt' ? ['encrypt'] : ['decrypt']);

  if (currentMode === 'encrypt') {
    let iv;
    if (ivInput) {
      if (ivInput.length !== 32) throw new Error('IV must be exactly 32 hex characters (16 bytes).');
      iv = hexToBytes(ivInput);
    } else {
      iv = window.crypto.getRandomValues(new Uint8Array(16));
    }

    const enc     = new TextEncoder();
    const cipher  = await window.crypto.subtle.encrypt({ name: 'AES-CBC', iv }, cryptoKey, enc.encode(input));
    const ivHex   = bytesToHex(iv);
    const ctHex   = bytesToHex(new Uint8Array(cipher));

    return {
      output: ivHex + ':' + ctHex,
      meta: `<strong>Format:</strong> iv:ciphertext (hex)<br>
             <strong>IV (hex):</strong> ${ivHex}<br>
             <strong>Key size:</strong> ${bits}-bit`
    };
  } else {
    // Decrypt
    const parts = input.split(':');
    if (parts.length < 2) throw new Error('Expected format: iv:ciphertext (separated by colon).');
    const ivHex = parts[0];
    const ctHex = parts.slice(1).join(':');
    if (ivHex.length !== 32) throw new Error('IV portion must be 32 hex characters (16 bytes).');

    const iv     = hexToBytes(ivHex);
    const ct     = hexToBytes(ctHex);
    const plain  = await window.crypto.subtle.decrypt({ name: 'AES-CBC', iv }, cryptoKey, ct);
    return { output: new TextDecoder().decode(plain) };
  }
}

// ── DES (CryptoJS) ───────────────────────────────────────────
function runDES(input) {
  if (typeof CryptoJS === 'undefined') throw new Error('CryptoJS failed to load. Check your internet connection or that crypto-js.min.js is present.');
  const key = document.getElementById('sym-key')?.value;
  if (!key) throw new Error('A secret key is required for DES.');

  if (currentMode === 'encrypt') {
    const ct = CryptoJS.DES.encrypt(input, key).toString();
    return { output: ct, meta: '<strong>Format:</strong> CryptoJS OpenSSL-style base64' };
  } else {
    const bytes = CryptoJS.DES.decrypt(input, key);
    const plain = bytes.toString(CryptoJS.enc.Utf8);
    if (!plain) throw new Error('Decryption failed — wrong key or malformed ciphertext.');
    return { output: plain };
  }
}

// ── 3DES (CryptoJS) ──────────────────────────────────────────
function run3DES(input) {
  if (typeof CryptoJS === 'undefined') throw new Error('CryptoJS failed to load. Check your internet connection or that crypto-js.min.js is present.');
  const key = document.getElementById('sym-key')?.value;
  if (!key) throw new Error('A secret key is required for 3DES.');

  if (currentMode === 'encrypt') {
    const ct = CryptoJS.TripleDES.encrypt(input, key).toString();
    return { output: ct, meta: '<strong>Format:</strong> CryptoJS OpenSSL-style base64' };
  } else {
    const bytes = CryptoJS.TripleDES.decrypt(input, key);
    const plain = bytes.toString(CryptoJS.enc.Utf8);
    if (!plain) throw new Error('Decryption failed — wrong key or malformed ciphertext.');
    return { output: plain };
  }
}

// ── RSA-OAEP (Web Crypto API) ─────────────────────────────────
async function runRSA(input) {
  const pubPem  = document.getElementById('rsa-public').value.trim();
  const privPem = document.getElementById('rsa-private').value.trim();

  if (currentMode === 'encrypt') {
    if (!pubPem) throw new Error('A public key is required to encrypt. Generate or paste one.');
    const pubKey = await importRSAKey(pubPem, 'PUBLIC KEY', 'encrypt');
    const enc    = new TextEncoder().encode(input);
    // RSA-OAEP with 2048-bit key can encrypt at most 190 bytes
    if (enc.length > 190) throw new Error('RSA can encrypt at most ~190 bytes. Use AES for longer text, or encrypt an AES key with RSA.');
    const cipher = await window.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, enc);
    return {
      output: btoa(String.fromCharCode(...new Uint8Array(cipher))),
      meta: '<strong>Format:</strong> base64-encoded RSA-OAEP ciphertext'
    };
  } else {
    if (!privPem) throw new Error('A private key is required to decrypt. Generate or paste one.');
    const privKey = await importRSAKey(privPem, 'PRIVATE KEY', 'decrypt');
    const ctBytes = Uint8Array.from(atob(input), c => c.charCodeAt(0));
    const plain   = await window.crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privKey, ctBytes);
    return { output: new TextDecoder().decode(plain) };
  }
}

// ── RSA PEM helpers ───────────────────────────────────────────
async function importRSAKey(pem, type, usage) {
  const der = pemToDer(pem, type);
  const fmt = type === 'PUBLIC KEY' ? 'spki' : 'pkcs8';
  return window.crypto.subtle.importKey(
    fmt, der,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    [usage]
  );
}

function pemToDer(pem, type) {
  const header = `-----BEGIN ${type}-----`;
  const footer = `-----END ${type}-----`;
  const b64 = pem.replace(header, '').replace(footer, '').replace(/\s/g, '');
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function derToPem(der, type) {
  const b64 = btoa(String.fromCharCode(...new Uint8Array(der)));
  const lines = b64.match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${type}-----\n${lines}\n-----END ${type}-----`;
}

// ── Crypto Utilities ──────────────────────────────────────────
async function sha(str, algorithm, outputBytes) {
  const enc  = new TextEncoder().encode(str);
  const hash = await window.crypto.subtle.digest(algorithm, enc);
  // For 192-bit we take first 24 bytes of a SHA-384 digest
  return new Uint8Array(hash).slice(0, outputBytes);
}

function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error('Hex string has an odd length.');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ── UI Helpers ────────────────────────────────────────────────
function copyOutput() {
  const val = document.getElementById('output-text').value;
  if (!val) return;
  navigator.clipboard.writeText(val).then(() => {
    const btn = document.querySelector('.output-header .btn-ghost');
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1800);
  });
}

function hideOutput() {
  document.getElementById('output-section').classList.add('hidden');
  document.getElementById('output-text').value = '';
  document.getElementById('meta-section').classList.add('hidden');
  document.getElementById('meta-section').innerHTML = '';
}

function showError(msg) {
  const el = document.getElementById('error-box');
  el.textContent = msg;
  el.classList.remove('hidden');
}

function hideError() {
  document.getElementById('error-box').classList.add('hidden');
}
