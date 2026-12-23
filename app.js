/* ═══════════════════════════════════════════════════════════
   Encryption Systems — app.js
   AES-256-GCM  (Web Crypto, PBKDF2 key derivation)
   DES          (CryptoJS, raw key bytes enforced)
   3DES         (CryptoJS, raw key bytes enforced)
   RSA-OAEP     (Web Crypto, 2048-bit)
   ═══════════════════════════════════════════════════════════ */

'use strict';

// ── State ────────────────────────────────────────────────────
let currentMode = 'encrypt';   // 'encrypt' | 'decrypt'
let currentAlgo = 'AES';       // 'AES' | 'DES' | '3DES' | 'RSA'
let rsaKeyPair  = null;

// Magic prefix embedded in DES/3DES plaintext so decryption can detect a wrong key.
// Must be pure ASCII and long enough to be statistically reliable.
const DES_MAGIC = 'ENCSYS::';

// PBKDF2 iteration count for AES key derivation.
const PBKDF2_ITERATIONS = 100_000;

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
  const sec    = document.getElementById('key-section');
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
          <label>Passphrase</label>
          <input type="password" id="sym-key" placeholder="Enter a passphrase…" autocomplete="off" />
        </div>
        <div class="field-group">
          <label>AES Key Size</label>
          <select id="aes-bits" onchange="updateAESLabel(this.value)">
            <option value="256" selected>256-bit</option>
            <option value="192">192-bit</option>
            <option value="128">128-bit</option>
          </select>
        </div>
      </div>
      <p class="field-hint">Key is derived via PBKDF2 (100 000 iterations, SHA-256) with a random salt. The salt is stored in the ciphertext.</p>`;
    updateAESLabel('256'); // sync label to default

  } else if (currentAlgo === 'DES') {
    sec.innerHTML = `
      <label class="card-label">Key</label>
      <div class="field-group">
        <label>Secret Key <span class="field-note">— exactly 8 characters (64-bit)</span></label>
        <input type="password" id="sym-key" placeholder="Enter exactly 8 characters…"
               maxlength="8" autocomplete="off" />
      </div>
      <p class="field-hint">DES uses a fixed 64-bit key. The value you enter is used byte-for-byte — no hashing.</p>`;

  } else {
    // 3DES
    sec.innerHTML = `
      <label class="card-label">Key</label>
      <div class="field-group">
        <label>Secret Key <span class="field-note">— exactly 24 characters (192-bit)</span></label>
        <input type="password" id="sym-key" placeholder="Enter exactly 24 characters…"
               maxlength="24" autocomplete="off" />
      </div>
      <p class="field-hint">3DES uses a fixed 192-bit key. The value you enter is used byte-for-byte — no hashing.</p>`;
  }
}

// ── AES button label ─────────────────────────────────────────
function updateAESLabel(bits) {
  const btn = document.getElementById('aes-algo-btn');
  if (btn) btn.textContent = `AES-${bits}`;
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

  const input = document.getElementById('input-text').value;
  if (!input.trim()) { showError('Please enter some text first.'); return; }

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

// ── AES-GCM (Web Crypto API + PBKDF2) ────────────────────────
// Output format (all hex, colon-separated): salt:iv:ciphertext+authtag
// GCM appends a 16-byte authentication tag to the ciphertext automatically.
// Any modification to the ciphertext, IV, or key causes decryption to throw.
async function runAES(input) {
  const passphrase = document.getElementById('sym-key')?.value;
  if (!passphrase) throw new Error('A passphrase is required for AES.');

  const bits = parseInt(document.getElementById('aes-bits').value, 10);

  if (currentMode === 'encrypt') {
    const salt      = window.crypto.getRandomValues(new Uint8Array(16));
    const iv        = window.crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV for GCM
    const cryptoKey = await deriveAESKey(passphrase, salt, bits);

    const enc    = new TextEncoder().encode(input);
    const cipher = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, enc);

    const saltHex = bytesToHex(salt);
    const ivHex   = bytesToHex(iv);
    const ctHex   = bytesToHex(new Uint8Array(cipher)); // includes GCM auth tag

    return {
      output: `${saltHex}:${ivHex}:${ctHex}`,
      meta: `<strong>Mode:</strong> AES-GCM (authenticated)<br>
             <strong>Key derivation:</strong> PBKDF2, ${PBKDF2_ITERATIONS.toLocaleString()} iterations, SHA-256<br>
             <strong>Salt (hex):</strong> ${saltHex}<br>
             <strong>IV (hex):</strong> ${ivHex}<br>
             <strong>Key size:</strong> ${bits}-bit`
    };

  } else {
    // Decrypt — parse salt:iv:ciphertext
    const parts = input.split(':');
    if (parts.length !== 3) throw new Error('Expected format: salt:iv:ciphertext (three colon-separated hex segments).');

    const [saltHex, ivHex, ctHex] = parts;
    if (saltHex.length !== 32) throw new Error('Salt segment must be 32 hex characters (16 bytes).');
    if (ivHex.length   !== 24) throw new Error('IV segment must be 24 hex characters (12 bytes).');
    if (!isValidHex(saltHex) || !isValidHex(ivHex) || !isValidHex(ctHex))
      throw new Error('Ciphertext contains invalid hex characters.');

    const salt      = hexToBytes(saltHex);
    const iv        = hexToBytes(ivHex);
    const ct        = hexToBytes(ctHex);
    const cryptoKey = await deriveAESKey(passphrase, salt, bits);

    let plain;
    try {
      plain = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, ct);
    } catch {
      // GCM auth failure — wrong key or tampered ciphertext
      throw new Error('Decryption failed — wrong passphrase or the ciphertext has been tampered with.');
    }

    return { output: new TextDecoder().decode(plain) };
  }
}

// Derive an AES CryptoKey from a passphrase + salt using PBKDF2.
async function deriveAESKey(passphrase, salt, bits) {
  const enc      = new TextEncoder().encode(passphrase);
  const baseKey  = await window.crypto.subtle.importKey('raw', enc, 'PBKDF2', false, ['deriveKey']);
  return window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: bits },
    false,
    currentMode === 'encrypt' ? ['encrypt'] : ['decrypt']
  );
}

// ── DES (CryptoJS — raw key bytes) ───────────────────────────
// CryptoJS accepts a WordArray as the key, bypassing its passphrase-based
// key derivation (OpenSSL EVP_BytesToKey / MD5). This enforces the real
// 64-bit key length and makes the key material predictable.
function runDES(input) {
  if (typeof CryptoJS === 'undefined')
    throw new Error('CryptoJS failed to load — make sure crypto-js.min.js is present.');

  const keyStr = document.getElementById('sym-key')?.value ?? '';
  if (keyStr.length === 0) throw new Error('A key is required for DES.');
  if (keyStr.length !== 8) throw new Error(`DES requires exactly 8 characters. You entered ${keyStr.length}.`);

  const keyWA = CryptoJS.enc.Latin1.parse(keyStr); // raw bytes, no hashing

  if (currentMode === 'encrypt') {
    const ivWA  = generateCryptoJSIV(8);
    const ivHex = wordArrayToHex(ivWA);
    const ct    = CryptoJS.DES.encrypt(DES_MAGIC + input, keyWA, { iv: ivWA }).toString();
    return {
      output: ivHex + ':' + ct,
      meta: '<strong>Format:</strong> ivHex:base64ciphertext<br>' +
            '<strong>Key:</strong> raw 64-bit (no hashing)'
    };
  } else {
    const colonIdx = input.indexOf(':');
    if (colonIdx === -1) throw new Error('Expected format: ivHex:ciphertext — colon separator not found.');
    const ivHex = input.slice(0, colonIdx);
    const ct    = input.slice(colonIdx + 1);
    if (ivHex.length !== 16 || !isValidHex(ivHex))
      throw new Error('IV must be 16 hex characters (8 bytes).');
    const ivWA  = CryptoJS.enc.Hex.parse(ivHex);
    const bytes = CryptoJS.DES.decrypt(ct, keyWA, { iv: ivWA });
    return verifyAndDecode(bytes, 'DES');
  }
}

// ── 3DES (CryptoJS — raw key bytes) ──────────────────────────
function run3DES(input) {
  if (typeof CryptoJS === 'undefined')
    throw new Error('CryptoJS failed to load — make sure crypto-js.min.js is present.');

  const keyStr = document.getElementById('sym-key')?.value ?? '';
  if (keyStr.length === 0) throw new Error('A key is required for 3DES.');
  if (keyStr.length !== 24) throw new Error(`3DES requires exactly 24 characters. You entered ${keyStr.length}.`);

  const keyWA = CryptoJS.enc.Latin1.parse(keyStr); // raw bytes, no hashing

  if (currentMode === 'encrypt') {
    const ivWA  = generateCryptoJSIV(8);
    const ivHex = wordArrayToHex(ivWA);
    const ct    = CryptoJS.TripleDES.encrypt(DES_MAGIC + input, keyWA, { iv: ivWA }).toString();
    return {
      output: ivHex + ':' + ct,
      meta: '<strong>Format:</strong> ivHex:base64ciphertext<br>' +
            '<strong>Key:</strong> raw 192-bit (no hashing)'
    };
  } else {
    const colonIdx = input.indexOf(':');
    if (colonIdx === -1) throw new Error('Expected format: ivHex:ciphertext — colon separator not found.');
    const ivHex = input.slice(0, colonIdx);
    const ct    = input.slice(colonIdx + 1);
    if (ivHex.length !== 16 || !isValidHex(ivHex))
      throw new Error('IV must be 16 hex characters (8 bytes).');
    const ivWA  = CryptoJS.enc.Hex.parse(ivHex);
    const bytes = CryptoJS.TripleDES.decrypt(ct, keyWA, { iv: ivWA });
    return verifyAndDecode(bytes, '3DES');
  }
}

// Generate a random 8-byte IV as a CryptoJS WordArray.
function generateCryptoJSIV(byteLen) {
  const raw = window.crypto.getRandomValues(new Uint8Array(byteLen));
  return CryptoJS.lib.WordArray.create(raw);
}

// Convert a CryptoJS WordArray to a lowercase hex string.
function wordArrayToHex(wa) {
  return wa.toString(CryptoJS.enc.Hex);
}

// Decode a CryptoJS decryption result and verify the magic prefix.
// A wrong key typically corrupts the output, destroying the prefix.
function verifyAndDecode(wordArray, algo) {
  let plain;
  try {
    plain = wordArray.toString(CryptoJS.enc.Utf8);
  } catch {
    plain = '';
  }

  if (!plain || !plain.startsWith(DES_MAGIC)) {
    throw new Error(
      `Decryption failed — wrong key or malformed ciphertext. ` +
      `(${algo} has no built-in authentication; this check catches most wrong-key cases ` +
      `but cannot guarantee correctness for every input.)`
    );
  }

  return { output: plain.slice(DES_MAGIC.length) };
}

// ── RSA-OAEP (Web Crypto API) ─────────────────────────────────
async function runRSA(input) {
  const pubPem  = document.getElementById('rsa-public').value.trim();
  const privPem = document.getElementById('rsa-private').value.trim();

  if (currentMode === 'encrypt') {
    if (!pubPem) throw new Error('A public key is required to encrypt. Generate or paste one.');
    const pubKey = await importRSAKey(pubPem, 'PUBLIC KEY', 'encrypt');
    const enc    = new TextEncoder().encode(input);
    if (enc.length > 190)
      throw new Error('RSA can encrypt at most ~190 bytes. For longer text, encrypt with AES and encrypt the AES key with RSA.');
    const cipher = await window.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, enc);
    return {
      output: btoa(String.fromCharCode(...new Uint8Array(cipher))),
      meta: '<strong>Format:</strong> base64-encoded RSA-OAEP ciphertext'
    };
  } else {
    if (!privPem) throw new Error('A private key is required to decrypt. Generate or paste one.');
    const privKey = await importRSAKey(privPem, 'PRIVATE KEY', 'decrypt');
    const ctBytes = Uint8Array.from(atob(input), c => c.charCodeAt(0));
    let plain;
    try {
      plain = await window.crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privKey, ctBytes);
    } catch {
      throw new Error('Decryption failed — wrong private key or malformed ciphertext.');
    }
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
  const b64    = pem.replace(header, '').replace(footer, '').replace(/\s/g, '');
  const bin    = atob(b64);
  const bytes  = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function derToPem(der, type) {
  const b64   = btoa(String.fromCharCode(...new Uint8Array(der)));
  const lines = b64.match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${type}-----\n${lines}\n-----END ${type}-----`;
}

// ── Utilities ─────────────────────────────────────────────────
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function isValidHex(str) {
  return /^[0-9a-fA-F]+$/.test(str) && str.length % 2 === 0;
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
