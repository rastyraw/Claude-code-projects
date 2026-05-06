'use strict';

const CHARS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}|;:,.<>?',
  ambiguous: /[0O1lI]/g,
};

// ── DOM refs ──
const passwordOutput  = document.getElementById('password-output');
const copyBtn         = document.getElementById('copy-btn');
const copyIcon        = document.getElementById('copy-icon');
const checkIcon       = document.getElementById('check-icon');
const strengthFill    = document.getElementById('strength-fill');
const strengthText    = document.getElementById('strength-text');
const entropyValue    = document.getElementById('entropy-value');
const poolSizeEl      = document.getElementById('pool-size');
const lengthSlider    = document.getElementById('length-slider');
const lengthValue     = document.getElementById('length-value');
const optUpper        = document.getElementById('opt-upper');
const optLower        = document.getElementById('opt-lower');
const optDigits       = document.getElementById('opt-digits');
const optSymbols      = document.getElementById('opt-symbols');
const optNoAmbiguous  = document.getElementById('opt-no-ambiguous');
const generateBtn     = document.getElementById('generate-btn');
const batchBtn        = document.getElementById('batch-btn');
const batchCount      = document.getElementById('batch-count');
const batchOutput     = document.getElementById('batch-output');
const toast           = document.getElementById('toast');

let toastTimer = null;
let copyResetTimer = null;

// ── Core generation ──

function buildPool() {
  let pool = '';
  if (optUpper.checked)   pool += CHARS.upper;
  if (optLower.checked)   pool += CHARS.lower;
  if (optDigits.checked)  pool += CHARS.digits;
  if (optSymbols.checked) pool += CHARS.symbols;
  if (optNoAmbiguous.checked) pool = pool.replace(CHARS.ambiguous, '');
  return pool;
}

function secureRandom(max) {
  // Rejection sampling for unbiased results
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % max;
}

function generatePassword(length, pool) {
  if (!pool || length < 1) return '';

  // Guarantee at least one char from each enabled category
  const required = [];
  if (optUpper.checked) {
    const src = optNoAmbiguous.checked ? CHARS.upper.replace(CHARS.ambiguous, '') : CHARS.upper;
    if (src) required.push(src[secureRandom(src.length)]);
  }
  if (optLower.checked) {
    const src = optNoAmbiguous.checked ? CHARS.lower.replace(CHARS.ambiguous, '') : CHARS.lower;
    if (src) required.push(src[secureRandom(src.length)]);
  }
  if (optDigits.checked) {
    const src = optNoAmbiguous.checked ? CHARS.digits.replace(CHARS.ambiguous, '') : CHARS.digits;
    if (src) required.push(src[secureRandom(src.length)]);
  }
  if (optSymbols.checked) required.push(CHARS.symbols[secureRandom(CHARS.symbols.length)]);

  const pw = required.slice(0, length);
  while (pw.length < length) pw.push(pool[secureRandom(pool.length)]);

  // Fisher-Yates shuffle
  for (let i = pw.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [pw[i], pw[j]] = [pw[j], pw[i]];
  }

  return pw.join('');
}

// ── Strength + entropy ──

function calcEntropy(length, poolSize) {
  if (!poolSize || !length) return 0;
  return Math.log2(Math.pow(poolSize, length));
}

function strengthLevel(entropy) {
  if (entropy < 28) return { level: 1, label: 'Weak' };
  if (entropy < 60) return { level: 2, label: 'Fair' };
  if (entropy < 80) return { level: 3, label: 'Strong' };
  return { level: 4, label: 'Very Strong' };
}

function updateStrengthUI(entropy, poolSize) {
  const { level, label } = strengthLevel(entropy);
  strengthFill.dataset.level = poolSize ? level : '';
  strengthText.dataset.level = poolSize ? level : '';
  strengthFill.style.width   = poolSize ? `${level * 25}%` : '0%';
  strengthText.textContent   = poolSize ? label : '—';
  entropyValue.textContent   = poolSize ? `${entropy.toFixed(1)} bits` : '—';
  poolSizeEl.textContent     = poolSize ? poolSize : '—';
}

// ── UI helpers ──

function showToast(msg) {
  toast.textContent = msg;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 2200);
}

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function animateCopyBtn(success) {
  if (!success) { showToast('Copy failed — check browser permissions'); return; }
  copyIcon.style.display = 'none';
  checkIcon.style.display = '';
  clearTimeout(copyResetTimer);
  copyResetTimer = setTimeout(() => {
    copyIcon.style.display = '';
    checkIcon.style.display = 'none';
  }, 2000);
  showToast('Password copied!');
}

function setPlaceholder(el, on) {
  on ? el.classList.add('placeholder') : el.classList.remove('placeholder');
}

// ── Main flow ──

let currentPassword = '';

function generate() {
  const pool = buildPool();
  if (!pool) {
    passwordOutput.textContent = 'Select at least one character type';
    setPlaceholder(passwordOutput, true);
    updateStrengthUI(0, 0);
    currentPassword = '';
    return;
  }

  const length = parseInt(lengthSlider.value, 10);
  currentPassword = generatePassword(length, pool);
  passwordOutput.textContent = currentPassword;
  setPlaceholder(passwordOutput, false);

  const entropy = calcEntropy(length, pool.length);
  updateStrengthUI(entropy, pool.length);
}

function generateBatch() {
  const pool = buildPool();
  if (!pool) { showToast('Select at least one character type'); return; }

  const count = Math.min(Math.max(parseInt(batchCount.value, 10) || 5, 1), 20);
  const length = parseInt(lengthSlider.value, 10);

  batchOutput.innerHTML = '';
  for (let i = 0; i < count; i++) {
    const pw = generatePassword(length, pool);

    const item = document.createElement('div');
    item.className = 'batch-item';

    const span = document.createElement('span');
    span.className = 'batch-pw';
    span.textContent = pw;
    span.title = pw;

    const btn = document.createElement('button');
    btn.className = 'batch-copy-btn';
    btn.setAttribute('aria-label', 'Copy password');
    btn.innerHTML = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>`;
    btn.addEventListener('click', async () => {
      const ok = await copyToClipboard(pw);
      if (ok) showToast('Copied!');
    });

    item.append(span, btn);
    batchOutput.appendChild(item);
  }
}

// ── Event listeners ──

generateBtn.addEventListener('click', generate);

copyBtn.addEventListener('click', async () => {
  if (!currentPassword) return;
  const ok = await copyToClipboard(currentPassword);
  animateCopyBtn(ok);
});

lengthSlider.addEventListener('input', () => {
  lengthValue.textContent = lengthSlider.value;
  if (currentPassword) generate();
});

[optUpper, optLower, optDigits, optSymbols, optNoAmbiguous].forEach(el => {
  el.addEventListener('change', () => { if (currentPassword) generate(); });
});

batchBtn.addEventListener('click', generateBatch);

// Keyboard shortcut: Space / Enter on body triggers generate
document.addEventListener('keydown', e => {
  if ((e.key === 'g' || e.key === 'G') && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const tag = document.activeElement.tagName;
    if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'BUTTON') {
      e.preventDefault();
      generate();
    }
  }
});

// ── Init ──
generate();
