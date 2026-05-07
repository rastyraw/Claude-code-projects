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
const saveBtn         = document.getElementById('save-btn');
const batchBtn        = document.getElementById('batch-btn');
const batchCount      = document.getElementById('batch-count');
const batchOutput     = document.getElementById('batch-output');
const savedOutput     = document.getElementById('saved-output');
const savedCount      = document.getElementById('saved-count');
const clearAllBtn     = document.getElementById('clear-all-btn');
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

// ── Saved passwords (localStorage) ──

const STORAGE_KEY = 'pwgen_saved';

function loadSaved() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY)) || []; }
  catch { return []; }
}

function persistSaved(list) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
}

function renderSaved() {
  const list = loadSaved();
  savedCount.textContent = list.length;
  clearAllBtn.style.display = list.length ? '' : 'none';
  savedOutput.innerHTML = '';

  if (!list.length) {
    const empty = document.createElement('p');
    empty.className = 'saved-empty';
    empty.textContent = 'No saved passwords yet.';
    savedOutput.appendChild(empty);
    return;
  }

  list.forEach(({ id, password, label, savedAt }) => {
    const item = document.createElement('div');
    item.className = 'saved-item';
    item.dataset.id = id;

    const meta = document.createElement('div');
    meta.className = 'saved-meta';

    const labelEl = document.createElement('span');
    labelEl.className = 'saved-label';
    labelEl.textContent = label || 'Untitled';
    labelEl.title = 'Click to rename';
    labelEl.setAttribute('role', 'button');
    labelEl.setAttribute('tabindex', '0');
    labelEl.addEventListener('click', () => startRename(id, labelEl));
    labelEl.addEventListener('keydown', e => { if (e.key === 'Enter') startRename(id, labelEl); });

    const dateEl = document.createElement('span');
    dateEl.className = 'saved-date';
    dateEl.textContent = new Date(savedAt).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' });

    meta.append(labelEl, dateEl);

    const pwEl = document.createElement('span');
    pwEl.className = 'saved-pw';
    pwEl.textContent = password;

    const actions = document.createElement('div');
    actions.className = 'saved-actions';

    const copyBtn2 = document.createElement('button');
    copyBtn2.className = 'icon-btn-sm';
    copyBtn2.title = 'Copy';
    copyBtn2.setAttribute('aria-label', 'Copy saved password');
    copyBtn2.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>`;
    copyBtn2.addEventListener('click', async () => {
      const ok = await copyToClipboard(password);
      if (ok) showToast('Copied!');
    });

    const delBtn = document.createElement('button');
    delBtn.className = 'icon-btn-sm danger';
    delBtn.title = 'Delete';
    delBtn.setAttribute('aria-label', 'Delete saved password');
    delBtn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4h6v2"/></svg>`;
    delBtn.addEventListener('click', () => {
      item.classList.add('removing');
      item.addEventListener('animationend', () => {
        const updated = loadSaved().filter(e => e.id !== id);
        persistSaved(updated);
        renderSaved();
      }, { once: true });
    });

    actions.append(copyBtn2, delBtn);
    item.append(meta, pwEl, actions);
    savedOutput.appendChild(item);
  });
}

function startRename(id, labelEl) {
  const input = document.createElement('input');
  input.className = 'rename-input';
  input.value = labelEl.textContent === 'Untitled' ? '' : labelEl.textContent;
  input.placeholder = 'Enter label…';
  input.maxLength = 40;
  labelEl.replaceWith(input);
  input.focus();

  function commit() {
    const list = loadSaved();
    const entry = list.find(e => e.id === id);
    if (entry) { entry.label = input.value.trim() || ''; persistSaved(list); }
    renderSaved();
  }

  input.addEventListener('blur', commit);
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
    if (e.key === 'Escape') { input.removeEventListener('blur', commit); renderSaved(); }
  });
}

function saveCurrentPassword() {
  if (!currentPassword) return;
  const list = loadSaved();
  list.unshift({ id: Date.now().toString(36) + Math.random().toString(36).slice(2), password: currentPassword, label: '', savedAt: Date.now() });
  persistSaved(list);
  renderSaved();
  showToast('Password saved!');
  saveBtn.classList.add('saved-flash');
  saveBtn.addEventListener('animationend', () => saveBtn.classList.remove('saved-flash'), { once: true });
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

saveBtn.addEventListener('click', saveCurrentPassword);
batchBtn.addEventListener('click', generateBatch);
clearAllBtn.addEventListener('click', () => {
  if (!loadSaved().length) return;
  persistSaved([]);
  renderSaved();
  showToast('All saved passwords cleared');
});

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
renderSaved();
