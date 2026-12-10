/* ========== Helpers ========== */
const A = 65, a = 97;
const $ = id => document.getElementById(id);
const isLetter = ch => /[A-Za-z]/.test(ch);

// Shift one letter by n (keeps case, leaves non-letters unchanged)
function shiftChar(ch, n) {
  const c = ch.charCodeAt(0);
  if (c >= 65 && c <= 90)  return String.fromCharCode((c - A + n + 26) % 26 + A);
  if (c >= 97 && c <= 122) return String.fromCharCode((c - a + n + 26) % 26 + a);
  return ch;
}

/* ========== Key validation ========== */
// Returns {ok, key, error}
function validateKey(algo, raw) {
  const k = raw.trim();
  if (k === '') return { ok: false, error: 'Key is empty. Enter an encryption key.' };

  if (algo === 'caesar') {
    if (!/^\d+$/.test(k))
      return { ok: false, error: 'Invalid Caesar key. Use a whole number from 1 to 25.' };
    const n = parseInt(k, 10);
    if (n < 1 || n > 25)
      return { ok: false, error: 'Invalid Caesar key. The number must be between 1 and 25.' };
    return { ok: true, key: n };
  }

  // Vigenère
  if (!/^[A-Za-z]+$/.test(k))
    return { ok: false, error: 'Invalid Vigenère key. Use English letters only (no spaces, digits or symbols).' };
  return { ok: true, key: k.toUpperCase() };
}

/* ========== Algorithms (dir = 1 encrypt, -1 decrypt) ========== */
function caesar(text, key, dir) {
  return [...text].map(ch => shiftChar(ch, dir * key)).join('');
}

function vigenere(text, key, dir) {
  let i = 0; // key position moves only on letters
  return [...text].map(ch => {
    if (!isLetter(ch)) return ch;
    const shift = key.charCodeAt(i++ % key.length) - A;
    return shiftChar(ch, dir * shift);
  }).join('');
}

// Checks input + key, then runs the chosen algorithm
function run(algo, text, rawKey, dir) {
  if (text === '') {
    return { error: dir === 1
      ? 'Plaintext is empty. Enter the text to encrypt.'
      : 'Ciphertext is empty. Encrypt a message first or paste ciphertext.' };
  }
  const v = validateKey(algo, rawKey);
  if (!v.ok) return { error: v.error };
  return { out: (algo === 'caesar' ? caesar : vigenere)(text, v.key, dir) };
}

/* ========== User interface ========== */
const hints = {
  caesar: 'Key: a whole number from 1 to 25.',
  vigenere: 'Key: a word made of English letters only, for example LEMON.'
};

function say(text, kind) {
  const m = $('msg');
  m.textContent = text;
  m.className = kind;
}

function setHint() { $('keyHint').textContent = hints[$('algo').value]; }

$('algo').addEventListener('change', () => { setHint(); say('', ''); });
setHint();

$('btnEnc').onclick = () => {
  const r = run($('algo').value, $('plain').value, $('key').value, 1);
  if (r.error) { say(r.error, 'err'); return; }
  $('cipher').value = r.out;
  $('dec').value = '';
  say('Encrypted successfully.', 'ok');
};

$('btnDec').onclick = () => {
  const r = run($('algo').value, $('cipher').value, $('key').value, -1);
  if (r.error) { say(r.error, 'err'); return; }
  $('dec').value = r.out;
  say('Decrypted successfully.', 'ok');
};

$('btnClear').onclick = () => {
  ['key', 'plain', 'cipher', 'dec'].forEach(id => $(id).value = '');
  say('', '');
  $('plain').focus();
};

/* ========== Test cases (5 per algorithm) ========== */
const tests = [
  { algo: 'caesar', name: 'Normal text', text: 'Hello World', key: '3', expect: 'Khoor Zruog' },
  { algo: 'caesar', name: 'Different key (13)', text: 'Hello World', key: '13', expect: 'Uryyb Jbeyq' },
  { algo: 'caesar', name: 'Digits and symbols stay unchanged', text: 'Test 123, OK!', key: '25' },
  { algo: 'caesar', name: 'Empty input', text: '', key: '5', error: true },
  { algo: 'caesar', name: 'Invalid keys (0, 26, abc)', text: 'Hello', keys: ['0', '26', 'abc'], error: true },

  { algo: 'vigenere', name: 'Normal text', text: 'ATTACKATDAWN', key: 'LEMON', expect: 'LXFOPVEFRNHR' },
  { algo: 'vigenere', name: 'Mixed case and punctuation', text: 'Hello, World!', key: 'KEY', expect: 'Rijvs, Uyvjn!' },
  { algo: 'vigenere', name: 'Different key', text: 'Hello, World!', key: 'SECURITY' },
  { algo: 'vigenere', name: 'Empty input', text: '', key: 'LEMON', error: true },
  { algo: 'vigenere', name: 'Invalid keys (empty, key123)', text: 'Hello', keys: ['', 'key123'], error: true }
];

const names = { caesar: 'Caesar', vigenere: 'Vigenère' };
const esc = s => String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

function runTests() {
  $('tbody').innerHTML = tests.map((t, i) => {
    let pass, result;
    const input = t.keys
      ? `"${t.text}" / keys: ${t.keys.map(k => '"' + k + '"').join(', ')}`
      : `"${t.text}" / ${t.key}`;

    if (t.error) {
      const rs = (t.keys || [t.key]).map(k => run(t.algo, t.text, k, 1));
      pass = rs.every(r => r.error);
      result = pass ? 'Rejected: ' + rs[0].error : 'Not rejected';
    } else {
      const e = run(t.algo, t.text, t.key, 1);
      const d = run(t.algo, e.out, t.key, -1);
      pass = d.out === t.text && (t.expect === undefined || e.out === t.expect);
      result = `Ciphertext: "${e.out}" → Decrypted: "${d.out}"`;
    }

    return `<tr><td>${i + 1}</td><td>${names[t.algo]}</td><td>${t.name}</td>
      <td class="m">${esc(input)}</td><td class="m">${esc(result)}</td>
      <td class="${pass ? 'pass' : 'fail'}">${pass ? 'Pass' : 'Fail'}</td></tr>`;
  }).join('');
}

$('btnTests').onclick = runTests;
runTests();