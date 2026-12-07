// VaultShield SPA — plain React.createElement (no JSX/Babel, CSP-friendly).
const { useState } = React;
const h = React.createElement;

const getCookie = (name) => {
  const m = document.cookie.match(new RegExp('(^|;)\\s*' + name + '\\s*=\\s*([^;]+)'));
  return m ? decodeURIComponent(m[2]) : '';
};
const csrfToken = () => getCookie('XSRF-TOKEN');

// Timed clipboard: copy then auto-clear after 30s (anti shoulder-surfing).
let clipboardClearTimer = null;
function copyToClipboard(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text);
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
  }
  if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
  clipboardClearTimer = setTimeout(() => {
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText('');
  }, 30000);
}

const inp = { display: 'block', width: '100%', marginBottom: 8, padding: 8, borderRadius: 6, border: '1px solid #ccc', boxSizing: 'border-box' };
const btn = { padding: '8px 14px', borderRadius: 6, border: 'none', background: '#1a73e8', color: '#fff', cursor: 'pointer' };
const btnOutline = { padding: '8px 14px', borderRadius: 6, border: '1px solid #1a73e8', background: '#fff', color: '#1a73e8', cursor: 'pointer' };
const btnSmall = { padding: '4px 9px', borderRadius: 6, border: 'none', background: '#eee', cursor: 'pointer' };

const App = () => {
  const [session, setSession] = useState(null);
  const [entries, setEntries] = useState([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [master, setMaster] = useState('');
  const [strength, setStrength] = useState(null);
  const [query, setQuery] = useState('');
  const [form, setForm] = useState({ title: '', username: '', url: '', notes: '', password: '', label: '' });
  const [showPassword, setShowPassword] = useState(false);
  const [revealed, setRevealed] = useState({});

  const api = async (method, path, body) => {
    const call = () => {
      const headers = { 'Content-Type': 'application/json' };
      if (session) headers['X-Session'] = session;
      if (method !== 'GET') headers['X-XSRF-TOKEN'] = csrfToken();
      return fetch('/api' + path, { method, credentials: 'same-origin', headers,
        body: body ? JSON.stringify(body) : undefined });
    };
    let res = await call();
    if (res.status === 403 && method !== 'GET') res = await call();
    if (!res.ok) throw new Error((await res.json().catch(() => ({ error: res.statusText }))).error || res.statusText);
    return res.json();
  };

  const flash = (msg) => { setNotice(msg); setTimeout(() => setNotice(''), 2500); };

  let strengthDebounce = null;
  const evaluateStrength = (pw) => {
    const label = pw !== undefined ? pw : master;
    if (!label) { setStrength(null); return; }
    if (strengthDebounce) clearTimeout(strengthDebounce);
    strengthDebounce = setTimeout(async () => {
      try { setStrength(await api('POST', '/strength', { password: label })); } catch (e) {}
    }, 400);
  };

  const createVault = async () => {
    try { const d = await api('POST', '/vault/create', { name: 'My Vault', masterPassword: master }); setSession(d.session); await refresh(); flash('Vault created & unlocked'); } catch (e) { setError(e.message); }
  };
  const unlock = async () => {
    try { const d = await api('POST', '/vault/unlock', { masterPassword: master }); setSession(d.session); await refresh(); flash('Unlocked'); } catch (e) { setError(e.message); }
  };
  const refresh = async () => { try { setEntries(await api('GET', '/entries')); } catch (e) {} };

  const add = async () => {
    if (!form.password) { setError('Password is required'); return; }
    try { await api('POST', '/entries', form); setForm({ title: '', username: '', url: '', notes: '', password: '', label: '' }); setShowPassword(false); await refresh(); flash('Entry saved'); } catch (e) { setError(e.message); }
  };
  const remove = async (id) => { try { await api('DELETE', '/entries/' + id); setRevealed({}); await refresh(); flash('Deleted'); } catch (e) { setError(e.message); } };
  const lock = async () => { try { await api('POST', '/session/lock'); } catch (e) {} setSession(null); setEntries([]); setRevealed({}); flash('Locked'); };

  const reveal = async (id) => {
    if (revealed[id]) { setRevealed(prev => { const n = { ...prev }; delete n[id]; return n; }); return; }
    try { const d = await api('GET', '/entries/' + id); setRevealed(prev => ({ ...prev, [id]: d })); } catch (e) { setError(e.message); }
  };
  const copyEntry = (id) => {
    const r = revealed[id]; if (!r) return;
    copyToClipboard(r.password); flash('Password copied — will clear in 30s');
  };
  const generateForForm = async () => {
    try { const d = await api('GET', '/generate?length=20'); setForm(f => ({ ...f, password: d.password })); setShowPassword(true); flash('Strong password generated'); } catch (e) { setError(e.message); }
  };
  const exportBackup = async () => {
    try {
      const res = await fetch('/api/export', { headers: { 'X-Session': session, 'X-XSRF-TOKEN': csrfToken() } });
      if (!res.ok) throw new Error('Export failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = 'vaultshield.backup.json'; a.click();
      URL.revokeObjectURL(url);
      flash('Encrypted backup downloaded');
    } catch (e) { setError(e.message); }
  };

  const filtered = entries.filter(e => (e.label || '').toLowerCase().includes(query.toLowerCase()));
  const strengthBar = strength ? Math.min(strength.score * 25, 100) : 0;
  const strengthColor = strength && strength.score >= 3 ? '#2e7d32' : strength && strength.score >= 2 ? '#f9a825' : '#c62828';

  // ---- rendering (no JSX) ----
  if (!session) {
    return h('div', { style: { maxWidth: 800, margin: '0 auto', padding: 24, fontFamily: 'system-ui,sans-serif' } },
      h('h1', null, '🔐 VaultShield'),
      notice && h('div', { style: { color: '#1b5e20', background: '#e8f5e9', padding: 8, borderRadius: 6, margin: '10px 0' } }, notice),
      error && h('div', { style: { color: '#b00020', background: '#ffe0e0', padding: 8, borderRadius: 6, margin: '10px 0' } }, error),
      h('div', { style: { background: '#fff', borderRadius: 10, boxShadow: '0 1px 4px rgba(0,0,0,.1)', padding: 24, marginTop: 16 } },
        h('h2', { style: { marginTop: 0 } }, 'Start'),
        h('label', null, 'Master password'),
        h('input', { type: 'password', placeholder: 'Master password', value: master, style: inp,
          onChange: e => { setMaster(e.target.value); evaluateStrength(e.target.value); } }),
        strength && h('div', { style: { marginBottom: 10 } },
          h('div', { style: { height: 8, background: '#eee', borderRadius: 4, overflow: 'hidden' } },
            h('div', { style: { height: '100%', width: strengthBar + '%', background: strengthColor, transition: 'width .2s' } })),
          h('small', { style: { color: strengthColor } },
            'Strength ' + strength.score + '/4 · ~' + strength.entropyBits.toFixed(1) + ' bits' +
            (strength.reasons.length ? ' · ' + strength.reasons.join(', ') : ''))),
        h('div', { style: { display: 'flex', gap: 8, marginTop: 10 } },
          h('button', { onClick: createVault, style: btn }, 'Create new vault'),
          h('button', { onClick: unlock, style: btnOutline }, 'Unlock existing'))),
    );
  }

  return h('div', { style: { maxWidth: 800, margin: '0 auto', padding: 24, fontFamily: 'system-ui,sans-serif' } },
    h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
      h('h1', { style: { margin: 0 } }, '🔐 VaultShield'),
      h('button', { onClick: exportBackup, style: btnOutline }, '⬇ Export backup')),
    notice && h('div', { style: { color: '#1b5e20', background: '#e8f5e9', padding: 8, borderRadius: 6, margin: '10px 0' } }, notice),
    error && h('div', { style: { color: '#b00020', background: '#ffe0e0', padding: 8, borderRadius: 6, margin: '10px 0' } }, error),
    h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', margin: '16px 0' } },
      h('h2', { style: { margin: 0 } }, 'Entries (' + filtered.length + ')'),
      h('button', { onClick: lock, style: btn }, '🔒 Lock')),
    h('input', { placeholder: 'Search entries…', value: query, style: inp,
      onChange: e => setQuery(e.target.value) }),
    h('div', { style: { background: '#fff', borderRadius: 10, boxShadow: '0 1px 4px rgba(0,0,0,.1)', padding: 20, marginBottom: 16 } },
      h('h3', { style: { marginTop: 0 } }, 'Add entry'),
      h('input', { placeholder: 'title', value: form.title, style: inp, onChange: e => setForm({ ...form, title: e.target.value }) }),
      h('input', { placeholder: 'username', value: form.username, style: inp, onChange: e => setForm({ ...form, username: e.target.value }) }),
      h('input', { placeholder: 'url', value: form.url, style: inp, onChange: e => setForm({ ...form, url: e.target.value }) }),
      h('div', { style: { display: 'flex', gap: 6, alignItems: 'center' } },
        h('input', { type: showPassword ? 'text' : 'password', placeholder: 'password', value: form.password,
          style: { ...inp, marginBottom: 0 },
          onChange: e => { setForm({ ...form, password: e.target.value }); evaluateStrength(e.target.value); } }),
        h('button', { onClick: generateForForm, style: btnSmall, title: 'Generate strong password' }, '🎲')),
      h('input', { placeholder: 'label (optional)', value: form.label, style: inp, onChange: e => setForm({ ...form, label: e.target.value }) }),
      h('button', { onClick: add, style: btn }, 'Save entry')),
    h('div', null,
      filtered.map(e =>
        h('div', { key: e.id, style: { background: '#fff', borderRadius: 8, boxShadow: '0 1px 3px rgba(0,0,0,.08)', padding: 12, marginBottom: 8 } },
          h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
            h('b', null, e.label),
            h('span', null,
              h('button', { onClick: () => reveal(e.id), style: btnSmall }, revealed[e.id] ? '🙈' : '🔍'),
              revealed[e.id] && h('button', { onClick: () => copyEntry(e.id), style: { ...btnSmall, marginLeft: 4 }, title: 'Copy password' }, '📋'),
              h('button', { onClick: () => remove(e.id), style: { ...btnSmall, marginLeft: 4 } }, '🗑'))),
          revealed[e.id] && h('div', { style: { marginTop: 8, fontFamily: 'monospace', fontSize: '13px', background: '#f5f7fa', padding: 8, borderRadius: 6 } },
            h('div', null, h('b', null, 'Username: '), revealed[e.id].username || '—'),
            h('div', null, h('b', null, 'Password: '), revealed[e.id].password),
            h('div', null, h('b', null, 'URL: '), revealed[e.id].url || '—'),
            revealed[e.id].notes && h('div', null, h('b', null, 'Notes: '), revealed[e.id].notes)))),
      filtered.length === 0 && h('p', { style: { color: '#888' } }, 'No entries' + (query ? ' match your search' : '') + '.')),
  );
};

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(h(App));
