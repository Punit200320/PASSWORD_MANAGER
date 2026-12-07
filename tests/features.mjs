const PORT = process.env.PORT || '8090';
const base = 'http://localhost:' + PORT + '/api';
let csrf = '';
async function api(method, path, body, session) {
  const call = () => fetch(base + path, {
    method, headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-XSRF-TOKEN': csrf, 'Cookie': 'XSRF-TOKEN=' + csrf } : {}),
      ...(session ? { 'X-Session': session } : {}),
    }, body: body ? JSON.stringify(body) : undefined, credentials: 'include',
  });
  let r = await call();
  if (r.status === 403 && method !== 'GET' && !csrf) {
    const m = (r.headers.get('set-cookie') || '').match(/XSRF-TOKEN=([^;]+)/);
    if (m) { csrf = decodeURIComponent(m[1]); r = await call(); }
  }
  return r;
}
(async () => {
  // generate
  let r = await api('GET', '/generate?length=20');
  const gen = await r.json();
  console.log('generate:', r.status, 'len=', gen.password.length, 'sample=', gen.password.slice(0,3)+'…');

  // strength
  r = await api('POST', '/strength', { password: 'short' });
  const weak = await r.json();
  console.log('strength(weak):', r.status, 'score=', weak.score, 'ok=', weak.ok);
  r = await api('POST', '/strength', { password: 'Str0ng!Pass#2024' });
  const strong = await r.json();
  console.log('strength(strong):', r.status, 'score=', strong.score, 'ok=', strong.ok);

  // create + export
  r = await api('POST', '/vault/create', { name: 'X', masterPassword: 'MasterPass123!' });
  const create = await r.json();
  const sess = create.session;
  r = await api('POST', '/entries', { title: 'T', username: 'u', password: 'pw123' }, sess);
  await r.json();
  r = await fetch(base + '/export', { headers: { 'X-Session': sess, 'X-XSRF-TOKEN': csrf, 'Cookie': 'XSRF-TOKEN=' + csrf } });
  const exp = await r.text();
  console.log('export:', r.status, 'isJSON=', exp.trim().startsWith('{'), 'hasSealed=', exp.includes('sealed'));
  const hasWrapped = exp.includes('wrappedDek');
  console.log('export contains wrappedDek:', hasWrapped);

  const ok = gen.password.length === 20 && !weak.ok && strong.ok && r.status === 200 && hasWrapped;
  console.log(ok ? 'NEW FEATURES PASS' : 'NEW FEATURES FAIL');
  process.exit(ok ? 0 : 1);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
