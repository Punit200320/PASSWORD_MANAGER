// Smoke test against the running Spring Boot app (default port 8090)
const PORT = process.env.PORT || '8090';
const base = 'http://localhost:' + PORT + '/api';

let csrf = '';
async function api(method, path, body, session) {
  const call = () => fetch(base + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-XSRF-TOKEN': csrf, 'Cookie': 'XSRF-TOKEN=' + csrf } : {}),
      ...(session ? { 'X-Session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    credentials: 'include',
  });
  let r = await call();
  if (r.status === 403 && method !== 'GET' && !csrf) {
    const sc = r.headers.get('set-cookie') || '';
    const m = sc.match(/XSRF-TOKEN=([^;]+)/);
    if (m) { csrf = decodeURIComponent(m[1]); r = await call(); }
  }
  return r;
}

(async () => {
  let r = await api('POST', '/vault/create', { name: 'Smoke', masterPassword: 'MasterPass123!' });
  const create = await r.json();
  console.log('create:', r.status, create.ok ? 'ok' : '', 'session?', !!create.session);
  const sess = create.session;

  r = await api('POST', '/entries', { title: 'Gmail', username: 'alice@gmail.com', url: 'https://mail.google.com', password: 'S3cure!pw' }, sess);
  const add = await r.json();
  console.log('add:', r.status, 'id?', !!add.id);

  r = await api('GET', '/entries', null, sess);
  const list = await r.json();
  console.log('list:', r.status, 'count=', list.length);

  const id = list[0] && list[0].id;
  r = await api('GET', '/entries/' + id, null, sess);
  const got = await r.json();
  console.log('get:', r.status, 'password=', got.password);

  r = await api('POST', '/session/lock', {}, sess);
  console.log('lock:', r.status);

  r = await api('POST', '/vault/unlock', { masterPassword: 'wrongpass' });
  console.log('unlock wrong pw:', r.status, '(expect 401)');

  const ok = create.session && list.length === 1 && got.password === 'S3cure!pw';
  console.log(ok ? 'SMOKE PASS' : 'SMOKE FAIL');
  process.exit(ok ? 0 : 1);
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
