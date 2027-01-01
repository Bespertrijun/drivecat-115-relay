'use strict';
// 115 API 请求形状 vs DriveCat Python：sig / token / urlencode / 完整 initupload（k_ec、加密体、解密响应），
// 以及 uploadinfo 登录、列举翻页 + offset 回显、files/add。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { Api115, AuthExpiredError, Api115Error, urlencode, BASE_HEADERS } = require('../src/api115');
const { EccCipher } = require('../src/ecc115');
const { fromHex, toHex } = require('../src/bytes');
const { Fake115, router } = require('./helpers/fakes');

const fx = require(path.join(__dirname, 'fixtures', 'ecc115.json'));

function apiWith(userId, userkey, extra = {}) {
  const api = new Api115({ request: async () => ({ status: 500, body: '' }), ...extra });
  api.userId = userId;
  api.userkey = userkey;
  return api;
}

test('sig matches the DriveCat reference', async () => {
  for (const c of fx.signature) {
    assert.equal(await apiWith(c.user_id, c.userkey).calcSignature(c.file_id, c.target), c.sig);
  }
});

test('token matches the DriveCat reference', () => {
  for (const c of fx.token) {
    assert.equal(c.app_version, '27.0.5.7');
    const api = apiWith(c.user_id, 'unused');
    assert.equal(api.calcToken(c.file_id, c.file_size, c.sign_key, c.sign_value, c.timestamp), c.token);
  }
});

test('urlencode matches Python urllib.parse.urlencode (quote_plus)', () => {
  for (const c of fx.urlencode) assert.equal(urlencode(c.pairs), c.encoded);
});

test('initUpload request bytes and decoded response match the DriveCat reference', async () => {
  for (const c of fx.upload_init) {
    const seen = [];
    const api = new Api115({
      request: async (req) => {
        seen.push(req);
        return { status: 200, body: fromHex(c.response_hex) };
      },
      eccFactory: () => new EccCipher({
        privateKey: BigInt(`0x${fx.ciphers[0].private_key_hex}`),
        randomBytes: () => Uint8Array.from([c.r1, c.r2]),
      }),
      now: () => c.now * 1000 + 750,
    });
    api.userId = c.user_id;
    api.userkey = c.userkey;
    const result = await api.initUpload({
      name: c.args.name, size: c.args.size, sha1: c.args.sha1, cid: c.args.cid,
      signKey: c.args.sign_key, signValue: c.args.sign_value,
    });
    assert.deepEqual(result, c.result);
    assert.equal(seen.length, 1);
    const req = seen[0];
    const url = new URL(req.url);
    assert.equal(`${url.origin}${url.pathname}`, c.url);
    assert.equal(req.method, c.method);
    assert.equal(url.searchParams.get('k_ec'), c.k_ec);
    assert.equal(toHex(req.body), c.body_hex);
    assert.equal(req.headers['Content-Type'], c.headers['Content-Type']);
    // DriveCat HttpClient 的默认头（Cookie 由浏览器带）
    assert.equal(req.headers['User-Agent'], BASE_HEADERS['User-Agent']);
    assert.equal(req.headers.Referer, 'https://115.com/');
    assert.equal(req.headers.Accept, 'application/json');
    assert.equal(req.responseType, 'bytes');
    assert.equal(req.anonymous, undefined);
  }
});

test('initUpload with unreadable response throws parse error', async () => {
  const api = apiWith('1', 'k', { request: async () => ({ status: 200, body: new Uint8Array(40) }) });
  await assert.rejects(api.initUpload({ name: 'a', size: 1, sha1: 'a'.repeat(40), cid: '0' }), (e) => e instanceof Api115Error && e.kind === 'parse');
});

test('login: user_id → ok; missing user_id → AuthExpiredError; garbage → Api115Error', async () => {
  const fake = new Fake115({ userId: '42', userkey: 'KK' });
  const api = new Api115({ request: router(fake).request });
  await api.ensureLogin();
  assert.equal(api.userId, '42');
  assert.equal(api.userkey, 'KK');
  fake.loggedIn = false;
  await assert.rejects(api.login(), AuthExpiredError);
  assert.equal(api.userId, null);
  const garbage = new Api115({ request: async () => ({ status: 200, body: '<html>' }) });
  await assert.rejects(garbage.login(), (e) => e instanceof Api115Error && e.kind === 'parse');
  const http = new Api115({ request: async () => ({ status: 502, body: '' }) });
  await assert.rejects(http.login(), (e) => e.kind === 'http' && e.status === 502);
  const net = new Api115({ request: async () => { throw new Error('boom'); } });
  await assert.rejects(net.login(), (e) => e.kind === 'network');
});

test('listDir paginates with limit 1000 and maps entries like DriveCat', async () => {
  const fake = new Fake115();
  const dir = fake.addDir('0', 'big');
  for (let i = 0; i < 2345; i++) fake.addFile(dir, `f${i}`, (i % 10).toString().repeat(40), i);
  const sub = fake.addDir(dir, 'sub');
  const api = new Api115({ request: router(fake).request });
  const entries = await api.listDir(dir);
  assert.equal(entries.length, 2346);
  const listCalls = fake.calls.filter((c) => c.path === 'webapi.115.com/files');
  assert.deepEqual(listCalls.map((c) => new URL(c.req.url).searchParams.get('offset')), ['0', '1000', '2000']);
  const q = new URL(listCalls[0].req.url).searchParams;
  assert.deepEqual(Object.fromEntries(q), {
    aid: '1', cid: dir, o: 'user_ptime', asc: '0', offset: '0', show_dir: '1', limit: '1000',
    snap: '0', record_open_time: '1', format: 'json', fc_mix: '0',
  });
  const f7 = entries.find((e) => e.name === 'f7');
  assert.deepEqual(f7, { id: f7.id, name: 'f7', size: 7, isDir: false, sha1: '7'.repeat(40), pickcode: `pc${f7.id}` });
  assert.deepEqual(entries.find((e) => e.name === 'sub'), { id: sub, name: 'sub', size: 0, isDir: true, sha1: null, pickcode: null });
});

test('listDir errors: state false, unparsable, offset echo mismatch', async () => {
  const mk = (body) => new Api115({ request: async () => ({ status: 200, body }) });
  await assert.rejects(mk(JSON.stringify({ state: false, error: 'x' })).listDir('1'), /失败/);
  await assert.rejects(mk('not json').listDir('1'), /无法解析/);
  await assert.rejects(mk(JSON.stringify({ state: true, offset: 5, data: [] })).listDir('1'), /回显不符/);
  // 缺失 state 视为成功
  assert.deepEqual(await mk(JSON.stringify({ data: [] })).listDir('1'), []);
});

test('mkdir posts pid/cname form; 115 refusals carry errno, transport failures throw', async () => {
  const fake = new Fake115();
  const { request, log } = router(fake);
  const api = new Api115({ request });
  const { id } = await api.mkdir('0', '新 目录&x');
  assert.ok(id);
  assert.equal(fake.nodes.get(id).name, '新 目录&x');
  const req = log.at(-1);
  assert.equal(req.method, 'POST');
  assert.equal(req.url, 'https://webapi.115.com/files/add');
  assert.equal(req.headers['Content-Type'], 'application/x-www-form-urlencoded');
  assert.equal(req.body, 'pid=0&cname=%E6%96%B0+%E7%9B%AE%E5%BD%95%26x');
  assert.deepEqual(await api.mkdir('0', '新 目录&x'), { id: null, errno: 20004, error: '该目录名称已存在。' });
  const mk = (body) => new Api115({ request: async () => ({ status: 200, body }) });
  assert.deepEqual(await mk(JSON.stringify({ state: false, errNo: '20004', error: 'x' })).mkdir('0', 'a'), { id: null, errno: 20004, error: 'x' });
  assert.deepEqual(await mk(JSON.stringify({ state: false, error: '名称非法' })).mkdir('0', 'a'), { id: null, errno: null, error: '名称非法' });
  assert.deepEqual(await mk('<html>').mkdir('0', 'a'), { id: null, errno: null, error: '响应无法解析' });
  // 网络错误 / HTTP 错误不再被吞成「已存在」
  const http = new Api115({ request: async () => ({ status: 502, body: '' }) });
  await assert.rejects(http.mkdir('0', 'a'), (e) => e instanceof Api115Error && e.kind === 'http' && e.status === 502);
  const net = new Api115({ request: async () => { throw new Error('reset'); } });
  await assert.rejects(net.mkdir('0', 'a'), (e) => e instanceof Api115Error && e.kind === 'network');
});

test('listDir rejects a listing of another directory (115 lists root for a deleted / unknown cid)', async () => {
  const fake = new Fake115();
  fake.missingCidListsRoot = true;
  fake.addDir('0', 'Show');
  const api = new Api115({ request: router(fake).request });
  await assert.rejects(api.listDir('999'), (e) => e instanceof Api115Error && e.kind === 'list' && /另一个目录（cid=0）/.test(e.message));
  await assert.rejects(api.folderPath('999'), /不存在/);
  assert.equal((await api.listDir('0')).length, 1); // 根目录回显 cid: 0（数字）
  const mk = (body) => new Api115({ request: async () => ({ status: 200, body }) });
  // 19 位 cid 以 JSON 数字回显时会丢精度：仍认作同一个目录
  const big = '2797483620349741229';
  assert.deepEqual(await mk(`{"state":true,"cid":${big},"offset":0,"data":[]}`).listDir(big), []);
  assert.deepEqual(await mk(`{"state":true,"cid":${big},"path":[{"cid":0},{"cid":"${big}","name":"T"}]}`).folderPath(big), [{ cid: big, name: 'T' }]);
  await assert.rejects(mk(`{"state":true,"cid":"${big}","offset":0,"data":[]}`).listDir('2797483620349741228'), /另一个目录/);
  // 没有回显 cid 时照旧
  assert.deepEqual(await mk('{"state":true,"data":[]}').listDir('5'), []);
});

test('ensureLogin({force}) re-reads user_id / userkey instead of using the cache', async () => {
  const fake = new Fake115({ userId: '1', userkey: 'A' });
  const api = new Api115({ request: router(fake).request });
  await api.ensureLogin();
  Object.assign(fake, { userId: '2', userkey: 'B' });
  await api.ensureLogin();
  assert.deepEqual([api.userId, api.userkey], ['1', 'A']);
  await api.ensureLogin({ force: true });
  assert.deepEqual([api.userId, api.userkey], ['2', 'B']);
});

test('folderPath returns the chain without root', async () => {
  const body = JSON.stringify({ state: true, cid: '9', path: [{ cid: 0, name: '根目录' }, { cid: '5', name: 'A' }, { cid: '9', name: 'B' }] });
  const api = new Api115({ request: async () => ({ status: 200, body }) });
  assert.deepEqual(await api.folderPath('9'), [{ cid: '5', name: 'A' }, { cid: '9', name: 'B' }]);
  assert.deepEqual(await api.folderPath('0'), []);
  await assert.rejects(api.folderPath('10'), /不存在/);
});

test('listSubdirs returns dirs only, breadcrumb path, record_open_time=0, and stops early when files appear', async () => {
  const fake = new Fake115();
  fake.missingCidListsRoot = true;
  const movies = fake.addDir('0', 'Movies');
  const sub = fake.addDir(movies, '4K');
  fake.addFile(movies, 'a.mkv', 'a'.repeat(40), 100);
  const api = new Api115({ request: router(fake).request });
  const res = await api.listSubdirs(movies);
  assert.deepEqual(res, {
    cid: movies,
    path: [{ cid: movies, name: 'Movies' }],
    dirs: [{ cid: sub, name: '4K' }],
    truncated: false,
  });
  const reqUrl = new URL(fake.calls.at(-1).req.url);
  assert.equal(reqUrl.searchParams.get('record_open_time'), '0');
  assert.equal(reqUrl.searchParams.get('fc_mix'), '0');
  await assert.rejects(api.listSubdirs('999'), /不存在/);

  // 多页混合时：第 0 页已经出现文件后提前停止翻页，不再请求第 1 页
  const calls = [];
  const mixed = new Api115({
    request: async (req) => {
      calls.push(req.url);
      const data = [
        { cid: '20', pid: '1', n: 'DirA' },
        ...Array.from({ length: 999 }, (_, i) => ({ fid: String(100 + i), cid: '1', n: `f${i}.mkv`, s: '1', sha: 'b'.repeat(40) })),
      ];
      return { status: 200, body: JSON.stringify({ state: true, cid: '1', count: 1500, offset: 0, data, path: [{ cid: 0 }, { cid: '1', name: 'One' }] }) };
    },
  });
  const r2 = await mixed.listSubdirs('1');
  assert.equal(calls.length, 1);
  assert.deepEqual(r2, { cid: '1', path: [{ cid: '1', name: 'One' }], dirs: [{ cid: '20', name: 'DirA' }], truncated: false });
});

test('probeLogin checks auth without mutating cached userId/userkey', async () => {
  const fake = new Fake115();
  const api = new Api115({ request: router(fake).request });
  await api.login();
  assert.equal(api.userId, '1001');
  assert.equal(api.userkey, 'UKEY9');

  // 服务端切账号或登出时，probeLogin 不污染正在运行任务依赖的缓存字段
  fake.userId = '99999';
  fake.userkey = 'OTHER_KEY';
  assert.equal(await api.probeLogin(), true);
  assert.equal(api.userId, '1001');
  assert.equal(api.userkey, 'UKEY9');

  fake.loggedIn = false;
  await assert.rejects(api.probeLogin(), AuthExpiredError);
  assert.equal(api.userId, '1001');
  assert.equal(api.userkey, 'UKEY9');
});

test('listSubdirs handles short pages, 10-page truncation, cancellation, missing data, and 19-digit CID safety', async () => {
  // 1. 短页（每页 200 < 1000）但 count=350 时继续翻页，不提前截断
  const shortOffsets = [];
  const shortApi = new Api115({
    request: async (req) => {
      const off = Number(new URL(req.url).searchParams.get('offset'));
      shortOffsets.push(off);
      const size = off === 0 ? 200 : 150;
      const data = Array.from({ length: size }, (_, i) => ({ cid: String(1000 + off + i), pid: '0', n: `D${off + i}` }));
      return { status: 200, body: JSON.stringify({ state: true, cid: '0', count: 350, offset: off, data }) };
    },
  });
  const rShort = await shortApi.listSubdirs('0');
  assert.deepEqual(shortOffsets, [0, 200]);
  assert.equal(rShort.dirs.length, 350);
  assert.equal(rShort.truncated, false);

  // 2. 达到 10 页上限仍未读完：返回 truncated: true
  let truncPages = 0;
  const truncApi = new Api115({
    request: async (req) => {
      const off = Number(new URL(req.url).searchParams.get('offset'));
      truncPages++;
      const data = Array.from({ length: 1000 }, (_, i) => ({ cid: String(10000 + off + i), pid: '0', n: `T${off + i}` }));
      return { status: 200, body: JSON.stringify({ state: true, cid: '0', count: 12000, offset: off, data }) };
    },
  });
  const rTrunc = await truncApi.listSubdirs('0');
  assert.equal(truncPages, 10);
  assert.equal(rTrunc.dirs.length, 10000);
  assert.equal(rTrunc.truncated, true);

  // 3. 分页间 isCancelled 立即中止后续翻页
  let cancelCalls = 0;
  let cancelled = false;
  const cancelApi = new Api115({
    request: async (req) => {
      cancelCalls++;
      const off = Number(new URL(req.url).searchParams.get('offset'));
      cancelled = true;
      const data = Array.from({ length: 1000 }, (_, i) => ({ cid: String(100 + off + i), pid: '0', n: `C${i}` }));
      return { status: 200, body: JSON.stringify({ state: true, cid: '0', count: 5000, offset: off, data }) };
    },
  });
  const rCancel = await cancelApi.listSubdirs('0', { isCancelled: () => cancelled });
  assert.equal(cancelCalls, 1);
  assert.equal(rCancel.cancelled, true);

  // 4. 缺少 data.data 数组抛错，不伪装成空目录
  const badApi = new Api115({
    request: async () => ({ status: 200, body: JSON.stringify({ state: true, cid: '0', count: 0, offset: 0 }) }),
  });
  await assert.rejects(badApi.listSubdirs('0'), /缺少目录列表/);

  // 5. 19 位字符串 CID 完整保留；超出 MAX_SAFE_INTEGER 的数值 CID 跳过并计数，不回退根目录
  const cid19 = '2797483620349741229';
  const cidApi = new Api115({
    request: async () => ({
      status: 200,
      body: JSON.stringify({
        state: true,
        cid: '0',
        count: 2,
        offset: 0,
        data: [
          { cid: cid19, pid: '0', n: 'Safe19' },
          { cid: 2797483620349741300, pid: '0', n: 'UnsafeNum19' },
        ],
      }),
    }),
  });
  const rCid = await cidApi.listSubdirs('0');
  assert.deepEqual(rCid.dirs, [{ cid: cid19, name: 'Safe19' }]);
  assert.equal(rCid.unsafeCidCount, 1);
});
