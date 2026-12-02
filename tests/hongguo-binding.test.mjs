// Offline contract checks: node --experimental-vm-modules --test tests/hongguo-binding.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createCipheriv, randomBytes } from 'node:crypto';
import vm from 'node:vm';

const bundle = JSON.parse(readFileSync(new URL('../packages/hongguo.idjplugin', import.meta.url), 'utf8'));
const source = bundle.files[bundle.manifest.entry];
const fixture = {
  device_id_str: '9000000000000000001', install_id_str: '9000000000000000002',
  device_token: 'fixture-device-token', klink_egdi: 'fixture-egdi/+=',
};
const oldIdentity = {
  device_id: '8000000000000000001', iid: '8000000000000000002',
  cdid: '00000000-0000-4000-8000-000000000000', openudid: '0000000000000000', registeredAt: 1,
};

async function runtime({ storage = new Map(), reply = fixture, request } = {}) {
  const requests = [], signs = [], identities = [];
  const host = {
    codec: { convert: (data, from, to) => Buffer.from(String(data), from).toString(to) },
    crypto: {
      randomHex: n => randomBytes(n).toString('hex'),
      md5: (data, o) => createHash('md5').update(Buffer.from(data, o.in)).digest(o.out),
      sha512: (data, o) => createHash('sha512').update(Buffer.from(data, o.in)).digest(o.out),
      aes: o => {
        const key = Buffer.from(o.key, o.keyEncoding);
        const cipher = createCipheriv(`aes-${key.length * 8}-cbc`, key, Buffer.from(o.iv, o.ivEncoding));
        return Buffer.concat([cipher.update(Buffer.from(o.data, o.in)), cipher.final()]).toString(o.out);
      },
    },
    storage: {
      get: key => structuredClone(storage.get(key)),
      set: (key, value) => storage.set(key, structuredClone(value)),
      remove: key => storage.delete(key),
    },
    http: {
      allowed: () => true,
      request: async options => {
        requests.push(options);
        if (request) return request(options);
        if (options.url.includes('/device_register/')) return { status: 200, body: JSON.stringify(reply) };
        return { status: 200, headers: { date: new Date().toUTCString() }, body: '{"code":0,"data":{}}' };
      },
    },
    error: (code, message) => Object.assign(new Error(message), { code }),
    log: () => {},
  };
  const module = new vm.SourceTextModule(source + `
    export const review = {
      ensureDevice, registerPlayerV5, loadSavedPlayerV5, savePlayerV5,
      playerBasePairs, playerBindingHeaders, needsPlayerBindingMigration,
      tryPreload, trySingleV5, tryTab,
      observeSign(observer) {
        const original = signV5;
        signV5 = function (...args) {
          const result = original(...args);
          observer(args[0], result);
          return result;
        };
      },
      stubPlayback(observer) {
        tryIdentityPlay = async function (vid, offset, identity) {
          observer(identity);
          return { result: { streams: [{ url: 'https://media.example.test/video.mp4', format: 'mp4' }] },
            stats: { sawEmpty: false, netErr: 0, gotHttp: 1 } };
        };
      },
    };
  `, { context: vm.createContext({ host }) });
  await module.link(() => { throw new Error('Offline tests forbid imports'); });
  await module.evaluate({ timeout: 15000 });
  const api = module.namespace.review;
  api.observeSign((pairs, signed) => signs.push({ pairs: structuredClone(pairs), query: signed.query }));
  return {
    api, plugin: module.namespace.default, requests, signs, storage, identities,
    stubPlayback: () => api.stubPlayback(identity => identities.push(structuredClone(identity))),
  };
}

function assertBinding(identity, expected = fixture) {
  assert.equal(identity.device_id, expected.device_id_str);
  assert.equal(identity.iid, expected.install_id_str);
  assert.equal(identity.device_token, expected.device_token || '');
  assert.equal(identity.klink_egdi, expected.klink_egdi || '');
}

test('bundle integrity matches the exact entry bytes', () => {
  const hash = 'sha256-' + createHash('sha256').update(source, 'utf8').digest('base64');
  assert.equal(bundle.manifest.integrity.files[bundle.manifest.entry], hash);
});

test('tt-data registration retains bindings across saved-cache reload', async () => {
  const r = await runtime();
  const id = await r.api.registerPlayerV5(true);
  assertBinding(id);
  r.api.savePlayerV5(id);
  const reboot = await runtime({ storage: r.storage });
  assertBinding(reboot.api.loadSavedPlayerV5());
  assert.equal(reboot.api.needsPlayerBindingMigration(reboot.api.loadSavedPlayerV5()), false);
  assert.equal(r.requests.filter(x => x.url.includes('/device_register/')).length, 1);
});

test('legacy registration and its V5 fallback retain the same bindings', async () => {
  const r = await runtime({ request: async o => o.url.includes('log.snssdk.com/')
    ? { status: 200, body: JSON.stringify(fixture) } : { status: 503, body: '' } });
  const id = await r.api.registerPlayerV5(true);
  assertBinding(id);
  const reboot = await runtime({ storage: r.storage });
  assertBinding(await reboot.api.ensureDevice(false));
  assert.equal(reboot.requests.length, 0);
  assert.equal(r.requests.filter(x => x.url.includes('log.snssdk.com/')).length, 1);
});

test('each binding remains optional when the registration server omits it', async t => {
  for (const fields of [{ device_token: 'only-token' }, { klink_egdi: 'only-egdi' }, {}]) {
    await t.test(Object.keys(fields).join('+') || 'neither field', async () => {
      const reply = { device_id_str: fixture.device_id_str, install_id_str: fixture.install_id_str, ...fields };
      const r = await runtime({ reply });
      const id = await r.api.registerPlayerV5(true);
      assertBinding(id, reply);
      r.api.savePlayerV5(id);
      const reboot = await runtime({ storage: r.storage });
      const cached = reboot.api.loadSavedPlayerV5();
      assertBinding(cached, reply);
      assert.equal(reboot.api.needsPlayerBindingMigration(cached), false);
    });
  }
});

test('all playback paths sign EGDI and send the token from the same identity', async () => {
  const r = await runtime();
  const first = { ...oldIdentity, device_token: 'token-one', klink_egdi: 'egdi-one/+=' };
  const second = { ...oldIdentity, device_id: '7000000000000000001', iid: '7000000000000000002',
    device_token: 'token-two', klink_egdi: 'egdi-two' };
  await Promise.all([first, second].flatMap(id => ['tryPreload', 'trySingleV5', 'tryTab'].map(name =>
    r.api[name]('9000000000000000003', 0, id, true, [], { sawEmpty: false, netErr: 0, gotHttp: 0 }))));
  assert.equal(r.requests.length, 14);
  for (const request of r.requests) {
    const url = new URL(request.url);
    const id = url.searchParams.get('device_id') === first.device_id ? first : second;
    assert.equal(url.searchParams.get('iid'), id.iid);
    assert.equal(url.searchParams.get('klink_egdi'), id.klink_egdi);
    assert.equal(request.headers['x-tt-dt'], id.device_token);
    assert.ok(request.headers['x-medusa']);
    const signed = r.signs.find(x => x.query === url.search.slice(1));
    assert.ok(signed, 'HTTP query must be the exact output of the real signer');
    assert.equal(signed.pairs.find(x => x[0] === 'klink_egdi')?.[1], id.klink_egdi,
      'EGDI must enter the query before signing');
  }
});

test('invalid bindings cannot enter query strings or request headers', async () => {
  const r = await runtime();
  for (const value of ['bad\r\nheader', 'has space', '非ASCII', 'x'.repeat(4097), {}, 123]) {
    const id = { ...oldIdentity, device_token: value, klink_egdi: value };
    assert.equal(r.api.playerBasePairs(id).some(x => x[0] === 'klink_egdi'), false);
    assert.equal(r.api.playerBindingHeaders({}, id)['x-tt-dt'], undefined);
  }
});

test('legacy saved identity refreshes once, concurrent plays share it, restart reuses it', async () => {
  const storage = new Map([['hg.player.v5.v1', oldIdentity]]);
  const r = await runtime({ storage, request: async o => {
    if (o.url.includes('/device_register/')) {
      await new Promise(resolve => setTimeout(resolve, 10));
      return { status: 200, body: JSON.stringify(fixture) };
    }
    return { status: 200, headers: { date: new Date().toUTCString() }, body: '' };
  } });
  r.stubPlayback();
  await Promise.all([r.plugin.play({ episodeId: '9000000000000000003' }),
    r.plugin.play({ episodeId: '9000000000000000004' })]);
  assert.equal(r.requests.filter(x => x.url.includes('/device_register/')).length, 1);
  assert.equal(r.identities.length, 2);
  r.identities.forEach(id => assertBinding(id));
  const reboot = await runtime({ storage });
  reboot.stubPlayback();
  await reboot.plugin.play({ episodeId: '9000000000000000003' });
  assertBinding(reboot.identities[0]);
  assert.equal(reboot.requests.filter(x => x.url.includes('/device_register/')).length, 0);
});

test('failed cache migration preserves the usable identity and avoids repeated refreshes', async () => {
  const storage = new Map([['hg.player.v5.v1', oldIdentity]]);
  const r = await runtime({ storage, request: async o => o.url.includes('/device_register/')
    ? { status: 503, body: '' } : { status: 200, headers: { date: new Date().toUTCString() }, body: '' } });
  r.stubPlayback();
  await r.plugin.play({ episodeId: '9000000000000000003' });
  const registrations = r.requests.filter(x => x.url.includes('/device_register/')).length;
  assert.equal(registrations, 3, 'existing tt-data URLs and the legacy registration are tried once');
  await r.plugin.play({ episodeId: '9000000000000000004' });
  assert.equal(r.requests.filter(x => x.url.includes('/device_register/')).length, registrations);
  assert.ok(r.identities.every(id => id.device_id === oldIdentity.device_id));
});
