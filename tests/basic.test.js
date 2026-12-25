const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { sign, verify, decode, refresh } = require('../lib/index.js');

test('signs and verifies HS256', () => {
  const t = sign({ sub: '123' }, 'secret', { expiresIn: '1h' });
  const p = verify(t, 'secret');
  assert.equal(p.sub, '123');
  assert.ok(p.exp > p.iat);
});

test('rejects wrong secret', () => {
  const t = sign({ sub: '123' }, 'secret', { expiresIn: 60 });
  assert.throws(() => verify(t, 'nope'), (e) => e.code === 'INVALID_SIGNATURE');
});

test('rejects tampered token', () => {
  const t = sign({ sub: '123' }, 'secret', { expiresIn: 60 });
  assert.throws(() => verify(t + 'x', 'secret'));
});

test('expired token', () => {
  const t = sign({ sub: '123' }, 'secret', { expiresIn: 1 });
  const future = Math.floor(Date.now() / 1000) + 10;
  assert.throws(() => verify(t, 'secret', { clockTimestamp: future }), (e) => e.code === 'TOKEN_EXPIRED');
});

test('not before', () => {
  const t = sign({ sub: '123' }, 'secret', { notBefore: 1000 });
  assert.throws(() => verify(t, 'secret'), (e) => e.code === 'TOKEN_NOT_BEFORE');
});

test('issuer/audience/subject', () => {
  const t = sign({ sub: 'u' }, 'secret', { issuer: 'iss', audience: ['a', 'b'], subject: 'u' });
  const p = verify(t, 'secret', { issuer: 'iss', audience: 'b', subject: 'u' });
  assert.equal(p.sub, 'u');
  assert.throws(() => verify(t, 'secret', { issuer: 'x' }), (e) => e.code === 'INVALID_CLAIM');
});

test('RS256 round trip', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const t = sign({ sub: 'rsa' }, privateKey, { algorithm: 'RS256', expiresIn: 60 });
  assert.equal(verify(t, publicKey).sub, 'rsa');
});

test('ES256 round trip', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const t = sign({ sub: 'ec' }, privateKey, { algorithm: 'ES256', expiresIn: 60 });
  assert.equal(verify(t, publicKey).sub, 'ec');
});

test('EdDSA round trip', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const t = sign({ sub: 'ed' }, privateKey, { algorithm: 'EdDSA', expiresIn: 60 });
  assert.equal(verify(t, publicKey).sub, 'ed');
});

test('algorithm confusion blocked', () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const t = sign({ sub: 'rsa' }, privateKey, { algorithm: 'RS256', expiresIn: 60 });
  assert.throws(() => verify(t, 'secret'), (e) => e.code === 'INVALID_ALGORITHM');
});

test('none algorithm blocked', () => {
  const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ sub: 'x' })).toString('base64url');
  const tok = h + '.' + p + '.';
  assert.throws(() => verify(tok, 'secret'), (e) => e.code === 'INVALID_ALGORITHM');
});

test('decode complete', () => {
  const t = sign({ sub: '1' }, 'secret', { expiresIn: 60 });
  const d = decode(t, { complete: true });
  assert.equal(d.header.alg, 'HS256');
  assert.equal(d.payload.sub, '1');
  assert.ok(d.signature);
});

test('refresh', () => {
  const t = sign({ sub: '1' }, 'secret', { expiresIn: 60 });
  const r = refresh(t, 'secret', { expiresIn: '2h' });
  assert.equal(verify(r, 'secret').sub, '1');
});

test('PEM string keys', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  const t = sign({ sub: 'pem' }, priv, { algorithm: 'RS256', expiresIn: 60 });
  assert.equal(verify(t, pub).sub, 'pem');
});