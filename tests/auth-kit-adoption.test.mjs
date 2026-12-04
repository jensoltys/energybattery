// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Energy Battery authors. See LICENSE.
// Energy Battery's wiring of the sign-in module (src/lib/auth-kit.js): cookies,
// the known-device lockout, change password, logout, the origin check.
// Run: node --test --test-force-exit tests/auth-kit-adoption.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { freshEnv, pbkdf2 } from './helpers/d1.mjs';
import worker from '../src/worker.js';

const ORIGIN = 'https://copy.example.com';
const UID = '11111111-2222-4333-8444-555555555555';
const EMAIL = 'owner@example.com';
const PW = 'correct-horse-1';
const SRC = readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8');

const quiet = async (fn) => { const l = console.log, e = console.error; console.log = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.error = e; } };
function send(env, method, path, body, { ip = '203.0.113.9', cookie = '', origin = ORIGIN } = {}) {
  const headers = { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip };
  if (origin) headers.Origin = origin;
  if (cookie) headers.Cookie = cookie;
  return worker.fetch(new Request(ORIGIN + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }), env, { waitUntil() {} });
}
const setCookies = (r) => r.headers.getSetCookie();
const pick = (r, name) => setCookies(r).map((c) => c.split(';')[0]).find((c) => c.startsWith(name + '=')) || '';
async function addUser(db) {
  db.prepare('INSERT INTO users (id, email, password_hash, created_at, email_verified, token_version) VALUES (?, ?, ?, ?, 1, 0)')
    .run(UID, EMAIL, await pbkdf2(PW), new Date().toISOString());
}

test('login sets eb_session plus the eb_session_dev device cookie, both HttpOnly + Secure', async () => {
  const { env, db } = freshEnv(); await addUser(db);
  const r = await quiet(() => send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }));
  assert.equal(r.status, 200);
  const all = setCookies(r);
  assert.ok(all.some((c) => /^eb_session=[\w-]+\.[\w-]+\.[\w-]+; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000$/.test(c)), all.join(' | '));
  assert.ok(all.some((c) => /^eb_session_dev=[^;]+; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=15552000$/.test(c)), all.join(' | '));
});

test('a known device is counted on its own: a stranger filling the per-network count cannot lock it out', async () => {
  const { env, db } = freshEnv(); await addUser(db);
  const first = await quiet(() => send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }));
  const dev = pick(first, 'eb_session_dev');
  assert.ok(dev);
  await quiet(async () => {
    for (let i = 0; i < 5; i++) assert.equal((await send(env, 'POST', '/api/auth/login', { email: EMAIL, password: 'guess-guess-' + i }, { ip: '192.0.2.5' })).status, 401);
    assert.equal((await send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }, { ip: '192.0.2.5' })).status, 429, 'locked answer is 429');
    assert.equal((await send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }, { ip: '192.0.2.5', cookie: dev })).status, 200, 'owner device still gets in');
  });
});

test('change password ends the old session and hands back a fresh one', async () => {
  const { env, db } = freshEnv(); await addUser(db);
  const login = await quiet(() => send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }));
  const old = pick(login, 'eb_session');
  const r = await quiet(() => send(env, 'PUT', '/api/auth/password', { current_password: PW, password: 'brand-new-pass-1' }, { cookie: old }));
  assert.equal(r.status, 200);
  const fresh = pick(r, 'eb_session');
  assert.ok(fresh && fresh !== old);
  assert.equal(db.prepare('SELECT token_version AS t FROM users WHERE id=?').get(UID).t, 1);
  assert.equal((await quiet(() => send(env, 'GET', '/api/me', undefined, { cookie: old }))).status, 401, 'old session revoked');
  assert.equal((await quiet(() => send(env, 'GET', '/api/me', undefined, { cookie: fresh }))).status, 200, 'new session works');
});

test('logout clears the session cookie', async () => {
  const { env } = freshEnv();
  const r = await send(env, 'POST', '/api/auth/logout', {});
  assert.equal(r.status, 200);
  assert.ok(setCookies(r).some((c) => /^eb_session=; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=0$/.test(c)));
});

test('a POST from a foreign Origin is a 403 on login and on a signed-in route', async () => {
  const { env, db } = freshEnv(); await addUser(db);
  const login = await quiet(() => send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }));
  const cookie = pick(login, 'eb_session');
  assert.equal((await send(env, 'POST', '/api/auth/login', { email: EMAIL, password: PW }, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await send(env, 'POST', '/api/checkins', { energy_level: 5, time_of_day: 'morning' }, { cookie, origin: 'https://evil.example' })).status, 403);
  assert.equal((await send(env, 'POST', '/api/checkins', { energy_level: 5, time_of_day: 'morning' }, { cookie, origin: 'null' })).status, 403);
});

test('a session token with no numeric tv is refused', async () => {
  const { env, db } = freshEnv(); await addUser(db);
  const { makeJWT } = await import('../src/lib/auth-kit.js');
  const noTv = await makeJWT({ sub: UID, exp: Math.floor(Date.now() / 1000) + 3600 }, env.JWT_SECRET);
  assert.equal((await quiet(() => send(env, 'GET', '/api/me', undefined, { cookie: `eb_session=${noTv}` }))).status, 401);
});

test('signup stores the email lowercased', async () => {
  const { env, db } = freshEnv();
  const r = await quiet(() => send(env, 'POST', '/api/auth/signup', { email: '  Mixed.Case@Example.COM ', password: 'long-enough-pw-1' }));
  assert.equal(r.status, 200);
  assert.equal(db.prepare('SELECT email FROM users').get().email, 'mixed.case@example.com');
});

test('the old hand-rolled copies are gone', () => {
  for (const re of [/function checkOrigin\b/, /async function hashPw\b/, /async function checkPw\b/, /async function makeJWT\b/, /async function verifyJWT/, /function mintSession\b/, /function passwordTryRefused\b/, /function signedInTryRefused\b/, /^function timingSafeEqualStr\b/m]) {
    assert.doesNotMatch(SRC, re);
  }
  assert.match(SRC, /configureAuth\(\{\s*cookieName: SESSION_COOKIE,/);
});
