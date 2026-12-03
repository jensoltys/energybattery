// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Energy Battery authors. See LICENSE.
// Sliding-window limits on the D1 rate_limits table.
//
// hitCount records this hit THEN counts, in one D1 batch (a single
// transaction). Counting first and inserting after let a burst of parallel
// requests all read "under the cap" before any of them was recorded.
// Returns the count INCLUDING this hit.
export async function hitCount(env, key, windowS) {
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare('DELETE FROM rate_limits WHERE key = ? AND created_at < ?').bind(key, now - windowS).run();
  const [, counted] = await env.DB.batch([
    env.DB.prepare('INSERT INTO rate_limits (key, created_at, expires_at) VALUES (?, ?, ?)').bind(key, now, now + windowS),
    env.DB.prepare('SELECT COUNT(*) AS n FROM rate_limits WHERE key = ? AND created_at >= ?').bind(key, now - windowS),
  ]);
  return Number(counted?.results?.[0]?.n ?? 0);
}

// True when `key` has already been hit `max` times in the last `windowS`
// seconds. A hit that gets refused is taken back out, so hammering a capped
// route can't keep it capped forever. On a D1 error it refuses (fail-closed),
// so an outage never opens login, code guessing or auth routes to unlimited
// tries. Only a caller that passes { failOpen: true } (the mail caps, where a
// refusal would just skip a real person's signup or reset email) lets the
// request through on an error.
export async function overLimit(env, key, max, windowS, { failOpen = false } = {}) {
  try {
    const n = await hitCount(env, key, windowS);
    if (n <= max) return false;
    await dropNewest(env, key);
    return true;
  } catch (e) {
    console.error('rate_limits overLimit failed:', (e && e.message) || e);
    return !failOpen;
  }
}

// Removes the newest hit for a key: a refused hit, or a try that turned out
// to be a correct password or code.
export async function dropNewest(env, key) {
  try {
    await env.DB.prepare('DELETE FROM rate_limits WHERE rowid IN (SELECT rowid FROM rate_limits WHERE key = ? ORDER BY rowid DESC LIMIT 1)').bind(key).run();
  } catch (e) {
    console.error('rate_limits dropNewest failed:', (e && e.message) || e);
  }
}

// A caller's network, for rate-limit keys: an IPv4 address as is, an IPv6
// address cut to its /64 (one home or phone network), so hopping between
// addresses inside one network doesn't hand out a fresh allowance each time.
export function ipKey(request) {
  const ip = (request.headers.get('CF-Connecting-IP') || 'unknown').toLowerCase();
  if (!ip.includes(':')) return ip;
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return groups.slice(0, 4).map(g => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

// The network as it is stored in rate-limit keys: an HMAC of ipKey() under the
// Worker's JWT secret, never the raw address. Same network, same key, and the
// stored rows can't be turned back into addresses without the secret.
const enc = new TextEncoder();
export async function netKey(env, request) {
  if (!env.JWT_SECRET) throw new Error('JWT_SECRET is not set');
  const secret = String(env.JWT_SECRET);
  const k = await crypto.subtle.importKey('raw', enc.encode('ratelimit-ip:' + secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(ipKey(request))));
  return 'n' + [...sig.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join('');
}
