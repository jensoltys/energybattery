-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 the Energy Battery authors. See LICENSE.
-- 0006_auth_kit.sql: the counting table for src/lib/auth-kit.js (login lockout
-- and the signed-in password confirm cap). One row per counted try. Keys never
-- hold a raw email or IP (both are peppered hashes). Rows older than a day are
-- swept by the kit itself; nothing else reads or writes this table.
CREATE TABLE IF NOT EXISTS auth_hits (
  key TEXT NOT NULL,
  ts  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_hits_key_ts ON auth_hits (key, ts);
CREATE INDEX IF NOT EXISTS auth_hits_ts ON auth_hits (ts);
