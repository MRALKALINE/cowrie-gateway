'use strict';
const pool = require('./db');

/* ─── result helpers ─── */
const d  = (r) => (r.rows[0] ? r.rows[0].data : null);
const da = (r) => r.rows.map((x) => x.data);

/* ─── merchants ─── */
const merchants = {
  async all()               { return da(await pool.query('SELECT data FROM merchants')); },
  async byId(id)            { return d(await pool.query('SELECT data FROM merchants WHERE id=$1', [id])); },
  async byEmail(email)      { return d(await pool.query('SELECT data FROM merchants WHERE lower(email)=lower($1)', [email])); },
  async byPublicKey(k)      { return d(await pool.query('SELECT data FROM merchants WHERE public_key=$1', [k])); },
  async bySecretKey(k)      { return d(await pool.query('SELECT data FROM merchants WHERE secret_key=$1', [k])); },
  async byLivePublicKey(k)  { return d(await pool.query('SELECT data FROM merchants WHERE live_public_key=$1', [k])); },
  async byLiveSecretKey(k)  { return d(await pool.query('SELECT data FROM merchants WHERE live_secret_key=$1', [k])); },
  async insert(m) {
    await pool.query(
      'INSERT INTO merchants (id,email,public_key,secret_key,live_public_key,live_secret_key,data) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)',
      [m.id, m.email, m.publicKey, m.secretKey, m.livePublicKey || null, m.liveSecretKey || null, JSON.stringify(m)],
    );
    return m;
  },
  async update(m) {
    await pool.query(
      'UPDATE merchants SET data=$1::jsonb, email=$2, public_key=$3, secret_key=$4, live_public_key=$5, live_secret_key=$6 WHERE id=$7',
      [JSON.stringify(m), m.email, m.publicKey, m.secretKey, m.livePublicKey || null, m.liveSecretKey || null, m.id],
    );
    return m;
  },
  async del(id) { await pool.query('DELETE FROM merchants WHERE id=$1', [id]); },
};

/* ─── charges ─── */
const charges = {
  async all() {
    return da(await pool.query("SELECT data FROM charges ORDER BY (data->>'createdAt')::bigint DESC"));
  },
  async byReference(ref) { return d(await pool.query('SELECT data FROM charges WHERE reference=$1', [ref])); },
  /* Indexed lookup — the old code loaded every charge for the merchant and
     scanned it in JavaScript. */
  async byIdempotencyKey(merchantId, key, mode) {
    return d(await pool.query(
      `SELECT data FROM charges
        WHERE merchant_id=$1
          AND data->>'idempotencyKey' = $2
          AND COALESCE(data->>'mode','test') = $3
        LIMIT 1`,
      [merchantId, key, mode],
    ));
  },
  async forMerchant(id) {
    return da(await pool.query(
      "SELECT data FROM charges WHERE merchant_id=$1 ORDER BY (data->>'createdAt')::bigint DESC",
      [id],
    ));
  },
  /* MCASH's IPN echoes only the per-attempt identifier we sent it, so this is
     the sole path from an IPN back to the charge it settles. */
  async byMcashRef(ref) {
    return d(await pool.query(
      "SELECT data FROM charges WHERE data->>'mcashRef' = $1 LIMIT 1",
      [ref],
    ));
  },
  /* Open pay-link charges — candidates for matching an incoming MCASH
     payment notification by amount. */
  async pendingPaylink() {
    return da(await pool.query(
      `SELECT data FROM charges
        WHERE data->>'status' = 'pending'
          AND data->>'mcashPaylink' = 'true'
        ORDER BY (data->>'createdAt')::bigint DESC
        LIMIT 50`,
    ));
  },
  async insert(c) {
    await pool.query(
      'INSERT INTO charges (reference,merchant_id,data) VALUES ($1,$2,$3::jsonb)',
      [c.reference, c.merchantId, JSON.stringify(c)],
    );
    return c;
  },
  /* Charges have two concurrent writers: the checkout polls every few seconds
     and Nalopay's callback arrives independently. Both load their own copy and
     write the whole document back, so without a guard a stale poll can undo a
     callback that had already marked the charge paid.

     Each write carries the version it read and only lands if that is still the
     version in the row. A caller whose write is rejected has stale data.
     Returns null on conflict so callers can reload and retry. */
  async update(c) {
    const expected = Number(c.version) || 0;
    const next = { ...c, version: expected + 1 };
    const r = await pool.query(
      `UPDATE charges SET data=$1::jsonb
         WHERE reference=$2
           AND COALESCE((data->>'version')::int, 0) = $3
       RETURNING data`,
      [JSON.stringify(next), c.reference, expected],
    );
    if (!r.rows[0]) return null;        // someone else wrote first
    c.version = next.version;
    return c;
  },

  /* Escape hatch for writes that must land regardless of version — admin
     corrections and bulk operations, never the payment path. */
  async forceUpdate(c) {
    await pool.query('UPDATE charges SET data=$1::jsonb WHERE reference=$2', [JSON.stringify(c), c.reference]);
    return c;
  },
  /* Charges whose assigned account belongs to this agent, newest first. */
  async forAgent(agentId, limit = 300) {
    return da(await pool.query(
      `SELECT data FROM charges WHERE data->'bankAccount'->>'agentId' = $1
        ORDER BY (data->>'createdAt')::bigint DESC LIMIT $2`,
      [agentId, limit],
    ));
  },
  async clearAll() {
    await pool.query('DELETE FROM charges');
  },
  async clearByMode(mode) {
    await pool.query("DELETE FROM charges WHERE data->>'mode'=$1 OR ($1='test' AND data->>'mode' IS NULL)", [mode]);
  },
  async clearForMerchant(merchantId) {
    await pool.query('DELETE FROM charges WHERE merchant_id=$1', [merchantId]);
  },
  async delByReference(ref) {
    await pool.query('DELETE FROM charges WHERE reference=$1', [ref]);
  },
  async clearForMerchantByMode(merchantId, mode) {
    await pool.query(
      "DELETE FROM charges WHERE merchant_id=$1 AND (data->>'mode'=$2 OR ($2='test' AND data->>'mode' IS NULL))",
      [merchantId, mode],
    );
  },
};

/* ─── events ─── */
const events = {
  async forMerchant(id) {
    return da(await pool.query(
      "SELECT data FROM events WHERE merchant_id=$1 ORDER BY (data->>'createdAt')::bigint DESC",
      [id],
    ));
  },
  async insert(e) {
    await pool.query(
      'INSERT INTO events (id,merchant_id,data) VALUES ($1,$2,$3::jsonb)',
      [e.id, e.merchantId, JSON.stringify(e)],
    );
    return e;
  },
  async update() { /* no-op */ },
  async clearForMerchant(id) { await pool.query('DELETE FROM events WHERE merchant_id=$1', [id]); },
};

/* ─── payouts ─── */
const payouts = {
  async all() {
    return da(await pool.query("SELECT data FROM payouts ORDER BY (data->>'createdAt')::bigint DESC"));
  },
  async byId(id) { return d(await pool.query('SELECT data FROM payouts WHERE id=$1', [id])); },
  async forMerchant(id) {
    return da(await pool.query(
      "SELECT data FROM payouts WHERE merchant_id=$1 ORDER BY (data->>'createdAt')::bigint DESC",
      [id],
    ));
  },
  async insert(p) {
    await pool.query(
      'INSERT INTO payouts (id,merchant_id,data) VALUES ($1,$2,$3::jsonb)',
      [p.id, p.merchantId, JSON.stringify(p)],
    );
    return p;
  },
  async update(p) {
    await pool.query('UPDATE payouts SET data=$1::jsonb WHERE id=$2', [JSON.stringify(p), p.id]);
    return p;
  },
  async clearForMerchant(id) { await pool.query('DELETE FROM payouts WHERE merchant_id=$1', [id]); },
};

/* ─── partner withdrawals ─── */
const partnerPayouts = {
  async all() {
    return da(await pool.query("SELECT data FROM partner_payouts ORDER BY (data->>'createdAt')::bigint DESC"));
  },
  async byId(id) { return d(await pool.query('SELECT data FROM partner_payouts WHERE id=$1', [id])); },
  async forMerchant(id) {
    return da(await pool.query(
      "SELECT data FROM partner_payouts WHERE merchant_id=$1 ORDER BY (data->>'createdAt')::bigint DESC",
      [id],
    ));
  },
  async insert(p) {
    await pool.query(
      'INSERT INTO partner_payouts (id,merchant_id,data) VALUES ($1,$2,$3::jsonb)',
      [p.id, p.merchantId, JSON.stringify(p)],
    );
    return p;
  },
  async update(p) {
    await pool.query('UPDATE partner_payouts SET data=$1::jsonb WHERE id=$2', [JSON.stringify(p), p.id]);
    return p;
  },
  async clearForMerchant(id) { await pool.query('DELETE FROM partner_payouts WHERE merchant_id=$1', [id]); },
};

/* ─── settlements ─── */
const settlements = {
  async all() {
    return da(await pool.query("SELECT data FROM settlements ORDER BY (data->>'createdAt')::bigint DESC"));
  },
  async insert(s) {
    await pool.query('INSERT INTO settlements (id,data) VALUES ($1,$2::jsonb)', [s.id, JSON.stringify(s)]);
    return s;
  },
  async update(s) {
    await pool.query('UPDATE settlements SET data=$1::jsonb WHERE id=$2', [JSON.stringify(s), s.id]);
    return s;
  },
};

/* ─── pending email verifications ─── */
const verifications = {
  async set(email, otp, data, expiresAt) {
    await pool.query(
      `INSERT INTO pending_verifications (email,otp,data,expires_at) VALUES (lower($1),$2,$3::jsonb,$4)
       ON CONFLICT (email) DO UPDATE SET otp=$2, data=$3::jsonb, expires_at=$4`,
      [email, otp, JSON.stringify(data), expiresAt],
    );
  },
  async get(email) {
    const r = await pool.query('SELECT * FROM pending_verifications WHERE email=lower($1)', [email]);
    return r.rows[0] || null;
  },
  async del(email) {
    await pool.query('DELETE FROM pending_verifications WHERE email=lower($1)', [email]);
  },
};

/* ─── support messages ─── */
const support = {
  async forMerchant(merchantId) {
    return da(await pool.query(
      "SELECT data FROM support_messages WHERE merchant_id=$1 ORDER BY (data->>'createdAt')::bigint ASC",
      [merchantId],
    ));
  },
  async all() {
    return da(await pool.query(
      "SELECT data FROM support_messages ORDER BY (data->>'createdAt')::bigint ASC",
    ));
  },
  async insert(m) {
    await pool.query(
      'INSERT INTO support_messages (id,merchant_id,data) VALUES ($1,$2,$3::jsonb)',
      [m.id, m.merchantId, JSON.stringify(m)],
    );
    return m;
  },
  /* Marks every message from the other party as read, in one statement rather
     than a read-modify-write per row. */
  async markRead(merchantId, from, at) {
    await pool.query(
      `UPDATE support_messages
          SET data = jsonb_set(data, '{readAt}', to_jsonb($3::bigint))
        WHERE merchant_id = $1
          AND data->>'from' = $2
          AND (data->>'readAt') IS NULL`,
      [merchantId, from, at],
    );
  },
  async clearForMerchant(merchantId) {
    await pool.query('DELETE FROM support_messages WHERE merchant_id=$1', [merchantId]);
  },
};

/* ─── admins ─── */
const admins = {
  async all()          { return da(await pool.query('SELECT data FROM admins ORDER BY email')); },
  async byEmail(email) { return d(await pool.query('SELECT data FROM admins WHERE email=lower($1)', [email])); },
  async count()        { return Number((await pool.query('SELECT COUNT(*)::int AS n FROM admins')).rows[0].n); },
  async upsert(a) {
    await pool.query(
      'INSERT INTO admins (email,data) VALUES (lower($1),$2::jsonb) ON CONFLICT (email) DO UPDATE SET data=$2::jsonb',
      [a.email, JSON.stringify(a)],
    );
    return a;
  },
  async del(email) { await pool.query('DELETE FROM admins WHERE email=lower($1)', [email]); },
};

/* ─── platform settings ─── */
const settings = {
  async get(key) {
    return d(await pool.query('SELECT data FROM platform_settings WHERE key=$1', [key]));
  },
  async set(key, data) {
    await pool.query(
      'INSERT INTO platform_settings (key,data) VALUES ($1,$2::jsonb) ON CONFLICT (key) DO UPDATE SET data=$2::jsonb',
      [key, JSON.stringify(data)],
    );
  },
};

/* backward-compat stubs */
async function persist() {}
async function load() {}

/* ─── MCASH payment notifications ───
   One row per IPN, written the moment it arrives. Previously an array inside
   platform_settings, where the webhook, the reconciler and the admin apply
   route all did read-modify-write on the whole blob — two concurrent writers
   could silently drop a payment record, which killed its auto-confirmation. */
const mcashIpns = {
  async insert(r) {
    await pool.query(
      'INSERT INTO mcash_ipns (id, data) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO NOTHING',
      [r.id, JSON.stringify(r)],
    );
    return r;
  },
  async update(r) {
    await pool.query('UPDATE mcash_ipns SET data=$2::jsonb WHERE id=$1', [r.id, JSON.stringify(r)]);
    return r;
  },
  async byId(id) {
    return d(await pool.query('SELECT data FROM mcash_ipns WHERE id=$1', [id]));
  },
  async byTransactionId(txId) {
    return d(await pool.query(
      "SELECT data FROM mcash_ipns WHERE data->>'transactionId' = $1 LIMIT 1", [txId],
    ));
  },
  async recent(limit = 200) {
    return da(await pool.query(
      "SELECT data FROM mcash_ipns ORDER BY (data->>'at')::bigint DESC LIMIT $1", [limit],
    ));
  },
  /* Verified, successful, not yet applied to any charge. */
  async unclaimed() {
    return da(await pool.query(
      `SELECT data FROM mcash_ipns
        WHERE data->>'verified' = 'true'
          AND data->>'matchedReference' IS NULL
        ORDER BY (data->>'at')::bigint DESC
        LIMIT 500`,
    ));
  },
};

/* ─── Agents ───
   patch() reads the row FOR UPDATE inside a transaction, so an admin approving
   and the agent flipping their online switch at the same moment cannot undo
   each other. fn may return false to change nothing. */
const agents = {
  async all() { return da(await pool.query("SELECT data FROM agents ORDER BY (data->>'createdAt')::bigint DESC")); },
  async byId(id) { return d(await pool.query('SELECT data FROM agents WHERE id=$1', [id])); },
  async byEmail(email) { return d(await pool.query('SELECT data FROM agents WHERE lower(email)=lower($1)', [email])); },
  async insert(a) {
    const r = await pool.query(
      'INSERT INTO agents (id, email, data) VALUES ($1, $2, $3::jsonb) ON CONFLICT DO NOTHING RETURNING id',
      [a.id, a.email, JSON.stringify(a)],
    );
    return r.rowCount === 1;
  },
  /* Approved and switched online: the only agents whose accounts checkout uses. */
  async live() {
    return da(await pool.query("SELECT data FROM agents WHERE data->>'status'='approved' AND data->>'online'='true'"));
  },
  async patch(id, fn) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const r = await client.query('SELECT data FROM agents WHERE id=$1 FOR UPDATE', [id]);
      if (!r.rows[0]) { await client.query('ROLLBACK'); return null; }
      const a = r.rows[0].data;
      if ((await fn(a)) === false) { await client.query('ROLLBACK'); return a; }
      a.updatedAt = Date.now();
      await client.query('UPDATE agents SET data=$2::jsonb WHERE id=$1', [id, JSON.stringify(a)]);
      await client.query('COMMIT');
      return a;
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally { client.release(); }
  },
};

/* ─── Transfer receipt screenshots ─── one per charge, replaced only while
   the payer has not yet said they paid (the route enforces that). */
const receipts = {
  async save(reference, mime, buf) {
    await pool.query(
      `INSERT INTO transfer_receipts (reference, mime, image, created_at) VALUES ($1, $2, $3, $4)
       ON CONFLICT (reference) DO UPDATE SET mime=EXCLUDED.mime, image=EXCLUDED.image, created_at=EXCLUDED.created_at`,
      [reference, mime, buf, Date.now()],
    );
  },
  async get(reference) {
    const r = await pool.query('SELECT mime, image, created_at FROM transfer_receipts WHERE reference=$1', [reference]);
    return r.rows[0] ? { mime: r.rows[0].mime, image: r.rows[0].image, createdAt: Number(r.rows[0].created_at) } : null;
  },
};

module.exports = { load, persist, merchants, charges, events, payouts, partnerPayouts, settlements, verifications, settings, admins, support, mcashIpns, receipts, agents };
