'use strict';
const express = require('express');
const crypto = require('crypto');
const store = require('../lib/store');
const cfg = require('../lib/config');
const payments = require('../lib/payments');
const nalopay = require('../lib/nalopay');
const mcash = require('../lib/mcash');
const webhooks = require('../lib/webhooks');
const { sendAgentApplicationAlert, sendAgentDecision, sendAgentPaymentAlert, sendOtp, sendKycApproved, sendKycRejected, sendPendingTransferAlert, sendDepositAlert, sendMerchantDepositNotice, sendPayoutRequestAlert, sendPartnerPayoutAlert, sendSupportMessageAlert, sendSupportReplyNotice } = require('../lib/email');
const fx = require('../lib/fx');
const fees = require('../lib/fees');
const partners = require('../lib/partners');
const { toGhsMinor } = fx;
const {
  merchantId, apiKey, genId, hashPassword, verifyPassword, signToken, verifyToken,
} = require('../lib/util');
const { findAdmin, setPassword, listAdmins, removeAdmin } = require('../lib/admins');
const cloudinary = require('../lib/cloudinary');

const router = express.Router();

/* Returns all admin recipient emails as an array (supports comma-separated ADMIN_EMAIL) */
/* Alert recipients. Two lists had drifted apart: who can sign in (the `admins`
   table) and who gets notified (ADMIN_EMAIL). Adding an admin account did not
   subscribe them to anything, so a new admin silently received no alerts.
   Every admin account is now a recipient, with ADMIN_EMAIL still honoured for
   addresses that should be notified without having a login.

   Addresses are validated before use: one undeliverable recipient — the
   generated admin@…​.local fallback, say — can make the provider reject the
   whole message and take the real recipients down with it. */
const DELIVERABLE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function adminEmails() {
  const fromEnv = String(process.env.ADMIN_EMAIL || cfg.ADMIN_EMAIL || '').split(',');
  let fromAccounts = [];
  try {
    fromAccounts = (await store.admins.all()).map((a) => a.email);
  } catch (e) {
    console.warn(`[alerts] Could not read admin accounts: ${e.message}`);
  }
  return [...new Set([...fromEnv, ...fromAccounts].map((e) => String(e || '').trim().toLowerCase()))]
    .filter((e) => DELIVERABLE.test(e) && !e.endsWith('.local'));
}

/* ── rate limiters ──
   The implementation lives in lib/ratelimit so the hosted partner links, which
   are routed outside /api, are capped by the same one. */
const { rateLimit } = require('../lib/ratelimit');
const globalLimiter = rateLimit({ windowMs: 60_000, max: 200 }); // all routes
const authLimiter   = rateLimit({ windowMs: 60_000, max: 10  }); // login / register
const chargeLimiter = rateLimit({ windowMs: 60_000, max: 60  }); // charge creation
const payLimiter    = rateLimit({ windowMs: 60_000, max: 20  }); // payment actions
/* The Nalopay callback is unauthenticated and every call makes us hit their
   API to verify the status, so an unbounded flood becomes an amplifier
   against our own gateway account as well as this server. */
const webhookLimiter = rateLimit({ windowMs: 60_000, max: 120 });
/* Each support message writes a row and can trigger an email. */
const supportLimiter = rateLimit({ windowMs: 60_000, max: 12  });
/* KYC accepts megabytes of base64 per submission. */
const kycLimiter     = rateLimit({ windowMs: 60_000, max: 5   });
/* Blanket cap on authenticated writes so one compromised session cannot
   hammer the database. Generous enough not to interrupt real use. */
const writeLimiter   = rateLimit({ windowMs: 60_000, max: 90  });

router.use(globalLimiter);

const ah = (fn) => (req, res, next) => fn(req, res, next).catch(next);

/* Hosted checkout link for a charge. Built from the forwarded proto/host so it
   is correct behind Render's proxy. */
function checkoutUrlFor(req, charge) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  return `${proto}://${req.get('host')}/checkout?reference=${encodeURIComponent(charge.reference)}`;
}

function publicMerchant(m) {
  const { passwordHash, ...rest } = m;
  return rest;
}

/* `new URL()` alone accepts javascript:, data:, file: and ftp:. These values
   are rendered as clickable links in the admin console, so the scheme must be
   restricted here — the dashboard's client-side check is bypassed by any
   merchant calling the API directly with their own token. */
function assertWebUrl(url, field = 'url') {
  let parsed;
  try { parsed = new URL(url); }
  catch { const e = new Error(`${field} must be a valid absolute URL.`); e.status = 400; throw e; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const e = new Error(`${field} must start with http:// or https://`); e.status = 400; throw e;
  }
  return parsed;
}

/* ── middleware ── */
async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = token && verifyToken(token);
    const merchant = payload && await store.merchants.byId(payload.sub);
    if (!merchant) { const e = new Error('Unauthorized'); e.status = 401; return next(e); }
    /* A deactivated merchant is deliberately let through. Refusing the session
       outright left them with a bare error and no way to learn why, so they
       can now sign in, see the reason and read their own records. Anything
       that moves money is stopped by requireActive below. */
    req.merchant = merchant;
    req.mode = (req.headers['x-cowrie-mode'] === 'live') ? 'live' : 'test';
    next();
  } catch (e) { next(e); }
}

/* Blocks anything that moves money or changes settings for a deactivated
   merchant. requireAuth now lets them in so they can read their records and
   see why; this is what actually enforces the deactivation. */
function requireActive(req, res, next) {
  if (req.merchant && req.merchant.locked) {
    const e = new Error(req.merchant.lockReason
      ? `Your account has been deactivated: ${req.merchant.lockReason}`
      : 'Your account has been deactivated. Please contact support.');
    e.status = 403; return next(e);
  }
  next();
}

async function resolveMerchantByKey(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const bearer = header.startsWith('Bearer ') ? header.slice(7) : null;
    const key = req.headers['x-public-key'] || (req.body && req.body.public_key) || bearer;
    if (!key) { const e = new Error('Invalid or missing API key'); e.status = 401; return next(e); }

    const isLive = key.includes('_live_');
    let merchant;
    if (isLive) {
      merchant = await store.merchants.byLivePublicKey(key) || await store.merchants.byLiveSecretKey(key);
    } else {
      merchant = await store.merchants.byPublicKey(key) || await store.merchants.bySecretKey(key);
    }
    if (!merchant) { const e = new Error('Invalid or missing API key'); e.status = 401; return next(e); }
    if (merchant.locked) { const e = new Error('This account has been locked.'); e.status = 403; return next(e); }
    /* Live keys are issued at registration, and mode was taken purely from the
       key prefix — so an unverified merchant could collect real money simply by
       using their live key, bypassing the KYC gate the dashboard enforces on
       the mode switch. Verification is the point at which a merchant is allowed
       real funds, so it is checked here too. */
    if (isLive && merchant.kycStatus !== 'approved') {
      const e = new Error('Live payments require a verified account. Complete verification in your dashboard, or use your test keys.');
      e.status = 403; return next(e);
    }
    req.merchant = merchant;
    req.mode = isLive ? 'live' : 'test';
    next();
  } catch (e) { next(e); }
}

async function loadCharge(req, res, next) {
  try {
    const charge = await store.charges.byReference(req.params.reference);
    if (!charge) { const e = new Error('Unknown charge reference.'); e.status = 404; return next(e); }
    req.charge = charge; next();
  } catch (e) { next(e); }
}

/* ====================== Auth (merchant) ====================== */

/* Step 1 — send OTP */
router.post('/auth/register', authLimiter, ah(async (req, res) => {
  const { businessName, email, password } = req.body || {};
  if (!businessName || !email || !password) {
    const e = new Error('businessName, email and password are required.'); e.status = 400; throw e;
  }
  if (String(password).length < 8) {
    const e = new Error('password must be at least 8 characters.'); e.status = 400; throw e;
  }
  if (await store.merchants.byEmail(email)) {
    const e = new Error('An account with this email already exists.'); e.status = 409; throw e;
  }

  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const expiresAt = Date.now() + 15 * 60 * 1000;

  await store.verifications.set(email, otp, {
    businessName,
    email,
    passwordHash: hashPassword(password),
    publicKey:      apiKey('public',  'test'),
    secretKey:      apiKey('secret',  'test'),
    livePublicKey:  apiKey('public',  'live'),
    liveSecretKey:  apiKey('secret',  'live'),
    webhookSecret: 'whsec_' + apiKey('secret', 'test').slice(16),
  }, expiresAt);

  await sendOtp(email, otp, businessName);

  res.status(202).json({
    status: 'verify_email',
    email,
    message: 'Check your email for a 6-digit verification code.',
  });
}));

/* Step 2 — verify OTP and create account */
router.post('/auth/verify-email', authLimiter, ah(async (req, res) => {
  const { email, otp } = req.body || {};
  if (!email || !otp) {
    const e = new Error('email and otp are required.'); e.status = 400; throw e;
  }

  const pending = await store.verifications.get(email);
  if (!pending) {
    const e = new Error('No pending verification for this email. Please register again.'); e.status = 404; throw e;
  }
  if (Date.now() > pending.expires_at) {
    await store.verifications.del(email);
    const e = new Error('Verification code expired. Please register again.'); e.status = 410; throw e;
  }
  if (pending.otp !== String(otp).replace(/\D/g, '')) {
    const e = new Error('Incorrect verification code.'); e.status = 400; throw e;
  }
  if (await store.merchants.byEmail(email)) {
    await store.verifications.del(email);
    const e = new Error('An account with this email already exists.'); e.status = 409; throw e;
  }

  const pd = pending.data;
  const merchant = await store.merchants.insert({
    id: merchantId(),
    businessName: pd.businessName,
    email: pd.email,
    passwordHash: pd.passwordHash,
    publicKey:     pd.publicKey,
    secretKey:     pd.secretKey,
    livePublicKey: pd.livePublicKey,
    liveSecretKey: pd.liveSecretKey,
    webhookSecret: pd.webhookSecret,
    webhookUrl: null,
    demo: false,
    createdAt: Date.now(),
  });
  await store.verifications.del(email);

  const token = signToken({ sub: merchant.id, exp: Date.now() + cfg.TOKEN_TTL_MS });
  res.status(201).json({ token, merchant: publicMerchant(merchant) });
}));

/* Resend OTP */
router.post('/auth/resend-otp', authLimiter, ah(async (req, res) => {
  const { email } = req.body || {};
  if (!email) { const e = new Error('email is required.'); e.status = 400; throw e; }

  const pending = await store.verifications.get(email);
  if (!pending) { const e = new Error('No pending verification found. Please register again.'); e.status = 404; throw e; }

  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const expiresAt = Date.now() + 15 * 60 * 1000;
  await store.verifications.set(email, otp, pending.data, expiresAt);
  await sendOtp(email, otp, pending.data.businessName);

  res.json({ status: 'verify_email', email, message: 'A new code has been sent to your email.' });
}));

/* Forgot password — step 1: request reset code */
router.post('/auth/forgot-password', authLimiter, ah(async (req, res) => {
  const lc = String(req.body?.email || '').trim().toLowerCase();
  if (!lc || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(lc)) {
    const e = new Error('Enter a valid email address.'); e.status = 400; throw e;
  }
  const merchant = await store.merchants.byEmail(lc);
  if (merchant) {
    const otp = String(Math.floor(100000 + Math.random() * 900000));
    const key = '__reset__' + lc;
    await store.verifications.set(key, otp, { type: 'reset', email: lc }, Date.now() + 15 * 60 * 1000);
    /* A send failure must not change the response. Awaiting this unguarded
       meant an email outage (a provider quota, say) turned a known address
       into a 500 while an unknown one still returned 200 — which tells an
       attacker exactly which addresses have accounts, defeating the identical
       message below. The code is already stored, so a retry once mail is
       working will deliver it. */
    try {
      await sendOtp(lc, otp, merchant.businessName);
    } catch (err) {
      console.error(`[reset] Could not send reset code to ${lc}: ${err.message}`);
    }
  }
  // Always respond the same way to prevent email enumeration
  res.json({ message: 'If an account exists for that email, a reset code has been sent.' });
}));

/* Forgot password — step 1b: verify OTP only (no password change yet) */
router.post('/auth/verify-reset-otp', authLimiter, ah(async (req, res) => {
  const { email, otp } = req.body || {};
  const lc = String(email || '').trim().toLowerCase();
  if (!lc || !otp) { const e = new Error('email and otp are required.'); e.status = 400; throw e; }
  const key = '__reset__' + lc;
  const pending = await store.verifications.get(key);
  if (!pending || pending.otp !== String(otp).trim() || Date.now() > Number(pending.expires_at)) {
    const e = new Error('Invalid or expired reset code.'); e.status = 400; throw e;
  }
  res.json({ ok: true });
}));

/* Forgot password — step 2: verify code + set new password */
router.post('/auth/reset-password', authLimiter, ah(async (req, res) => {
  const { email, otp, password } = req.body || {};
  const lc = String(email || '').trim().toLowerCase();
  if (!lc || !otp || !password) {
    const e = new Error('email, otp and password are required.'); e.status = 400; throw e;
  }
  if (String(password).length < 8) {
    const e = new Error('Password must be at least 8 characters.'); e.status = 400; throw e;
  }
  const key = '__reset__' + lc;
  const pending = await store.verifications.get(key);
  if (!pending || pending.otp !== String(otp).trim() || Date.now() > Number(pending.expires_at)) {
    const e = new Error('Invalid or expired reset code.'); e.status = 400; throw e;
  }
  const merchant = await store.merchants.byEmail(lc);
  if (!merchant) { const e = new Error('Account not found.'); e.status = 404; throw e; }
  merchant.passwordHash = hashPassword(password);
  await store.merchants.update(merchant);
  await store.verifications.del(key);
  res.json({ message: 'Password updated. Please sign in.' });
}));

/* Login */
router.post('/auth/login', authLimiter, ah(async (req, res) => {
  const { email, password, remember } = req.body || {};
  const merchant = email && await store.merchants.byEmail(email);
  if (!merchant || !verifyPassword(password || '', merchant.passwordHash)) {
    const e = new Error('Invalid email or password.'); e.status = 401; throw e;
  }
  /* Deactivated accounts may sign in. The dashboard reads `locked` and
     `lockReason` from the merchant below and shows why; blocking here told
     them nothing and gave them nowhere to look. */
  const ttl = remember ? cfg.REMEMBER_TTL_MS : cfg.TOKEN_TTL_MS;
  const token = signToken({ sub: merchant.id, exp: Date.now() + ttl });
  res.json({ token, merchant: publicMerchant(merchant) });
}));

router.get('/me', requireAuth, (req, res) => {
  res.json({ merchant: publicMerchant(req.merchant) });
});

/* Which processor actually collects the money. The admin's explicit toggle
   wins; otherwise MCASH is preferred whenever it has credentials, with
   Nalopay as the fallback so old deployments keep working unchanged. */
async function activeProvider() {
  const gs = (await store.settings.get('gateways')) || {};
  if (gs.activeGateway === 'nalopay') return 'nalopay';
  if (gs.activeGateway === 'mcash') return 'mcash';
  /* The pay-link needs no keys, so MCASH is usable — and the default —
     even with nothing configured. */
  return (mcash.configured() || mcash.sandboxConfigured() || mcash.paylinkUrl()) ? 'mcash' : 'nalopay';
}

/* Public config — tells the checkout whether a gateway is wired up and which
   provider it is (the MCASH flow is a hosted redirect, so the checkout skips
   the phone-number step). MCASH_TEST_MODE / NALOPAY_TEST_MODE force the
   test banner on. */
router.get('/info', ah(async (req, res) => {
  const provider = await activeProvider();
  const testMode = provider === 'mcash'
    ? ((!mcash.configured() && !mcash.paylinkUrl()) || process.env.MCASH_TEST_MODE === 'true')
    : (!nalopay.configured() || process.env.NALOPAY_TEST_MODE === 'true');
  /* paylink tells the checkout live payments go through the static MCASH
     pay-link (momo only, manual confirmation) rather than hosted checkout. */
  const paylink = provider === 'mcash' && !mcash.configured() && !!mcash.paylinkUrl();
  res.json({ testMode, provider, paylink });
}));

router.put('/me/webhook', writeLimiter, requireAuth, requireActive, ah(async (req, res) => {
  const { url } = req.body || {};
  if (url) assertWebUrl(url, 'webhook url');
  req.merchant.webhookUrl = url || null;
  await store.merchants.update(req.merchant);
  res.json({ merchant: publicMerchant(req.merchant) });
}));

router.put('/me/website', writeLimiter, requireAuth, requireActive, ah(async (req, res) => {
  const { url } = req.body || {};
  if (url) assertWebUrl(url, 'website url');
  req.merchant.websiteUrl = url || null;
  await store.merchants.update(req.merchant);
  res.json({ merchant: publicMerchant(req.merchant) });
}));

router.get('/transactions', requireAuth, ah(async (req, res) => {
  const all = await store.charges.forMerchant(req.merchant.id);
  const mode = req.mode || 'test';
  const raw = all.filter(c => (c.mode || 'test') === mode);
  const rates = await fx.getRates();
  /* amountGhs / amountNgn are each charge's share of the GHS and NGN balances —
     one of the two is always zero, so the dashboard can total them apart. */
  const transactions = raw.map(c => ({
    ...c,
    amountGhs: fx.toBalanceMinor(c.amount, c.currency, 'GHS', rates),
    amountNgn: fx.toBalanceMinor(c.amount, c.currency, 'NGN', rates),
  }));
  res.json({ transactions });
}));

router.delete('/transactions', writeLimiter, requireAuth, requireActive, ah(async (req, res) => {
  const { mode } = req.query;
  if (mode === 'live' || mode === 'test') {
    await store.charges.clearForMerchantByMode(req.merchant.id, mode);
  } else {
    await store.charges.clearForMerchant(req.merchant.id);
  }
  res.json({ ok: true });
}));

router.get('/events', requireAuth, ah(async (req, res) => {
  res.json({ events: await store.events.forMerchant(req.merchant.id) });
}));

/* ========================= Payment Links ========================= */

router.get('/payment-links', requireAuth, ah(async (req, res) => {
  const all = await store.charges.forMerchant(req.merchant.id);
  const mode = req.mode || 'test';
  const links = all.filter((c) => c.paymentLink && (c.mode || 'test') === mode);
  res.json({ links });
}));

router.post('/payment-links', writeLimiter, requireAuth, requireActive, chargeLimiter, ah(async (req, res) => {
  const { amount, currency, email, description, openAmount } = req.body || {};
  const isOpen = Boolean(openAmount);
  const amountMinor = isOpen ? 0 : Math.round(Number(amount) * 100);
  if (!isOpen && (!amountMinor || amountMinor < 100)) {
    const e = new Error('Enter a valid amount (minimum 1).'); e.status = 400; throw e;
  }
  const charge = await payments.createCharge(req.merchant, {
    amount: amountMinor,
    currency: String(currency || 'GHS').toUpperCase(),
    email: String(email || '').trim() || null,
    metadata: { description: String(description || '').trim() },
    openAmount: isOpen,
  });
  charge.mode = req.mode || 'test';
  charge.paymentLink = true;
  await store.charges.update(charge);
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const checkoutUrl = `${proto}://${req.get('host')}/checkout?reference=${charge.reference}`;
  res.status(201).json({ charge, checkoutUrl });
}));

router.post('/charges/:reference/set-amount', payLimiter, loadCharge, ah(async (req, res) => {
  const charge = req.charge;
  if (!charge.openAmount) { const e = new Error('This charge has a fixed amount.'); e.status = 400; throw e; }
  if (charge.status !== 'pending') { const e = new Error('Charge is no longer pending.'); e.status = 409; throw e; }

  /* NOTE: this endpoint takes MAJOR units (what the shopper types, e.g. 50 for
     GHS 50) while POST /charges takes MINOR units. Different callers, kept
     deliberately — the checkout form posts what was typed.

     Number('Infinity') and Number('1e400') both survive the old
     `!amount || amount < 100` check, and JSON.stringify then writes Infinity
     out as null, leaving a charge with a null amount. Validate the input
     before scaling it, not after. */
  const major = Number(req.body.amount);
  if (!Number.isFinite(major) || major < 1 || major > MAX_AMOUNT_MAJOR) {
    const e = new Error(`Enter a valid amount between 1 and ${MAX_AMOUNT_MAJOR.toLocaleString()}.`);
    e.status = 400; throw e;
  }
  charge.amount = Math.round(major * 100);
  /* An open-amount charge has no amount until now, so the fee is computed the
     moment one is chosen — at the rate recorded when the charge was raised,
     not whatever the merchant's rate happens to be by the time the payer
     types a figure. */
  fees.applyFee(charge, charge.feeBps);
  /* The commission was nil while the amount was, so it is worked out at the
     rate attached when the link was followed. */
  partners.recompute(charge);
  charge.updatedAt = Date.now();
  charge.openAmount = false;
  await store.charges.update(charge);
  res.json({ charge });
}));

/* ========================= Charges ========================= */

router.post('/charges', chargeLimiter, resolveMerchantByKey, ah(async (req, res) => {
  const mode = req.mode || 'test';
  const idemKey = req.headers['idempotency-key'] || null;

  /* Fast path: a repeat of a request we have already answered. */
  if (idemKey) {
    const existing = await store.charges.byIdempotencyKey(req.merchant.id, idemKey, mode);
    if (existing) return res.status(200).json({ charge: existing, checkout_url: checkoutUrlFor(req, existing) });
  }

  let charge;
  try {
    charge = await payments.createCharge(req.merchant, { ...(req.body || {}), mode, idempotencyKey: idemKey });
  } catch (err) {
    /* A concurrent request with the same key won the insert. The unique index
       is what actually guarantees idempotency — the check above only saves a
       round trip. 23505 is unique_violation. */
    if (idemKey && err.code === '23505') {
      const existing = await store.charges.byIdempotencyKey(req.merchant.id, idemKey, mode);
      if (existing) return res.status(200).json({ charge: existing, checkout_url: checkoutUrlFor(req, existing) });
    }
    throw err;
  }
  /* A deposit brought in by a partner is tagged here, so the merchant only
     has to append their partner's code to a call they already make.

     An unrecognised code does not fail the deposit — losing a real payment to
     a typo would be far worse than losing the attribution — but it is recorded
     so it shows up in the console instead of vanishing. */
  const code = partners.codeFrom(req.body, req.query);
  let credited = null;
  if (code) {
    const named = partners.byCode(req.merchant, code);
    if (named && named.active !== false) credited = named;
    else charge.partnerCodeUnknown = partners.normaliseCode(code);
  }
  /* No code, or one nobody recognises — fall back to the merchant's own user
     id. Agrah sends metadata.userId on every deposit and knows which partner
     signed each user up, so a mapping held here credits the right person
     without their integration changing at all. */
  if (!credited) {
    credited = partners.byUserId(req.merchant, partners.userIdOf(charge));
  }
  if (credited) partners.attach(charge, credited);
  if (credited || charge.partnerCodeUnknown) await store.charges.update(charge);

  res.status(201).json({ charge, checkout_url: checkoutUrlFor(req, charge) });
}));

router.get('/charges/:reference', loadCharge, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.charge.merchantId);
  const c = req.charge;
  /* A charge reference is a capability: it travels in URLs, browser history and
     anywhere the payer forwards the link. Spreading the whole record handed
     everyone holding one the payer's phone number and email, the gateway's
     order ids, the merchant's metadata and the idempotency key. Only what the
     checkout actually renders is returned. */
  res.json({ charge: {
    reference: c.reference,
    amount: c.amount,                       // what the merchant receives
    feeAmount: c.feeAmount || 0,            // platform fee added on top
    totalAmount: fees.payableAmount(c),     // what the payer is charged
    feeBps: c.feeBps || 0,
    currency: c.currency,
    status: c.status,
    method: c.method,
    openAmount: !!c.openAmount,
    callbackUrl: c.callbackUrl || null,
    nalopayRef: c.nalopayRef || null,   // the checkout uses this to re-verify on return
    mcashRef: c.mcashRef || null,       // same job for the MCASH hosted flow
    mcashPaylink: !!c.mcashPaylink,     // reopening the link resumes polling, which retries the match
    ussdCode: c.ussdCode || null,       // dial-to-approve string, when the network gives one
    failure: c.failure ? { message: c.failure.message } : null,
    auth: c.auth ? { channel: c.auth.channel, network: c.auth.network, brand: c.auth.brand, last4: c.auth.last4 } : null,
    direct: directView(c),              // an Accrue-style payment already started (resume after reload)
    merchantName:    merchant ? merchant.businessName : 'KassifyPay',
    merchantWebsite: merchant ? (merchant.websiteUrl || null) : null,
  }});
}));

/* REMOVED — /method, /authorize and /confirm were survivors of the original
   simulated demo gateway and were never taken out when real money started
   flowing. All three were unauthenticated and settled a charge without any
   payment: /method moved a charge into an "awaiting" state, then /confirm
   marked it paid outright and /authorize accepted any six digits. Anyone
   holding a checkout link could mark their own order paid and trigger the
   merchant's charge.success webhook. Settlement now happens only in
   confirmWithNalopay(), against Nalopay's own record of the payment. */


/* Removed: this handed a working payment key to any unauthenticated caller.
   Integrations picked it up instead of their own key, so their payments were
   collected against the hidden demo account and never appeared in their
   dashboard. Merchants take their keys from /dashboard. */

/* ========================= Admin ========================= */

function requireAdminAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  const payload = token && verifyToken(token);
  if (!payload || payload.role !== 'admin') {
    const e = new Error('Admin access required.'); e.status = 401; return next(e);
  }
  req.adminEmail = payload.email || null;
  next();
}

router.post('/admin/auth/login', authLimiter, ah(async (req, res) => {
  const { email, password } = req.body || {};
  const account = await findAdmin(email, password);
  if (!account) {
    const e = new Error('Invalid admin credentials.'); e.status = 401; throw e;
  }
  const token = signToken({ sub: 'admin', email: account.email, role: 'admin', exp: Date.now() + cfg.TOKEN_TTL_MS });
  res.json({ token, admin: { email: account.email, role: 'admin' } });
}));

/* Admin account management — lets the compromised credentials that used to be
   hardcoded actually be rotated, rather than only removed from source. */
router.get('/admin/admins', requireAdminAuth, ah(async (req, res) => {
  res.json({ admins: await listAdmins() });
}));

router.put('/admin/password', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!(await findAdmin(req.adminEmail, currentPassword))) {
    const e = new Error('Current password is incorrect.'); e.status = 401; throw e;
  }
  await setPassword(req.adminEmail, newPassword);
  res.json({ ok: true });
}));

router.post('/admin/admins', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { email, password } = req.body || {};
  await setPassword(email, password);
  res.status(201).json({ ok: true, email: String(email).trim().toLowerCase() });
}));

router.delete('/admin/admins/:email', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const target = String(req.params.email || '').trim().toLowerCase();
  if (target === String(req.adminEmail || '').toLowerCase()) {
    const e = new Error('You cannot remove your own account.'); e.status = 400; throw e;
  }
  await removeAdmin(target);
  res.json({ ok: true });
}));

router.get('/admin/auth/me', requireAdminAuth, (req, res) => {
  res.json({ admin: { email: req.adminEmail, role: 'admin' } });
});

router.get('/admin/overview', requireAdminAuth, ah(async (req, res) => {
  const allCharges = await store.charges.all();
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const todayTs = today.getTime();

  const rates = await fx.getRates();
  const toGhs = (amount, currency) => fx.toGhsMinor(amount, currency, rates);

  const successAll = allCharges.filter((c) => c.status === 'success');
  const liveSuccess = successAll.filter((c) => (c.mode || 'test') === 'live');
  const testSuccess = successAll.filter((c) => (c.mode || 'test') === 'test');
  const allPayouts = await store.payouts.all();
  /* Dated by paidAt — when the money actually arrived — not createdAt. A
     charge raised late yesterday and approved this morning is today's revenue,
     and one raised today but never paid is nobody's. Falls back to createdAt
     for records predating that field. */
  const paidTodayList = liveSuccess.filter((c) => (c.paidAt || c.createdAt) >= todayTs);
  const collectedToday = paidTodayList.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);
  const collectedTodayCount = paidTodayList.length;
  const grossCollected = liveSuccess.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);
  /* Fees are what the platform keeps: charged on top of the merchant's amount,
     so they are counted separately and never appear in merchant revenue. Older
     charges predate the field and contribute nothing. */
  const feesCollected = liveSuccess.reduce((s, c) => s + toGhs(c.feeAmount || 0, c.currency), 0);
  const testCollected  = testSuccess.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);
  const totalPaidOut   = allPayouts.filter((p) => p.status === 'completed').reduce((s, p) => s + p.amount, 0);
  const totalCollected = Math.max(0, grossCollected - totalPaidOut);
  const paidOutToday = allPayouts.filter((p) => p.createdAt >= todayTs && p.status === 'completed').reduce((s, p) => s + p.amount, 0);
  const total = allCharges.length;
  const successRate = total > 0 ? ((successAll.length / total) * 100).toFixed(1) : '100.0';
  const pendingCount = allCharges.filter((c) => !['success', 'failed'].includes(c.status)).length;
  const allMerchants = await store.merchants.all();
  const merchantCount = allMerchants.filter((m) => !m.demo).length;


  /* Daily live revenue, newest first: index 0 is today, 1 yesterday, and so
     on. Drives both the period selector and the bar chart, so the two cannot
     disagree. Live-only and dated by paidAt, matching every other revenue
     figure on the dashboard. */
  const revenueByDay = [];
  for (let i = 0; i < 7; i++) {
    const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - i);
    const start = d.getTime(); const end = start + 86_400_000;
    const inDay = liveSuccess.filter((c) => {
      const at = c.paidAt || c.createdAt;
      return at >= start && at < end;
    });
    revenueByDay.push({
      date: d.toISOString().slice(0, 10),
      label: d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }),
      amount: inDay.reduce((s, c) => s + toGhs(c.amount, c.currency), 0),
      fee: inDay.reduce((s, c) => s + toGhs(c.feeAmount || 0, c.currency), 0),
      count: inDay.length,
    });
  }

  const byMethod = {};
  successAll.forEach((c) => { const m = c.method || 'unknown'; byMethod[m] = (byMethod[m] || 0) + toGhs(c.amount, c.currency); });

  /* grossCollected is all-time live revenue before payouts; totalCollected is
     what remains after them. Both are useful and they answer different
     questions — "how much has this gateway processed" versus "how much is
     still held" — so return both rather than only the net figure. */
  res.json({
    overview: {
      collectedToday, collectedTodayCount, paidOutToday,
      grossCollected, feesCollected, totalPaidOut, liveCount: liveSuccess.length,
      totalCollected, testCollected, merchantCount, successRate, pendingCount,
      revenueByDay, byMethod,
    },
  });
}));

router.get('/admin/members', requireAdminAuth, ah(async (req, res) => {
  /* Demo accounts used to be hidden here. They still take real payments, so
     hiding them meant money could be collected against an account that never
     appeared in the console — flag them instead of filtering them out. */
  const merchants = await store.merchants.all();
  const [allCharges, allPayouts] = await Promise.all([store.charges.all(), store.payouts.all()]);
  const rates = await fx.getRates();
  const toGhs = (amount, currency) => fx.toGhsMinor(amount, currency, rates);
  const midnight = new Date(); midnight.setHours(0, 0, 0, 0);
  const todayStart = midnight.getTime();
  const members = merchants.map((m) => {
    const charges = allCharges.filter((c) => c.merchantId === m.id);
    const successful = charges.filter((c) => c.status === 'success');
    const liveOk = successful.filter((c) => (c.mode || 'test') === 'live');
    const testOk = successful.filter((c) => (c.mode || 'test') === 'test');
    const livePaidOut = allPayouts
      .filter((p) => p.merchantId === m.id && p.status === 'completed' && (p.mode || 'test') === 'live')
      .reduce((s, p) => s + p.amount, 0);
    const testPaidOut = allPayouts
      .filter((p) => p.merchantId === m.id && p.status === 'completed' && (p.mode || 'test') === 'test')
      .reduce((s, p) => s + p.amount, 0);
    /* liveCollected is what the merchant still holds — gross less payouts
       already completed. That is the only figure the console had, so there was
       no way to see what a merchant had actually earned: a merchant paid out
       in full showed zero. Return the gross and the payout total alongside it. */
    const liveGross = liveOk.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);
    const testGross = testOk.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);

    /* Today's live take for this merchant, dated by paidAt like every other
       revenue figure — a charge raised yesterday and approved this morning
       belongs to today. */
    const liveTodayList = liveOk.filter((c) => (c.paidAt || c.createdAt) >= todayStart);
    const liveToday = liveTodayList.reduce((s, c) => s + toGhs(c.amount, c.currency), 0);

    return {
      id: m.id,
      businessName: m.businessName,
      email: m.email,
      websiteUrl: m.websiteUrl || null,
      createdAt: m.createdAt,
      locked: !!m.locked,
      lockReason: m.lockReason || null,
      lockedAt: m.lockedAt || null,
      demo: !!m.demo,
      feeBps: fees.feeBpsForMerchant(m),
      feeBpsCustom: !(m.feeBps === null || m.feeBps === undefined || m.feeBps === ''),
      /* Who set this rate and when. A rate is money, and a figure nobody can
         account for is worse than no figure at all. */
      feeRateSetAt: m.feeRateSetAt || null,
      feeRateSetBy: m.feeRateSetBy || null,
      liveGross,
      liveToday,
      liveTodayCount: liveTodayList.length,
      testGross,
      livePaidOut,
      testPaidOut,
      liveCollected: Math.max(0, liveGross - livePaidOut),
      testCollected: Math.max(0, testGross - testPaidOut),
      totalTransactions: charges.length,
      liveTransactions: charges.filter((c) => (c.mode || 'test') === 'live').length,
      liveSuccessful: liveOk.length,
      successfulTransactions: successful.length,
    };
  });
  res.json({ members });
}));

router.get('/admin/members/:merchantId/transactions', requireAdminAuth, ah(async (req, res) => {
  const charges = await store.charges.forMerchant(req.params.merchantId);
  charges.sort((a, b) => b.createdAt - a.createdAt);
  res.json({ transactions: charges });
}));

/* Permanently removes a merchant and everything belonging to them.

   Two guards, because this is irreversible and there is no backup to restore
   from. The business name must be echoed back exactly, so it cannot be fired
   by a stray request or a misplaced click. And a merchant still holding funds
   is refused outright — deleting an account you owe money to loses both the
   debt and the record of it. `force` exists for the case where that balance is
   known to be wrong, and is logged when used. */
/* ═══════════════════════ Support conversations ═══════════════════════════
   One thread per merchant. Reads stay open to deactivated merchants — being
   able to ask why is exactly when support matters most — so requireActive is
   not applied here. */

const MAX_SUPPORT_LEN = 4000;

function supportMessage({ merchantId, from, body, authorEmail }) {
  return {
    id: genId('sup_'),
    merchantId,
    from,                         // 'merchant' | 'admin'
    authorEmail: authorEmail || null,
    body: String(body).trim().slice(0, MAX_SUPPORT_LEN),
    createdAt: Date.now(),
    readAt: null,
  };
}

/* ── merchant ── */
router.get('/support', requireAuth, ah(async (req, res) => {
  const messages = await store.support.forMerchant(req.merchant.id);
  await store.support.markRead(req.merchant.id, 'admin', Date.now());
  res.json({ messages });
}));

router.post('/support', supportLimiter, requireAuth, ah(async (req, res) => {
  const body = String((req.body && req.body.body) || '').trim();
  if (!body) { const e = new Error('Type a message first.'); e.status = 400; throw e; }

  const msg = await store.support.insert(supportMessage({
    merchantId: req.merchant.id, from: 'merchant', body, authorEmail: req.merchant.email,
  }));

  /* Tell the admins, or a question sits unread until someone happens to open
     the console. Only on the first unanswered message, so a merchant typing
     several lines does not send several emails. */
  const thread = await store.support.forMerchant(req.merchant.id);
  const priorUnanswered = thread.filter((m) => m.from === 'merchant' && m.id !== msg.id && !m.readAt).length;
  if (!priorUnanswered) {
    const toList = await adminEmails();
    if (toList.length) {
      sendSupportMessageAlert(toList, {
        merchantName: req.merchant.businessName,
        merchantEmail: req.merchant.email,
        body: msg.body,
      }).catch((err) => console.warn('[support-alert]', err.message));
    }
  }
  res.status(201).json({ message: msg });
}));

/* Clearing removes the thread for both sides — there is one conversation, not
   a copy each. Both UIs say so before asking for confirmation. */
router.delete('/support', writeLimiter, requireAuth, ah(async (req, res) => {
  const before = (await store.support.forMerchant(req.merchant.id)).length;
  await store.support.clearForMerchant(req.merchant.id);
  res.json({ ok: true, cleared: before });
}));

/* ── admin ── */
router.get('/admin/support', requireAdminAuth, ah(async (req, res) => {
  const [all, merchants] = await Promise.all([store.support.all(), store.merchants.all()]);
  const byId = Object.fromEntries(merchants.map((m) => [m.id, m]));
  const threads = {};
  for (const m of all) {
    const t = threads[m.merchantId] || (threads[m.merchantId] = {
      merchantId: m.merchantId,
      businessName: (byId[m.merchantId] || {}).businessName || 'Deleted merchant',
      email: (byId[m.merchantId] || {}).email || null,
      messages: 0, unread: 0, lastAt: 0, lastFrom: null, lastBody: '',
    });
    t.messages += 1;
    if (m.from === 'merchant' && !m.readAt) t.unread += 1;
    if (m.createdAt >= t.lastAt) { t.lastAt = m.createdAt; t.lastFrom = m.from; t.lastBody = m.body; }
  }
  /* Unanswered first, then most recent — the queue an admin works through. */
  const list = Object.values(threads).sort((a, b) => (b.unread - a.unread) || (b.lastAt - a.lastAt));
  res.json({ threads: list, totalUnread: list.reduce((s, t) => s + t.unread, 0) });
}));

router.get('/admin/support/:merchantId', requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  const messages = await store.support.forMerchant(req.params.merchantId);
  await store.support.markRead(req.params.merchantId, 'merchant', Date.now());
  res.json({
    messages,
    merchant: merchant ? { id: merchant.id, businessName: merchant.businessName, email: merchant.email, locked: !!merchant.locked } : null,
  });
}));

router.delete('/admin/support/:merchantId', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const before = (await store.support.forMerchant(req.params.merchantId)).length;
  await store.support.clearForMerchant(req.params.merchantId);
  console.warn(`[admin] ${req.adminEmail} cleared the support thread for ${req.params.merchantId} (${before} messages)`);
  res.json({ ok: true, cleared: before });
}));

router.post('/admin/support/:merchantId', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const body = String((req.body && req.body.body) || '').trim();
  if (!body) { const e = new Error('Type a reply first.'); e.status = 400; throw e; }

  const msg = await store.support.insert(supportMessage({
    merchantId: merchant.id, from: 'admin', body, authorEmail: req.adminEmail,
  }));
  if (merchant.email) {
    sendSupportReplyNotice(merchant.email, {
      businessName: merchant.businessName, body: msg.body,
    }).catch((err) => console.warn('[support-reply-notice]', err.message));
  }
  res.status(201).json({ message: msg });
}));

router.delete('/admin/members/:merchantId', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }

  const confirm = String((req.body && req.body.confirm) || req.query.confirm || '').trim();
  if (confirm !== String(merchant.businessName || '').trim()) {
    const e = new Error('Type the exact business name to confirm deletion.'); e.status = 400; throw e;
  }

  const [charges, payouts, rates] = await Promise.all([
    store.charges.forMerchant(merchant.id),
    store.payouts.forMerchant(merchant.id),
    fx.getRates(),
  ]);
  const heldBy = fx.BALANCE_CURRENCIES.map((ccy) => {
    const liveGross = charges
      .filter((c) => c.status === 'success' && (c.mode || 'test') === 'live')
      .reduce((s, c) => s + fx.toBalanceMinor(c.amount, c.currency, ccy, rates), 0);
    const livePaidOut = payouts
      .filter((p) => p.status === 'completed' && (p.mode || 'test') === 'live' && fx.balanceCurrency(p.currency) === ccy)
      .reduce((s, p) => s + p.amount, 0);
    return [ccy, Math.max(0, liveGross - livePaidOut)];
  }).filter(([, amt]) => amt > 0);

  const force = String((req.body && req.body.force) || req.query.force || '') === 'true';
  if (heldBy.length && !force) {
    const e = new Error(
      `This merchant still holds ${heldBy.map(([ccy, amt]) => `${ccy} ${(amt / 100).toFixed(2)}`).join(' and ')}. Pay it out first, or deactivate the account instead of deleting it.`,
    );
    e.status = 409; throw e;
  }
  if (heldBy.length && force) {
    console.warn(`[admin] ${req.adminEmail} force-deleted ${merchant.id} (${merchant.businessName}) holding ${heldBy.map(([ccy, amt]) => `${ccy} ${(amt / 100).toFixed(2)}`).join(' and ')}`);
  }

  /* Records go before the merchant: if this fails half-way the merchant row
     survives, so the orphans stay reachable rather than becoming invisible. */
  await store.charges.clearForMerchant(merchant.id);
  await store.events.clearForMerchant(merchant.id);
  await store.payouts.clearForMerchant(merchant.id);
  await store.partnerPayouts.clearForMerchant(merchant.id);
  await store.support.clearForMerchant(merchant.id);
  await store.merchants.del(merchant.id);

  console.warn(`[admin] ${req.adminEmail} deleted merchant ${merchant.id} (${merchant.businessName}) — ${charges.length} charges, ${payouts.length} payouts`);
  res.json({
    ok: true,
    deleted: { merchantId: merchant.id, businessName: merchant.businessName, charges: charges.length, payouts: payouts.length },
  });
}));

/* ═══════════════════════ Partners ═══════════════════════════════════════
   People who bring deposits to a merchant and take a share of what they bring.
   Managed by an admin, because the commission is money leaving the merchant
   and should not be self-serve.

   Revenue is counted from successful live deposits only, matching every other
   revenue figure in the console — a pending deposit has not been paid and is
   reported separately so it is visible without being counted. */

async function partnerReport(merchant) {
  const charges = await store.charges.forMerchant(merchant.id);
  const midnight = new Date(); midnight.setHours(0, 0, 0, 0);
  const todayStart = midnight.getTime();
  const live = charges.filter((c) => (c.mode || 'test') === 'live');

  const rows = partners.list(merchant).map((p) => {
    const mine = live.filter((c) => c.partnerId === p.id);
    const paid = mine.filter((c) => c.status === 'success');
    const today = paid.filter((c) => (c.paidAt || c.createdAt) >= todayStart);

    /* Seven separate days, newest first — the same shape the revenue panel
       uses, so a partner's week reads the same way as the platform's. */
    const byDay = [];
    for (let i = 0; i < 7; i++) {
      const dd = new Date(); dd.setHours(0, 0, 0, 0); dd.setDate(dd.getDate() - i);
      const start = dd.getTime();
      const inDay = paid.filter((c) => {
        const at = c.paidAt || c.createdAt;
        return at >= start && at < start + 86_400_000;
      });
      byDay.push({
        date: dd.toISOString().slice(0, 10),
        label: dd.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }),
        volume: inDay.reduce((s, c) => s + (c.amount || 0), 0),
        commission: inDay.reduce((s, c) => s + (c.partnerCommission || 0), 0),
        count: inDay.length,
      });
    }

    return {
      /* publicPartner strips the PIN hash and the (possibly enormous) user-id
         list; only the count is reported. The rate and the money stay, since
         this view exists to settle arguments about both. */
      ...partners.publicPartner(p),
      userIds: undefined,
      userIdCount: partners.userIds(p).length,
      deposits: paid.length,
      volume: paid.reduce((s, c) => s + (c.amount || 0), 0),
      commission: paid.reduce((s, c) => s + (c.partnerCommission || 0), 0),
      todayVolume: today.reduce((s, c) => s + (c.amount || 0), 0),
      todayCommission: today.reduce((s, c) => s + (c.partnerCommission || 0), 0),
      todayDeposits: today.length,
      pending: mine.filter((c) => c.status === 'pending').length,
      lastDepositAt: paid.length ? Math.max(...paid.map((c) => c.paidAt || c.createdAt)) : null,
      byDay,
    };
  });

  /* Deposits that arrived carrying a code nobody recognises. Silent otherwise,
     and silence here means somebody is not being paid. */
  const unknown = {};
  live.filter((c) => c.partnerCodeUnknown && c.status === 'success')
    .forEach((c) => { unknown[c.partnerCodeUnknown] = (unknown[c.partnerCodeUnknown] || 0) + 1; });

  return {
    partners: rows.sort((a, b) => b.commission - a.commission),
    unknownCodes: Object.entries(unknown).map(([code, count]) => ({ code, count })),
    unattributed: live.filter((c) => c.status === 'success' && !c.partnerId).length,
  };
}

/* The list of the merchant's own user ids belonging to this partner. Sent as
   a pasted block or an array; whitespace, commas and newlines all separate. */
router.put('/admin/members/:merchantId/partners/:partnerId/users', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const partner = partners.byId(merchant, req.params.partnerId);
  if (!partner) { const e = new Error('Partner not found.'); e.status = 404; throw e; }

  const ids = partners.parseUserIds((req.body && (req.body.userIds ?? req.body.text)) || '');

  /* One user cannot belong to two partners — that would credit the same
     deposit twice depending on which was found first. */
  const clash = [];
  for (const other of partners.list(merchant)) {
    if (other.id === partner.id) continue;
    const overlap = ids.filter((x) => partners.userIds(other).includes(x));
    if (overlap.length) clash.push({ partner: other.name, count: overlap.length, sample: overlap.slice(0, 3) });
  }
  if (clash.length) {
    const e = new Error(`Some of those users are already assigned to ${clash.map((c) => `${c.partner} (${c.count})`).join(', ')}. Remove them there first.`);
    e.status = 409; throw e;
  }

  partner.userIds = ids;
  merchant.partners = partners.list(merchant).map((x) => (x.id === partner.id ? partner : x));
  await store.merchants.update(merchant);
  res.json(await partnerReport(merchant));
}));

/* Credits deposits already taken.

   Only settled deposits are touched: a pending one still has the checkout and
   the gateway callback writing to it, and a bulk write would race them.

   These deposits were taken before anyone was assigned to them, so there is no
   historical rate to honour — they are credited at the partner's rate as it
   stands now. That is a decision with money attached, so the response says
   exactly how many were changed and at what rate. */
router.post('/admin/members/:merchantId/partners/backfill', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }

  const charges = await store.charges.forMerchant(merchant.id);
  const settled = charges.filter((c) => (c.mode || 'test') === 'live'
    && (c.status === 'success' || c.status === 'failed')
    && !c.partnerId);

  const dryRun = !(req.body && req.body.confirm === true);
  const perPartner = {};
  let changed = 0;

  for (const c of settled) {
    const partner = partners.byUserId(merchant, partners.userIdOf(c));
    if (!partner) continue;
    const row = perPartner[partner.id] || (perPartner[partner.id] = {
      name: partner.name, rate: partner.commissionBps, paid: 0, failed: 0, volume: 0, commission: 0,
    });
    /* Paid and failed are counted apart. Both get the partner's name attached
       so the record is complete, but only a paid one earns anything, and a
       confirmation that lumps them together overstates what is being agreed. */
    if (c.status === 'success') {
      row.paid++;
      row.volume += c.amount || 0;
      row.commission += partners.commissionFor(c.amount, partner.commissionBps);
    } else {
      row.failed++;
    }
    if (!dryRun) {
      partners.attach(c, partner);
      c.backfilledAt = Date.now();
      /* forceUpdate, not update: these are settled records with no other
         writer, and a version conflict here would silently skip a deposit. */
      await store.charges.forceUpdate(c);
      changed++;
    }
  }

  res.json({
    dryRun,
    candidates: settled.length,
    matched: Object.values(perPartner).reduce((s, r) => s + r.paid + r.failed, 0),
    matchedPaid: Object.values(perPartner).reduce((s, r) => s + r.paid, 0),
    changed,
    perPartner: Object.values(perPartner),
    report: dryRun ? null : await partnerReport(merchant),
  });
}));

router.get('/admin/members/:merchantId/partners', requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  res.json(await partnerReport(merchant));
}));

router.post('/admin/members/:merchantId/partners', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }

  const name = String((req.body && req.body.name) || '').trim().slice(0, 80);
  if (name.length < 2) { const e = new Error('Give the partner a name.'); e.status = 400; throw e; }

  const bps = Number(req.body && req.body.commissionBps);
  if (!Number.isFinite(bps) || bps < 0 || bps > partners.MAX_COMMISSION_BPS) {
    const e = new Error('Commission must be between 0% and 50%.'); e.status = 400; throw e;
  }

  /* Codes are unique across every merchant: a hosted link carries nothing but
     the code, so a clash would send deposits to the wrong business. */
  const all = await store.merchants.all();
  const code = partners.uniqueCode(all, req.body && req.body.code, name);

  merchant.partners = partners.list(merchant).concat([{
    id: genId('ptr_'),
    name,
    code,
    commissionBps: Math.round(bps),
    active: true,
    createdAt: Date.now(),
    createdBy: req.adminEmail || null,
  }]);
  await store.merchants.update(merchant);
  res.status(201).json(await partnerReport(merchant));
}));

router.put('/admin/members/:merchantId/partners/:partnerId', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const partner = partners.byId(merchant, req.params.partnerId);
  if (!partner) { const e = new Error('Partner not found.'); e.status = 404; throw e; }

  const b = req.body || {};
  if (b.name !== undefined) {
    const name = String(b.name).trim().slice(0, 80);
    if (name.length < 2) { const e = new Error('Give the partner a name.'); e.status = 400; throw e; }
    partner.name = name;
  }
  if (b.commissionBps !== undefined) {
    const bps = Number(b.commissionBps);
    if (!Number.isFinite(bps) || bps < 0 || bps > partners.MAX_COMMISSION_BPS) {
      const e = new Error('Commission must be between 0% and 50%.'); e.status = 400; throw e;
    }
    /* Only deposits from here on use the new rate. Every deposit already
       carries the rate it was taken at, so nothing already earned moves. */
    partner.commissionBps = Math.round(bps);
  }
  if (b.active !== undefined) partner.active = Boolean(b.active);

  merchant.partners = partners.list(merchant).map((x) => (x.id === partner.id ? partner : x));
  await store.merchants.update(merchant);
  res.json(await partnerReport(merchant));
}));

/* Removing a partner does not touch their deposits: those are the merchant's
   revenue and stay exactly where they are. What is lost is the link and any
   further attribution, which is why the deposits already recorded keep the
   partner's name on them. */
router.delete('/admin/members/:merchantId/partners/:partnerId', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  merchant.partners = partners.list(merchant).filter((p) => p.id !== req.params.partnerId);
  await store.merchants.update(merchant);
  res.json(await partnerReport(merchant));
}));

/* ═══════════════ Partner self-service ════════════════════════════════════
   The partner's own view: sign in with their code and PIN, see what they have
   earned, and withdraw it.

   Deliberately generous — no minimum, no daily cap, no cooldown, no fee, no
   approval step and no KYC gate. A partner moves their own commission as often
   as they like. The one limit is that they cannot withdraw more than they have
   actually earned; everything else about the request is theirs to decide.

   Withdrawals are recorded as `pending`, not paid out by this system. Nothing
   here talks to a mobile-money operator, so the money still has to be sent by
   a human — the request exists so there is a record of who asked for what and
   where, not so the balance updates itself. */

async function partnerContext(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = token && verifyToken(token);
    if (!payload || payload.role !== 'partner') {
      const e = new Error('Unauthorized'); e.status = 401; throw e;
    }
    const merchant = await store.merchants.byId(payload.mid);
    if (!merchant) { const e = new Error('Unauthorized'); e.status = 401; throw e; }

    /* The partner is looked up again on every request rather than trusted from
       the token: an admin can delete a partner or switch one off, and a token
       issued a minute earlier must not outlive that. */
    const partner = partners.byId(merchant, payload.pid);
    if (!partner) { const e = new Error('Unauthorized'); e.status = 401; throw e; }
    if (partner.active === false) {
      const e = new Error('This account has been switched off. Please contact the business you work with.');
      e.status = 403; throw e;
    }

    req.partner = partner;
    req.pmerchant = merchant;
    next();
  } catch (e) { next(e); }
}

router.post('/partner/login', authLimiter, ah(async (req, res) => {
  const code = String((req.body && req.body.code) || '').trim();
  const pin = String((req.body && req.body.pin) || '');

  const all = await store.merchants.all();
  const hit = partners.findAnywhere(all, code);
  const partner = hit && hit.partner;

  /* One message for every failure. Saying "no such code" separately from
     "wrong PIN" would let anyone enumerate which partner codes are real. */
  const refuse = () => {
    const e = new Error('That code and PIN do not match.');
    e.status = 401; throw e;
  };
  if (!partner) refuse();
  if (partner.active === false) refuse();
  if (!partners.checkPin(partner, pin)) refuse();
  if (hit.merchant.locked) {
    const e = new Error('The business you work with is not currently active.');
    e.status = 403; throw e;
  }

  const token = signToken({
    sub: `partner:${partner.id}`,
    role: 'partner',
    mid: hit.merchant.id,
    pid: partner.id,
    exp: Date.now() + cfg.REMEMBER_TTL_MS,
  });
  res.json({ token, partner: partners.publicPartner(partner), businessName: hit.merchant.businessName });
}));

/* Everything the partner page needs in one call: who they are, the money, and
   the requests they have already made. */
router.get('/partner/me', partnerContext, ah(async (req, res) => {
  const [charges, payouts] = await Promise.all([
    store.charges.forMerchant(req.pmerchant.id),
    store.partnerPayouts.forMerchant(req.pmerchant.id),
  ]);
  res.json({
    partner: partners.publicPartner(req.partner),
    businessName: req.pmerchant.businessName,
    balance: partners.balanceFor(req.partner, charges, payouts),
    withdrawals: payouts
      .filter((p) => p.partnerId === req.partner.id)
      .map(({ pinHash, ...p }) => p),
  });
}));

router.post('/partner/withdraw', writeLimiter, partnerContext, ah(async (req, res) => {
  const { amount, method, bank, accountNumber, accountName, mobileProvider, mobileNumber, note } = req.body || {};

  /* Validate before rounding: Math.round(Infinity) is Infinity, which passes a
     bare `<= 0` test and is then serialised to null. */
  const rawAmt = Number(amount);
  if (!Number.isFinite(rawAmt) || rawAmt <= 0) {
    const e = new Error('Enter a valid amount.'); e.status = 400; throw e;
  }
  const amt = Math.round(rawAmt);

  const payoutMethod = method === 'mobile_money' ? 'mobile_money' : 'bank';
  if (payoutMethod === 'bank' && (!String(accountNumber || '').trim() || !String(accountName || '').trim())) {
    const e = new Error('Account number and account name are required.'); e.status = 400; throw e;
  }
  if (payoutMethod === 'mobile_money' && !String(mobileNumber || '').trim()) {
    const e = new Error('Mobile money number is required.'); e.status = 400; throw e;
  }

  const [charges, payouts] = await Promise.all([
    store.charges.forMerchant(req.pmerchant.id),
    store.partnerPayouts.forMerchant(req.pmerchant.id),
  ]);
  const available = partners.balanceFor(req.partner, charges, payouts).available;

  /* The one rule: a partner can withdraw what they have earned and no more.
     Without it the figure in the request is believed on faith, and this
     endpoint writes a record of money the platform still owes someone else. */
  if (amt > available) {
    const e = new Error(`You have GHS ${(available / 100).toFixed(2)} available to withdraw.`);
    e.status = 400; throw e;
  }

  const payout = await store.partnerPayouts.insert({
    id: genId('ppyt_'),
    merchantId: req.pmerchant.id,
    partnerId: req.partner.id,
    partnerName: req.partner.name,
    partnerCode: req.partner.code,
    amount: amt,
    currency: 'GHS',
    method: payoutMethod,
    bank: String(bank || '').trim(),
    accountNumber: String(accountNumber || '').trim(),
    accountName: String(accountName || '').trim(),
    mobileProvider: String(mobileProvider || '').trim(),
    mobileNumber: String(mobileNumber || '').trim(),
    note: String(note || '').trim(),
    status: 'pending',
    createdAt: Date.now(),
  });

  /* Same reasoning as a merchant payout: the request is already recorded, so a
     mail failure must not fail the response the partner is waiting on. */
  const toList = await adminEmails();
  if (toList.length) {
    const destination = payout.method === 'mobile_money'
      ? [payout.mobileProvider, payout.mobileNumber].filter(Boolean).join(' · ')
      : [payout.bank, payout.accountNumber, payout.accountName && `(${payout.accountName})`].filter(Boolean).join(' · ');
    sendPartnerPayoutAlert(toList, {
      payoutId: payout.id,
      amount: payout.amount,
      partnerName: payout.partnerName,
      businessName: req.pmerchant.businessName,
      method: payout.method,
      destination,
      note: payout.note,
    }).catch(err => console.warn('[partner-payout-alert]', err.message));
  }

  res.status(201).json({ payout });
}));

/* ── admin: partner access ──
   The PIN is set here, not chosen by the partner, so an admin can lock someone
   out and hand them a new one. It is returned once, in the response, and never
   again — only the hash is stored. */
router.put('/admin/members/:merchantId/partners/:partnerId/pin', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const partner = partners.byId(merchant, req.params.partnerId);
  if (!partner) { const e = new Error('Partner not found.'); e.status = 404; throw e; }

  partners.setPin(partner, req.body && req.body.pin);
  merchant.partners = partners.list(merchant).map((x) => (x.id === partner.id ? partner : x));
  await store.merchants.update(merchant);

  /* Echoed once, in clear, so the admin can pass it to the partner. Anything
     that stored it for later would be the same mistake as storing the hash
     next to a password you can read. */
  res.json({ ok: true, partnerId: partner.id, pin: String(req.body.pin).trim(), report: await partnerReport(merchant) });
}));

router.get('/admin/partner-payouts', requireAdminAuth, ah(async (req, res) => {
  const all = await store.merchants.all();
  const merchantMap = {};
  all.forEach((m) => { merchantMap[m.id] = m.businessName; });
  const payouts = (await store.partnerPayouts.all())
    .map((p) => ({ ...p, merchantName: merchantMap[p.merchantId] || 'Unknown' }));
  res.json({ payouts });
}));

router.post('/admin/partner-payouts/:id/complete', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const payout = await store.partnerPayouts.byId(req.params.id);
  if (!payout) { const e = new Error('Withdrawal not found.'); e.status = 404; throw e; }
  if (payout.status === 'completed') { const e = new Error('Already marked as paid.'); e.status = 409; throw e; }
  payout.status = 'completed'; payout.completedAt = Date.now();
  await store.partnerPayouts.update(payout);
  res.json({ payout });
}));

/* Sets one merchant's fee rate, or clears it back to the platform default.

   Rate is in basis points so it stays exact — 300 is 3%, 250 is 2.5%. Only
   charges raised after the change use it: each charge records the rate it was
   priced at, so re-rating a merchant never rewrites what they have already
   been billed. */
router.put('/admin/members/:merchantId/fee', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }

  const raw = req.body && req.body.feeBps;
  /* null / '' clears the override and puts them back on the platform rate. */
  if (raw === null || raw === undefined || raw === '') {
    delete merchant.feeBps;
  } else {
    const bps = Number(raw);
    if (!Number.isFinite(bps) || bps < 0 || bps > 2000) {
      const e = new Error('Rate must be between 0% and 20%.'); e.status = 400; throw e;
    }
    merchant.feeBps = Math.round(bps);
  }
  merchant.feeRateSetAt = Date.now();
  merchant.feeRateSetBy = req.adminEmail || null;
  await store.merchants.update(merchant);

  res.json({
    ok: true,
    merchantId: merchant.id,
    feeBps: fees.feeBpsForMerchant(merchant),
    feeBpsCustom: merchant.feeBps !== undefined,
  });
}));

router.post('/admin/members/:merchantId/lock', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const locking = !!(req.body && req.body.locked);
  if (locking) {
    /* A reason is required: the merchant is shown it verbatim when they sign
       in, and "your account has been deactivated" with no explanation is what
       this change exists to stop. */
    const reason = String((req.body && req.body.reason) || '').trim();
    if (reason.length < 5) {
      const e = new Error('A reason is required when deactivating an account.'); e.status = 400; throw e;
    }
    merchant.lockReason = reason.slice(0, 300);
    merchant.lockedAt = Date.now();
    merchant.lockedBy = req.adminEmail || null;
  } else {
    delete merchant.lockReason;
    delete merchant.lockedAt;
    delete merchant.lockedBy;
  }
  merchant.locked = locking;
  await store.merchants.update(merchant);
  res.json({ ok: true, merchantId: merchant.id, locked: merchant.locked, lockReason: merchant.lockReason || null });
}));

router.delete('/admin/transactions', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { mode } = req.query; // ?mode=live or ?mode=test — omit for all
  if (mode === 'live' || mode === 'test') {
    await store.charges.clearByMode(mode);
  } else {
    await store.charges.clearAll();
  }
  res.json({ ok: true });
}));



router.get('/admin/transactions', requireAdminAuth, ah(async (req, res) => {
  const all = await store.merchants.all();
  const merchantMap = {};
  all.forEach((m) => { merchantMap[m.id] = m.businessName; });
  const transactions = (await store.charges.all())
    .map((c) => ({ ...c, merchantName: merchantMap[c.merchantId] || 'Unknown' }));
  res.json({ transactions });
}));

router.get('/admin/payouts', requireAdminAuth, ah(async (req, res) => {
  const all = await store.merchants.all();
  const merchantMap = {};
  all.forEach((m) => { merchantMap[m.id] = m.businessName; });
  const payouts = (await store.payouts.all())
    .map((p) => ({ ...p, merchantName: merchantMap[p.merchantId] || 'Unknown' }));
  res.json({ payouts });
}));

router.post('/admin/payouts', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { amount, currency, recipient, method, note } = req.body || {};
  if (!amount || Number(amount) <= 0) { const e = new Error('amount must be a positive number in minor units.'); e.status = 400; throw e; }
  if (!recipient || !String(recipient).trim()) { const e = new Error('recipient is required.'); e.status = 400; throw e; }
  const all = await store.merchants.all();
  const merchant = all.find((m) => m.demo) || all[0];
  if (!merchant) { const e = new Error('No merchant available.'); e.status = 400; throw e; }
  const payout = await store.payouts.insert({
    id: genId('pyt_'), merchantId: merchant.id, amount: Math.round(Number(amount)),
    currency: currency || 'GHS', recipient: String(recipient).trim(),
    method: method || 'bank_transfer', note: String(note || '').trim(),
    status: 'processing', createdAt: Date.now(),
  });
  res.status(201).json({ payout });
}));

router.post('/admin/payouts/:id/complete', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const payout = await store.payouts.byId(req.params.id);
  if (!payout) { const e = new Error('Payout not found.'); e.status = 404; throw e; }
  if (payout.status === 'completed') { const e = new Error('Payout already completed.'); e.status = 409; throw e; }
  payout.status = 'completed'; payout.completedAt = Date.now();
  await store.payouts.update(payout);
  res.json({ payout });
}));

/* ── merchant payout requests ── */
router.get('/payouts', requireAuth, ah(async (req, res) => {
  const all = await store.payouts.forMerchant(req.merchant.id);
  const mode = req.mode || 'test';
  res.json({ payouts: all.filter(p => (p.mode || 'test') === mode) });
}));

router.post('/payouts', writeLimiter, requireAuth, requireActive, ah(async (req, res) => {
  const { amount, currency, method, bank, accountNumber, accountName, mobileProvider, mobileNumber, note } = req.body || {};
  const payoutCurrency = String(currency || 'GHS').toUpperCase();
  if (!fx.BALANCE_CURRENCIES.includes(payoutCurrency)) {
    const e = new Error(`currency must be one of ${fx.BALANCE_CURRENCIES.join(', ')}.`); e.status = 400; throw e;
  }
  if (payoutCurrency === 'NGN' && method === 'mobile_money') {
    const e = new Error('Naira payouts go to a bank account.'); e.status = 400; throw e;
  }

  /* Validate before rounding: Math.round(Infinity) is Infinity, which passes a
     bare `<= 0` test and is then serialised to null. */
  const rawAmt = Number(amount);
  if (!Number.isFinite(rawAmt) || rawAmt <= 0 || rawAmt > payments.MAX_AMOUNT_MINOR) {
    const e = new Error('Enter a valid amount.'); e.status = 400; throw e;
  }
  const amt = Math.round(rawAmt);

  /* A payout was only checked for being positive — a merchant could request
     any sum regardless of what they had actually collected, and the request
     would sit in the admin queue looking exactly like a legitimate one. Cap it
     at what is genuinely available: settled live revenue, less payouts already
     completed, less anything already awaiting approval. */
  const [ownCharges, ownPayouts, payoutRates] = await Promise.all([
    store.charges.forMerchant(req.merchant.id),
    store.payouts.forMerchant(req.merchant.id),
    fx.getRates(),
  ]);
  /* Each currency's balance is checked on its own: naira collected cannot fund
     a cedi payout, or the other way round. */
  const liveGross = ownCharges
    .filter((c) => c.status === 'success' && (c.mode || 'test') === 'live')
    .reduce((sum, c) => sum + fx.toBalanceMinor(c.amount, c.currency, payoutCurrency, payoutRates), 0);
  const alreadyOut = ownPayouts
    .filter((pp) => ['completed', 'pending', 'processing'].includes(pp.status) && (pp.mode || 'test') === 'live'
      && fx.balanceCurrency(pp.currency) === payoutCurrency)
    .reduce((sum, pp) => sum + pp.amount, 0);
  const availableToPayOut = Math.max(0, liveGross - alreadyOut);

  if (amt > availableToPayOut) {
    const e = new Error(
      `You can request up to ${payoutCurrency} ${(availableToPayOut / 100).toFixed(2)}. That is your collected ${payoutCurrency} balance less payouts already completed or awaiting approval.`,
    );
    e.status = 400; throw e;
  }
  if (method === 'bank' && (!String(accountNumber || '').trim() || !String(accountName || '').trim())) {
    const e = new Error('Account number and account name are required for bank payouts.'); e.status = 400; throw e;
  }
  if (method === 'mobile_money' && !String(mobileNumber || '').trim()) {
    const e = new Error('Mobile money number is required.'); e.status = 400; throw e;
  }
  const payout = await store.payouts.insert({
    id: genId('pyt_'), merchantId: req.merchant.id,
    amount: amt, currency: payoutCurrency,
    mode: req.mode || 'test',
    method: method || 'bank',
    bank: String(bank || '').trim(),
    accountNumber: String(accountNumber || '').trim(),
    accountName: String(accountName || '').trim(),
    mobileProvider: String(mobileProvider || '').trim(),
    mobileNumber: String(mobileNumber || '').trim(),
    note: String(note || '').trim(),
    status: 'pending', createdAt: Date.now(),
  });

  /* A payout sits at 'pending' until an admin actions it, so nobody finds out
     it was requested unless they happen to open the console. Notify the admins
     as soon as it is raised. Not awaited: a mail problem must not fail the
     request, which is already recorded. */
  const toList = await adminEmails();
  if (toList.length) {
    const destination = payout.method === 'mobile_money'
      ? [payout.mobileProvider, payout.mobileNumber].filter(Boolean).join(' · ')
      : [payout.bank, payout.accountNumber, payout.accountName && `(${payout.accountName})`].filter(Boolean).join(' · ');
    sendPayoutRequestAlert(toList, {
      payoutId: payout.id,
      amount: payout.amount,
      currency: payout.currency || 'GHS',
      merchantName: req.merchant.businessName,
      method: payout.method,
      destination,
      note: payout.note,
      mode: payout.mode,
    }).catch(err => console.warn('[payout-request-alert]', err.message));
  }

  res.status(201).json({ payout });
}));

router.get('/admin/settlements', requireAdminAuth, ah(async (req, res) => {
  res.json({ settlements: await store.settlements.all() });
}));

router.post('/admin/settlements', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const unsettled = (await store.charges.all()).filter((c) => c.status === 'success' && !c.settled);
  if (!unsettled.length) { const e = new Error('No unsettled successful transactions to settle.'); e.status = 400; throw e; }
  const amount = unsettled.reduce((s, c) => s + c.amount, 0);
  /* Admin bulk settlement — marks a flag on already-terminal charges, so the
     version check would only add spurious conflicts. */
  await Promise.all(unsettled.map((c) => { c.settled = true; return store.charges.forceUpdate(c); }));
  const settlement = await store.settlements.insert({
    id: genId('stl_'), merchantId: 'admin', amount, currency: 'GHS',
    chargeCount: unsettled.length, status: 'completed', createdAt: Date.now(),
  });
  res.status(201).json({ settlement });
}));

router.post('/admin/new-payment', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { amount, currency, email, mode, openAmount } = req.body || {};
  const isOpen = Boolean(openAmount);
  const all = await store.merchants.all();
  const merchant = all.find((m) => m.demo) || all[0];
  if (!merchant) { const e = new Error('No merchant available.'); e.status = 400; throw e; }
  const charge = await payments.createCharge(merchant, {
    amount: isOpen ? 0 : Number(amount) || 0,
    currency: currency || 'GHS',
    email: String(email || '').trim(),
    openAmount: isOpen,
  });
  charge.mode = (mode === 'live') ? 'live' : 'test';
  await store.charges.update(charge);
  res.status(201).json({ charge, checkoutUrl: `/checkout?reference=${charge.reference}` });
}));

/* ========================= Bank accounts (manual transfer) ========================= */

const NG_BANKS = [
  'Access Bank','Carbon','Citibank Nigeria','Ecobank Nigeria','Fidelity Bank','First Bank of Nigeria',
  'First City Monument Bank','Globus Bank','Guaranty Trust Bank','Heritage Bank','Keystone Bank',
  'Kuda Bank','Moniepoint Microfinance Bank','OPay','Paga','Palmpay','Polaris Bank','Providus Bank',
  'Stanbic IBTC Bank','Standard Chartered Bank','Sterling Bank','Suntrust Bank','Union Bank',
  'United Bank for Africa','Unity Bank','VFD Microfinance Bank','Wema Bank','Zenith Bank',
];

router.get('/admin/bank-accounts', requireAdminAuth, ah(async (req, res) => {
  const accounts = (await store.settings.get('bank_accounts')) || [];
  res.json({ accounts, banks: NG_BANKS });
}));

router.put('/admin/bank-accounts', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { accounts } = req.body || {};
  if (!Array.isArray(accounts)) throw Object.assign(new Error('accounts must be an array.'), { status: 400 });
  const cleaned = accounts.slice(0, 5).map(a => ({
    id: a.id || genId('bac_'),
    bankName:      String(a.bankName      || '').trim(),
    accountNumber: String(a.accountNumber || '').trim(),
    accountName:   String(a.accountName   || '').trim(),
    currency:      String(a.currency      || 'NGN').toUpperCase(),
    active:        a.active !== false,
  })).filter(a => a.bankName && a.accountNumber && a.accountName);
  await store.settings.set('bank_accounts', cleaned);
  res.json({ accounts: cleaned });
}));

/* ========================= Mobile money numbers (manual MoMo) ========================= */

/* Ghana mobile money wallets the owner receives cedi payments into. Works
   like the Nigerian bank accounts: the payer picks their network, is shown
   one active number on it at random, sends the money, then gives the sender
   name and MoMo transaction ID; an admin confirms against the wallet. */
const MOMO_NETWORKS = ['MTN', 'Telecel', 'AirtelTigo'];
const MAX_MOMO_NUMBERS = 10;

router.get('/admin/momo-numbers', requireAdminAuth, ah(async (req, res) => {
  const numbers = (await store.settings.get('momo_numbers')) || [];
  res.json({ numbers, networks: MOMO_NETWORKS });
}));

router.put('/admin/momo-numbers', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { numbers } = req.body || {};
  if (!Array.isArray(numbers)) throw Object.assign(new Error('numbers must be an array.'), { status: 400 });
  if (numbers.length > MAX_MOMO_NUMBERS) {
    throw Object.assign(new Error(`At most ${MAX_MOMO_NUMBERS} mobile money numbers.`), { status: 400 });
  }
  const cleaned = numbers.map((n) => {
    const network = MOMO_NETWORKS.find((x) => x.toLowerCase() === String(n.network || '').trim().toLowerCase());
    const number = String(n.number || '').replace(/\D/g, '');
    const accountName = String(n.accountName || '').trim().slice(0, 100);
    if (!network) throw Object.assign(new Error(`Network must be one of ${MOMO_NETWORKS.join(', ')}.`), { status: 400 });
    if (!/^0\d{9}$/.test(number)) throw Object.assign(new Error(`${number || 'A number'} is not a valid 10-digit Ghana number (e.g. 0241234567).`), { status: 400 });
    if (!accountName) throw Object.assign(new Error('Each number needs the name registered on the wallet.'), { status: 400 });
    return { id: n.id || genId('momo_'), network, number, accountName, active: n.active !== false };
  });
  await store.settings.set('momo_numbers', cleaned);
  res.json({ numbers: cleaned });
}));

/* Checkout: which networks have an active number, and — once the payer picks
   one — the number assigned to this charge. The pick is saved on the charge
   (as bankAccount, so the transfer confirmation, the admin Confirmations card
   and the alert email all work unchanged). The payer can switch network
   until they confirm sending; after that the assignment is fixed. */
/* Every account a payer may be sent to, already in the shape stored on the
   charge as bankAccount: the owner's own MoMo numbers and bank accounts, plus
   those of agents who are approved AND online (and whose account was approved
   and is switched on). way is a MoMo network, or 'Bank transfer'. An agent's
   account carries agentId / agentName, which is how the agent's dashboard
   finds the payments it must confirm. */
async function receivingPool(currency, way) {
  const out = [];
  const agentsLive = await store.agents.live();
  const agentAccs = (pred) => agentsLive.flatMap((ag) => (ag.accounts || [])
    .filter((a) => a.approved && a.active !== false && pred(a))
    .map((a) => ({ ...a, agentId: ag.id, agentName: ag.fullName })));
  if (way === 'Bank transfer') {
    ((await store.settings.get('bank_accounts')) || [])
      .filter((a) => a.active !== false && a.currency === currency)
      .forEach((a) => out.push({ id: a.id, kind: 'bank', ...publicBankAccount(a) }));
    agentAccs((a) => a.kind === 'bank' && a.currency === currency).forEach((a) => out.push({
      id: a.id, kind: 'bank', bankName: a.bankName, accountNumber: a.accountNumber, accountName: a.accountName,
      currency, agentId: a.agentId, agentName: a.agentName,
    }));
  } else if (currency === 'GHS' && MOMO_NETWORKS.includes(way)) {
    ((await store.settings.get('momo_numbers')) || [])
      .filter((n) => n.active !== false && n.network === way)
      .forEach((n) => out.push({ id: n.id, kind: 'momo', network: n.network, bankName: `${n.network} Mobile Money`,
        accountNumber: n.number, accountName: n.accountName, currency: 'GHS' }));
    agentAccs((a) => a.kind === 'momo' && a.network === way).forEach((a) => out.push({
      id: a.id, kind: 'momo', network: a.network, bankName: `${a.network} Mobile Money`,
      accountNumber: a.accountNumber, accountName: a.accountName, currency: 'GHS', agentId: a.agentId, agentName: a.agentName,
    }));
  }
  return out;
}

router.get('/charges/:reference/momo', payLimiter, loadCharge, ah(async (req, res) => {
  let charge = req.charge;
  const pools = {};
  for (const net of MOMO_NETWORKS) pools[net] = await receivingPool('GHS', net);
  const all = MOMO_NETWORKS.flatMap((net) => pools[net]);
  const networks = MOMO_NETWORKS.filter((net) => pools[net].length);
  /* Ghana bank transfer is offered beside MoMo once any cedi bank account
     (the owner's or an online agent's) is available. */
  const bank = (charge.currency || 'GHS') === 'GHS' && (await receivingPool('GHS', 'Bank transfer')).length > 0;
  const view = (c) => (c.bankAccount && c.bankAccount.kind === 'momo')
    ? { network: c.bankAccount.network, number: c.bankAccount.accountNumber, accountName: c.bankAccount.accountName }
    : null;
  if ((charge.currency || 'GHS') !== 'GHS') return res.json({ networks: [], account: null });

  /* network=any is the checkout's default, matching the Nigerian bank flow:
     one number at random across every active network, no choice asked. */
  const any = String(req.query.network || '').toLowerCase() === 'any';
  const network = any ? null : MOMO_NETWORKS.find((x) => x.toLowerCase() === String(req.query.network || '').toLowerCase());
  if (!any && !network) return res.json({ networks, bank, account: view(charge) });

  for (let attempt = 0; attempt < 3; attempt++) {
    const current = view(charge);
    if (current && (any || current.network === network || charge.transferNotified)) return res.json({ networks, bank, account: current });
    if (charge.status !== 'pending') return res.json({ networks, bank, account: current });
    const pool = any ? all : all.filter((n) => n.network === network);
    if (!pool.length) {
      if (any) return res.json({ networks, bank, account: null });
      throw Object.assign(new Error(`No ${network} number is available right now. Choose another network.`), { status: 404 });
    }
    const pick = pool[crypto.randomInt(pool.length)];
    charge.bankAccount = { ...pick };
    if (await store.charges.update(charge)) return res.json({ networks, bank, account: view(charge) });
    charge = await store.charges.byReference(charge.reference);
  }
  throw Object.assign(new Error('Could not assign a number. Try again.'), { status: 409 });
}));

/* The payer sees ONE account, picked at random from the active ones for the
   charge's currency, so deposits spread across the accounts. The pick is saved
   on the charge: a reload shows the same account, and the admin checking the
   transfer knows which bank statement to look at. Listing every account to
   anyone who asked was dropped for the same reason — only a payer holding a
   charge reference gets an account, and only the one assigned to them. */
function publicBankAccount(a) {
  return { bankName: a.bankName, accountNumber: a.accountNumber, accountName: a.accountName, currency: a.currency };
}

router.get('/charges/:reference/bank-account', payLimiter, loadCharge, ah(async (req, res) => {
  let charge = req.charge;
  const currency = charge.currency || 'GHS';
  for (let attempt = 0; attempt < 3; attempt++) {
    /* A mobile money number already given to this payer is not a bank
       account, and must not be replaced by one on a page reload. */
    if (charge.bankAccount && charge.bankAccount.kind === 'momo') return res.json({ account: null });
    if (charge.bankAccount) return res.json({ account: publicBankAccount(charge.bankAccount) });
    if (charge.status !== 'pending') return res.json({ account: null });
    /* Agents' Nigerian accounts join this pool; for cedi charges this older
       route keeps to the owner's accounts — Ghana payers choose bank transfer
       on the pick screen (POST /direct) instead. */
    let active = await receivingPool(currency, 'Bank transfer');
    if (currency !== 'NGN') active = active.filter((a) => !a.agentId);
    if (!active.length) return res.json({ account: null });
    const pick = active[crypto.randomInt(active.length)];
    charge.bankAccount = { ...pick };
    if (await store.charges.update(charge)) return res.json({ account: publicBankAccount(charge.bankAccount) });
    /* Lost a race with another write (a second tab, a poll) — reload and use
       whatever account that write assigned, or try again. */
    charge = await store.charges.byReference(charge.reference);
  }
  throw Object.assign(new Error('Could not assign a bank account. Try again.'), { status: 409 });
}));

/* ========================= Pay on our own page (Accrue-style) =========================
   Same steps as Accrue "Direct" on Virtual Decoder, against the owner's own
   MoMo numbers and bank accounts:
     1. the payer chooses how they pay (a MoMo network, or bank transfer) and
        gives their name and the number / account they will pay from;
     2. they are given ONE number or account to send to, with a time limit;
     3. they send the money and tap "I've sent the payment" (notify-transfer);
     4. the checkout waits and flips to success once an admin confirms it.
   They can cancel before step 3, which frees the assignment and leaves the
   charge open, so they can start again with another network. */
const DIRECT_WINDOW_MS = 30 * 60 * 1000;
const directErr = (msg, status = 400) => Object.assign(new Error(msg), { status });

/* What the checkout needs to show (or resume) a started payment. Only what
   the payer already sees on screen — never the number they pay from. */
function directView(c) {
  if (!c.directExpiresAt || !c.bankAccount) return null;
  const a = c.bankAccount;
  return {
    way: c.directWay || null,
    expiresAt: c.directExpiresAt,
    notified: !!c.transferNotified,
    account: a.kind === 'momo'
      ? { kind: 'momo', network: a.network, number: a.accountNumber, accountName: a.accountName }
      : { kind: 'bank', bankName: a.bankName, number: a.accountNumber, accountName: a.accountName },
  };
}

router.post('/charges/:reference/direct', payLimiter, loadCharge, ah(async (req, res) => {
  let charge = req.charge;
  const b = req.body || {};
  const currency = charge.currency || 'GHS';
  if (charge.status !== 'pending') throw directErr('This payment is already closed.', 409);
  if (charge.transferNotified) return res.status(200).json({ direct: directView(charge) });

  const name = String(b.name || '').trim().replace(/\s+/g, ' ').slice(0, 100);
  if (name.length < 2) throw directErr(currency === 'NGN'
    ? 'Enter the name on the bank account you will pay from.'
    : 'Enter the name registered on the wallet you will pay from.');
  let number = String(b.number || '').replace(/[\s()-]/g, '');

  let way, pool;
  const ghBank = currency === 'GHS' && String(b.way || '').toLowerCase() === 'bank transfer';
  if (ghBank) {
    way = 'Bank transfer';
    if (!/^\d{8,16}$/.test(number)) throw directErr('Enter the bank account number you will pay from.');
    pool = await receivingPool('GHS', way);
    if (!pool.length) throw directErr('No bank account is available right now. Choose another way to pay.', 404);
  } else if (currency === 'GHS') {
    way = MOMO_NETWORKS.find((x) => x.toLowerCase() === String(b.way || '').toLowerCase());
    if (!way) throw directErr('Choose how you want to pay.');
    if (/^\+?233\d{9}$/.test(number)) number = '0' + number.slice(-9);
    if (!/^0\d{9}$/.test(number)) throw directErr(`Enter your ${way} number, e.g. 024 123 4567.`);
    pool = await receivingPool('GHS', way);
    if (!pool.length) throw directErr(`No ${way} number is available right now. Choose another way to pay.`, 404);
  } else if (currency === 'NGN') {
    way = 'Bank transfer';
    if (!/^\d{10}$/.test(number)) throw directErr('Enter the 10-digit account number you will pay from.');
    pool = await receivingPool('NGN', way);
    if (!pool.length) throw directErr('No bank account is available right now. Please try again shortly.', 404);
  } else {
    throw directErr('This payment cannot be paid this way.');
  }

  for (let attempt = 0; attempt < 3; attempt++) {
    if (charge.status !== 'pending') throw directErr('This payment is already closed.', 409);
    if (charge.transferNotified) return res.json({ direct: directView(charge) });
    /* Keep the number already given if it fits the chosen way — a reload or a
       second tap must not hand the payer a different account. */
    const cur = charge.bankAccount;
    /* Only if it is still in the pool: an agent who went offline (or was
       suspended) since the page first loaded must not be handed out. */
    const keep = cur && pool.some((p) => p.id === cur.id);
    if (!keep) charge.bankAccount = { ...pool[crypto.randomInt(pool.length)] };
    charge.payerName = name;
    charge.payerNumber = number;
    charge.directWay = way;
    charge.directExpiresAt = Date.now() + DIRECT_WINDOW_MS;
    if (await store.charges.update(charge)) return res.status(201).json({ direct: directView(charge) });
    charge = await store.charges.byReference(charge.reference);
  }
  throw directErr('Could not get payment details. Please try again.', 409);
}));

/* Cancel before sending: frees the assigned number and keeps the charge open
   (the merchant's order is untouched), so the payer can start again. */
router.post('/charges/:reference/direct/cancel', payLimiter, loadCharge, ah(async (req, res) => {
  let charge = req.charge;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (charge.status === 'success') return res.json({ state: 'success' });
    if (charge.transferNotified) {
      throw directErr('This payment can no longer be cancelled. If you paid, it will be confirmed shortly.', 409);
    }
    if (!charge.directExpiresAt) return res.json({ state: 'cancelled' });
    delete charge.bankAccount;
    delete charge.directExpiresAt;
    delete charge.directWay;
    delete charge.payerNumber;
    if (await store.charges.update(charge)) return res.json({ state: 'cancelled' });
    charge = await store.charges.byReference(charge.reference);
  }
  throw directErr('Please tap the button again.', 409);
}));

/* A receipt screenshot sent as a data URL. Only PNG, JPEG and WebP, and the
   bytes must really be that kind of image (checked by their signature, not by
   the label the browser put on them), so nothing else can be stored and later
   shown to an admin. */
const RECEIPT_MAX_BYTES = 3 * 1024 * 1024;
function parseReceipt(v) {
  const bad = (msg) => Object.assign(new Error(msg), { status: 400 });
  const m = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(typeof v === 'string' ? v : '');
  if (!m) throw bad('The screenshot must be a PNG, JPG or WebP image.');
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > RECEIPT_MAX_BYTES) throw bad('The screenshot is too large (3 MB at most).');
  const sig = {
    png: buf.length > 8 && buf.readUInt32BE(0) === 0x89504e47,
    jpeg: buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
    webp: buf.length > 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP',
  };
  if (!sig[m[1]]) throw bad('That file is not a readable image. Upload a screenshot of your receipt.');
  return { mime: 'image/' + m[1], buf };
}

/* Called by checkout when customer views static bank details — emails admin once per charge */
router.post('/charges/:reference/notify-transfer', payLimiter, loadCharge, ah(async (req, res) => {
  const charge = req.charge;
  const { payerName, senderName, transferReference, screenshot } = req.body || {};
  let receipt = null;
  /* A bank transfer is matched by hand against the bank statement, so the payer
     must say what will show there: the sender name on the transfer and the
     transaction reference from their bank receipt. Nigerian payers on the
     Accrue-style screen also upload a screenshot of the receipt (the owner's
     choice). The first submission is kept, so a later call cannot rewrite
     what the admin checks. */
  if (charge.bankAccount) {
    const name = String(senderName || '').trim().slice(0, 100);
    const tref = String(transferReference || '').trim().slice(0, 64);
    /* The Accrue-style flow collects the sender name and the number they pay
       from up front, so the receipt reference is optional there — the wallet
       or statement shows that number. The older screens still send both. */
    const started = Boolean(charge.directExpiresAt && charge.payerNumber && charge.payerName);
    if (!started && (!name || !tref)) {
      throw Object.assign(new Error('Enter the sender name and the transfer reference number.'), { status: 400 });
    }
    /* Nigerian bank transfers still need the receipt's transaction reference
       (the owner's choice): it is what the admin finds on the bank statement.
       Only Ghana MoMo may skip it. */
    if (started && !tref && !charge.transferNotified && charge.bankAccount.kind !== 'momo') {
      throw Object.assign(new Error('Enter the transaction reference from your bank receipt.'), { status: 400 });
    }
    /* ...and a screenshot of that receipt. Optional anywhere else, but checked
       and kept whenever one is sent. */
    if (!charge.transferNotified) {
      if (screenshot) receipt = parseReceipt(screenshot);
      else if (started && charge.bankAccount.kind !== 'momo') {
        throw Object.assign(new Error('Upload a screenshot of your bank receipt.'), { status: 400 });
      }
    }
    if (!charge.transferNotified) {
      if (name) charge.payerName = name;
      if (tref) charge.transferReference = tref;
    }
  } else if (payerName && String(payerName).trim() && !charge.payerName) {
    charge.payerName = String(payerName).trim();
  }
  if (charge.transferNotified) { await store.charges.update(charge); return res.json({ ok: true }); }
  /* Saved before the charge is marked: if the charge write then loses a race,
     the checkout resends the same screenshot, which simply replaces this. */
  if (receipt) {
    await store.receipts.save(charge.reference, receipt.mime, receipt.buf);
    charge.hasReceipt = true;
  }
  charge.transferNotified = true;
  charge.notifiedAt = Date.now();
  /* A concurrent write (the checkout's status poll) would otherwise drop the
     sender details silently; failing lets the checkout resubmit them. */
  if (!(await store.charges.update(charge))) {
    throw Object.assign(new Error('Please tap the button again.'), { status: 409 });
  }
  /* Paid into an agent's account: the agent is the one who can see it, so
     they are told to check and confirm it. */
  const ba = charge.bankAccount;
  if (ba && ba.agentId) {
    const agent = await store.agents.byId(ba.agentId);
    if (agent) {
      sendAgentPaymentAlert(agent.email, {
        reference: charge.reference,
        amount: fees.payableAmount(charge),
        currency: charge.currency || 'GHS',
        payerName: charge.payerName || null,
        payerNumber: charge.payerNumber || null,
        transferReference: charge.transferReference || null,
        account: `${ba.bankName} · ${ba.accountNumber}`,
        receipt,
      }).catch((err) => console.warn('[agent-alert]', err.message));
    }
  }
  const toList = await adminEmails();
  if (toList.length) {
    const merchant = await store.merchants.byId(charge.merchantId);
    sendPendingTransferAlert(toList, {
      reference: charge.reference,
      amount: fees.payableAmount(charge),   // what the payer sent, fee included — the statement figure
      currency: charge.currency || 'GHS',
      merchantName: merchant ? merchant.businessName : 'Unknown',
      senderName: charge.bankAccount ? charge.payerName : null,
      transferReference: charge.transferReference || null,
      payerNumber: charge.payerNumber || null,
      bankAccount: charge.bankAccount || null,
      receipt,
    }).catch(err => console.warn('[transfer-alert]', err.message));
  }
  res.json({ ok: true });
}));

/* The payer's receipt screenshot, for the admin's Confirmations card. Sent as
   a data URL in JSON because admin calls carry a Bearer token, which an
   <img src> cannot send. */
router.get('/admin/charges/:reference/receipt', requireAdminAuth, ah(async (req, res) => {
  const r = await store.receipts.get(req.params.reference);
  if (!r) throw Object.assign(new Error('No screenshot was uploaded for this payment.'), { status: 404 });
  res.set('Cache-Control', 'no-store');
  res.json({ mime: r.mime, createdAt: r.createdAt, dataUrl: `data:${r.mime};base64,${r.image.toString('base64')}` });
}));

/* What the app sees as the caller's address, and the proxy chain behind it.
   Rate limits key on req.ip, so this is how to check TRUST_PROXY_HOPS is
   right for the hosting in front of the app (a CDN adds a hop). Admin-only. */
router.get('/admin/diagnostics/ip', requireAdminAuth, (req, res) => {
  res.json({
    ip: req.ip,
    ips: req.ips,
    xForwardedFor: req.headers['x-forwarded-for'] || null,
    xRealIp: req.headers['x-real-ip'] || null,
    socket: req.socket.remoteAddress,
    trustProxy: req.app.get('trust proxy'),
  });
});

/* The counterpart to mark-paid: the admin checked the bank and the transfer
   never arrived. The charge fails with the admin's reason, which the payer's
   checkout shows if it is still open, and the merchant gets charge.failed. */
/* Shared by the admin and by an agent confirming a payment into their own
   account. `by` is { type: 'admin'|'agent', id, name } and is kept on the
   charge so the record shows who decided. */
async function rejectCharge(charge, reason, by) {
  if (charge.status === 'success') throw Object.assign(new Error('Charge is already paid — it cannot be rejected.'), { status: 409 });
  if (charge.status === 'failed') throw Object.assign(new Error('Charge is already rejected or failed.'), { status: 409 });
  charge.status = 'failed';
  charge.failure = { message: reason, rejectedBy: by.type === 'admin' ? (by.name || 'admin') : `agent ${by.name}` };
  charge.decidedBy = by;
  charge.rejectedAt = Date.now();
  charge.updatedAt = Date.now();
  /* Deliberate human decision — same reasoning as mark-paid. */
  await store.charges.forceUpdate(charge);
  console.log(`[${by.type}] ${by.name} rejected ${charge.reference}: ${reason}`);
  const merchant = await store.merchants.byId(charge.merchantId);
  if (merchant) webhooks.emit(merchant, 'charge.failed', charge).catch(() => {});
  return charge;
}

router.post('/admin/charges/:reference/reject', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const charge = await store.charges.byReference(req.params.reference);
  if (!charge) throw Object.assign(new Error('Charge not found.'), { status: 404 });
  const reason = String((req.body && req.body.reason) || '').trim().slice(0, 200) || 'Payment not received.';
  res.json({ charge: await rejectCharge(charge, reason, { type: 'admin', name: req.adminEmail || 'admin' }) });
}));

router.post('/admin/charges/:reference/mark-paid', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const charge = await store.charges.byReference(req.params.reference);
  if (!charge) throw Object.assign(new Error('Charge not found.'), { status: 404 });
  res.json({ charge: await markChargePaid(charge, { type: 'admin', name: req.adminEmail || 'admin' }) });
}));

async function markChargePaid(charge, by) {
  if (charge.status === 'success') throw Object.assign(new Error('Charge is already marked as paid.'), { status: 409 });
  charge.status = 'success';
  charge.paidAt = Date.now();
  charge.method = charge.method || 'bank_transfer';
  charge.updatedAt = Date.now();
  charge.decidedBy = by;
  charge.successEmailSent = true;
  /* Deliberate admin override — must land even against a concurrent poll. */
  await store.charges.forceUpdate(charge);
  const merchant = await store.merchants.byId(charge.merchantId);
  if (merchant) {
    webhooks.emit(merchant, 'charge.success', charge).catch(() => {});
    if ((charge.mode || 'test') === 'live') {
      const toList = await adminEmails();
      if (toList.length) {
        sendDepositAlert(toList, {
          reference: charge.reference,
          amount: charge.amount,
          currency: charge.currency || 'GHS',
          merchantName: merchant.businessName,
          customerEmail: charge.customerEmail,
          payerName: charge.payerName,
          method: charge.method,
        }).catch(err => console.warn('[deposit-alert]', err.message));
      }
    }
  }
  return charge;
}

/* ========================= Nalopay integration ========================== */

async function emitWebhookIfTerminal(charge) {
  if (charge.status !== 'success' && charge.status !== 'failed') return;
  const merchant = await store.merchants.byId(charge.merchantId);
  if (!merchant) return;
  const type = charge.status === 'success' ? 'charge.success' : 'charge.failed';
  webhooks.emit(merchant, type, charge).catch(() => {});
  /* One alert per successful payment is the largest consumer of the email
     quota — on a busy day it can exhaust Resend's free 100/day and block
     signup OTPs. Set DEPOSIT_ALERTS=off to reserve the quota for OTPs. */
  const alertsOff = String(process.env.DEPOSIT_ALERTS || '').toLowerCase() === 'off';
  if (!alertsOff && charge.status === 'success' && !charge.successEmailSent && (charge.mode || 'test') === 'live') {
    charge.successEmailSent = true;
    await store.charges.update(charge);
    const toList = await adminEmails();
    if (toList.length) {
      sendDepositAlert(toList, {
        reference: charge.reference,
        amount: charge.amount,
        currency: charge.currency || 'GHS',
        merchantName: merchant.businessName,
        customerEmail: charge.customerEmail,
        payerName: charge.payerName,
        method: charge.method,
      }).catch(err => console.warn('[deposit-alert]', err.message));
    }

    /* The merchant is the one who has actually been paid, so they get their
       own notice. Sent separately from the admin alert rather than as an extra
       recipient: different wording, and it links to their dashboard, not the
       admin console. Failure is logged, never allowed to affect the charge. */
    if (merchant.email) {
      sendMerchantDepositNotice(merchant.email, {
        reference: charge.reference,
        amount: charge.amount,
        currency: charge.currency || 'GHS',
        businessName: merchant.businessName,
        payerName: charge.payerName,
        method: charge.method,
      }).catch(err => console.warn('[merchant-deposit-notice]', err.message));
    }
  }
}

function normalizePhone(raw) {
  const d = String(raw || '').replace(/\D/g, '');
  if (d.startsWith('233') && d.length >= 12) return d;
  if (d.startsWith('0') && d.length >= 10) return '233' + d.slice(1);
  return d;
}

/* Nalopay exposes three states only — PENDING / COMPLETED / FAILED. There is
   no OTP or PIN step: mobile money is approved on the payer's handset, and
   cards are handled on Nalopay's hosted page. Applies the terminal state to
   the charge and returns the `next` value the checkout UI expects. */
function applyNalopayStatus(charge, nalopayStatus, extra = {}) {
  const mapped = nalopay.mapStatus(nalopayStatus);
  const now = Date.now();

  /* Nalopay's status payload carries no decline reason, so record everything
     it does return. Without this a failed charge is just "Payment failed",
     which is undiagnosable after the fact. */
  if (extra.raw) {
    charge.nalopay = {
      status: nalopayStatus,
      reference: extra.raw.reference,
      charges: extra.raw.charges,
      amountAfterCharges: extra.raw.amount_after_charges,
      reportedAmount: extra.raw.amount,
      observedAt: now,
    };
  }

  /* Terminal states are final. A late or duplicate status check must never
     flip an already-paid charge to failed — that would silently erase a
     collected payment from the merchant's balance. */
  if (charge.status === 'success' || charge.status === 'failed') {
    return { next: charge.status };
  }

  if (mapped === 'success') {
    charge.status = 'success';
    charge.paidAt = now;
    charge.updatedAt = now;
    charge.resolvedInMs = charge.createdAt ? now - charge.createdAt : null;
    charge.auth = Object.assign({ provider: 'nalopay' }, charge.auth, extra.auth);
  } else if (mapped === 'failed') {
    charge.status = 'failed';
    charge.updatedAt = now;
    charge.resolvedInMs = charge.createdAt ? now - charge.createdAt : null;
    charge.failure = { message: extra.message || 'Payment failed', nalopayStatus };
  }
  return { next: mapped };
}

/* MCASH's mirror of applyNalopayStatus. Same rules: terminal states are
   final, unknown statuses stay pending, and everything the IPN reported is
   kept on the charge for diagnosis. */
function applyMcashStatus(charge, mcashStatus, extra = {}) {
  const mapped = mcash.mapStatus(mcashStatus);
  const now = Date.now();

  if (extra.raw) {
    charge.mcash = {
      status: mcashStatus,
      transactionId: extra.raw.payment_trx_id || extra.raw.transaction_id || null,
      charges: extra.raw.charge || extra.raw.charges,
      reportedAmount: extra.raw.amount,
      reportedCurrency: extra.raw.currency,
      observedAt: now,
    };
  }

  if (charge.status === 'success' || charge.status === 'failed') {
    return { next: charge.status };
  }

  if (mapped === 'success') {
    charge.status = 'success';
    charge.paidAt = now;
    charge.updatedAt = now;
    charge.resolvedInMs = charge.createdAt ? now - charge.createdAt : null;
    charge.auth = Object.assign({ provider: 'mcash' }, charge.auth, extra.auth);
  } else if (mapped === 'failed') {
    charge.status = 'failed';
    charge.updatedAt = now;
    charge.resolvedInMs = charge.createdAt ? now - charge.createdAt : null;
    charge.failure = { message: extra.message || 'Payment failed', mcashStatus };
  }
  return { next: mapped };
}

/* Upper bound on a single charge, in major units. Guards against overflow
   values (Infinity, 1e400) and typos with an extra three zeros. */
const MAX_AMOUNT_MAJOR = 1_000_000;

/* Nalopay network codes. Vodafone Ghana rebranded to Telecel — accept both. */
const NETWORKS = { MTN: 'MTN', VODAFONE: 'TELECEL', TELECEL: 'TELECEL', AIRTELTIGO: 'AT', AT: 'AT' };

function originOf(req) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  return `${proto}://${req.get('host')}`;
}
function nalopayCallbackUrl(req) { return `${originOf(req)}/api/webhooks/nalopay`; }

/* Pull our own charge reference back out of a callback. Collections echo
   `extra_data` verbatim; hosted checkout only echoes the product summary, so
   the reference is smuggled through a product's metadata. */
function cowrieRefFromCallback(body) {
  const ex = body && body.extra_data;
  if (!ex) return null;
  if (ex.cowrie_reference) return ex.cowrie_reference;
  if (Array.isArray(ex.products)) {
    for (const p of ex.products) {
      if (p && p.metadata && p.metadata.cowrie_reference) return p.metadata.cowrie_reference;
    }
  }
  return null;
}

/* MCASH is hosted-checkout only: mobile money and card are both completed on
   MCASH's own page, so every method resolves to a redirect. Settlement then
   arrives via the signed IPN — there is nothing to poll. */
async function payWithMcash(req, res) {
  const charge = req.charge;
  const mode = (charge.mode || 'test') === 'live' ? 'live' : 'test';

  const { method, payerName } = req.body || {};
  if (payerName && String(payerName).trim()) { charge.payerName = String(payerName).trim(); }
  if (method !== 'mobile_money' && method !== 'card') {
    const e = new Error('MCASH supports mobile money and card payments only.');
    e.status = 400; throw e;
  }

  /* With API keys the hosted checkout is used; without them, live payments
     fall back to the static pay-link. */
  const useApi = mode === 'test' ? mcash.sandboxConfigured() : mcash.configured();
  if (!useApi) {
    if (mode === 'test') {
      const e = new Error(
        'Test mode is not available — payments are completed on the MCASH pay link, which moves real money. Use your live API key (pk_live_…), or set MCASH_TEST_PUBLIC_KEY / MCASH_TEST_SECRET_KEY sandbox keys.',
      );
      e.status = 400; throw e;
    }
    if (!mcash.paylinkUrl()) {
      const e = new Error('MCASH is not configured.'); e.status = 503; throw e;
    }
    /* Pay-link flow: the payer types the amount on MCASH's fixed page and
       nothing comes back to us, so there is NOTHING to settle against. The
       charge stays pending; the payer's "I've paid" only emails the admins
       (notify-transfer), and settlement happens exclusively through the
       admin console's mark-paid after checking the MCASH account — the same
       trust model as the static bank-transfer method. */
    /* Amount fingerprint. The IPN for a pay-link payment carries nothing that
       ties it to a charge except the amount, so the amount must identify the
       charge uniquely. When another open pay-link charge already expects the
       same figure, this payer is asked for a few pesewas more (20.01, 20.02…)
       — the surcharge is at most GHS 0.99 and makes auto-confirmation
       unambiguous. A repeat attempt keeps its fingerprint so the payer never
       sees the figure change between retries. */
    const payable = fees.payableAmount(charge);
    const open = (await store.charges.pendingPaylink()).filter((c) => c.reference !== charge.reference);
    const taken = new Set(open.map((c) => c.mcashPayAmount || fees.payableAmount(c)));
    let payAmount = (charge.mcashPayAmount && !taken.has(charge.mcashPayAmount)) ? charge.mcashPayAmount : payable;
    if (taken.has(payAmount)) {
      for (let delta = 1; delta <= 99; delta++) {
        if (!taken.has(payable + delta)) { payAmount = payable + delta; break; }
      }
    }

    await saveChargeWithRetry(charge, (c) => {
      c.method = method;
      c.mcashPaylink = true;
      c.mcashPayAmount = payAmount;
      c.attemptCount = (c.attemptCount || 0) + 1;
      c.lastAttemptAt = Date.now();
      c.updatedAt = Date.now();
      c.auth = { provider: 'mcash', channel: 'paylink' };
    });
    /* Amount rides along as a query parameter — if MCASH's page reads it the
       field arrives pre-filled; if not it is harmlessly ignored. */
    const plUrl = mcash.paylinkUrl();
    return res.json({
      charge,
      next: 'paylink',
      detail: {
        url: `${plUrl}${plUrl.includes('?') ? '&' : '?'}amount=${mcash.toMajor(payAmount)}`,
        amountMajor: mcash.toMajor(payAmount),
        currency: charge.currency || 'GHS',
        reference: charge.reference,
      },
    });
  }

  /* Fresh identifier per attempt, like the Nalopay attemptRef — the IPN echoes
     it back and byMcashRef() maps it to this charge. It also goes into the
     IPN's HMAC, so it must be sent verbatim. */
  const attemptRef = `cwr_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  const returnUrl = `${originOf(req)}/checkout?reference=${encodeURIComponent(charge.reference)}`;

  const data = await mcash.initiate({
    mode,
    identifier: attemptRef,
    /* The payer is charged the total — the merchant's amount plus the
       platform fee. charge.amount stays what the merchant receives. */
    amountMinor: fees.payableAmount(charge),
    currency: charge.currency || 'GHS',
    details: `KassifyPay ${charge.reference}`,
    customerName: charge.payerName || 'Customer',
    /* customer_email is required by MCASH; most checkout links carry none. */
    customerEmail: charge.customerEmail || 'payments@kassifypay.com',
    ipnUrl: `${originOf(req)}/api/webhooks/mcash`,
    successUrl: returnUrl,
    cancelUrl: returnUrl,
  });
  console.log('[MCASH /initiate]', JSON.stringify({ ok: data.success === 'ok', http: data.httpStatus, mode }));
  if (data.success !== 'ok' || !data.url) {
    const msg = (data.error && (data.error.message || data.error)) || data.message || 'Could not start the payment session.';
    throw Object.assign(new Error(typeof msg === 'string' ? msg : 'Could not start the payment session.'), { status: 400 });
  }

  await saveChargeWithRetry(charge, (c) => {
    c.method = method;
    c.mcashRef = attemptRef;
    c.mcashMode = mode;
    c.attemptCount = (c.attemptCount || 0) + 1;
    c.lastAttemptAt = Date.now();
    c.updatedAt = Date.now();
    c.auth = { provider: 'mcash', channel: method === 'card' ? 'card' : 'mobile_money' };
  });
  return res.json({ charge, next: 'redirect', detail: data.url });
}

router.post('/charges/:reference/pay', payLimiter, loadCharge, ah(async (req, res) => {
  const charge = req.charge;
  if (charge.status === 'success' || charge.status === 'failed') return res.json({ charge, next: charge.status });

  if ((await activeProvider()) === 'mcash') return payWithMcash(req, res);

  if (!nalopay.configured()) {
    const e = new Error('Nalopay is not configured.'); e.status = 503; throw e;
  }

  /* Nalopay has no sandbox: every collection hits the live account and moves
     real money. Under Paystack a test key meant a simulated charge, so a
     test-mode charge here would silently take real funds while being labelled
     "test". Refuse rather than let that happen. */
  if ((charge.mode || 'test') !== 'live') {
    const e = new Error(
      'Test mode is not available — the payment provider has no sandbox, so every charge moves real money. Use your live API key (pk_live_…).',
    );
    e.status = 400; throw e;
  }

  const { method, phone, provider, payerName } = req.body || {};
  if (payerName && String(payerName).trim()) { charge.payerName = String(payerName).trim(); }

  /* Nalopay treats `reference` as the idempotency key, so each attempt needs
     a fresh one. Keep it SHORT and in KassifyPay's native cwr_ format — Nalopay
     rejects long / underscore-heavy references, and a merchant's own
     charge.reference can be long (e.g. an integrator's cgw_… id). We map the
     attempt back to the charge via nalopayOrderId + cowrie_reference metadata. */
  const attemptRef = `cwr_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

  if (method === 'mobile_money') {
    const network = NETWORKS[String(provider || '').toUpperCase()] || 'MTN';
    const account = normalizePhone(phone);
    if (account.length < 12) {
      const e = new Error('Mobile money number is invalid.'); e.status = 400; throw e;
    }
    const data = await nalopay.collection({
      accountNumber: account,
      accountName: charge.payerName || 'Customer',
      network,
      /* The payer is charged the total — the merchant's amount plus the
         platform fee. charge.amount stays what the merchant receives. */
      amountMinor: fees.payableAmount(charge),
      reference: attemptRef,
      callbackUrl: nalopayCallbackUrl(req),
      description: `KassifyPay ${charge.reference}`,
      extraData: { cowrie_reference: charge.reference },
    });
    console.log('[Nalopay /collection]', JSON.stringify({ ok: !!data.success, code: data.code, status: data.data && data.data.status, http: data.httpStatus }));
    if (!data.success || !data.data) {
      const msg = data.error ? `${data.error.description}` : (data.code || 'Charge failed');
      throw Object.assign(new Error(msg), { status: 400 });
    }
    /* Losing this write would strand the charge: without nalopayOrderId there
       is no way to poll Nalopay for the outcome, so a real payment could never
       be confirmed. Retry rather than write once and hope. */
    await saveChargeWithRetry(charge, (c) => {
      c.method = 'mobile_money';
      c.nalopayOrderId = data.data.order_id;
      c.nalopayRef = attemptRef;
      c.attemptCount = (c.attemptCount || 0) + 1;
      c.lastAttemptAt = Date.now();
      c.updatedAt = Date.now();
      c.auth = { provider: 'nalopay', channel: 'mobile_money', network, phone: account.slice(-10) };
      /* Nalopay sometimes hands back a USSD string the payer can dial to
         approve. It was being returned and dropped on the floor, which is
         exactly what a payer whose prompt never arrived needs. Kept on the
         charge so it survives a page reload too. */
      if (data.data.otp_code) c.ussdCode = String(data.data.otp_code);
    });
    /* Always PENDING here — the payer approves the prompt on their handset and
       the checkout polls. `otp_code` is a USSD string to dial, not an OTP. */
    return res.json({ charge, next: 'pending', detail: data.data.otp_code || null, ussdCode: data.data.otp_code || null });
  }

  if (method === 'card') {
    const data = await nalopay.checkoutSession({
      orderId: attemptRef,
      customerName: charge.payerName || 'Customer',
      referralUrl: `${originOf(req)}/checkout?reference=${encodeURIComponent(charge.reference)}`,
      callbackUrl: nalopayCallbackUrl(req),
      reference: attemptRef,
      mode: 'CARD',
      products: [{
        name: `Payment ${charge.reference}`,
        count: 1,
        price: nalopay.toMajor(fees.payableAmount(charge)),
        /* Only path back to our charge — checkout callbacks echo the summary,
           not the arbitrary extra_data that collections return. */
        metadata: { cowrie_reference: charge.reference },
      }],
      itemCount: 1,
      totalMinor: fees.payableAmount(charge),
    });
    console.log('[Nalopay /checkout]', JSON.stringify({ ok: !!data.success, code: data.code, http: data.httpStatus }));
    if (!data.success || !data.data || !data.data.checkout_url) {
      const msg = data.error ? `${data.error.description}` : (data.code || 'Checkout session failed');
      throw Object.assign(new Error(msg), { status: 400 });
    }
    await saveChargeWithRetry(charge, (c) => {
      c.method = 'card';
      c.nalopayRef = attemptRef;
      c.attemptCount = (c.attemptCount || 0) + 1;
      c.lastAttemptAt = Date.now();
      c.updatedAt = Date.now();
      c.auth = { provider: 'nalopay', channel: 'card' };
    });
    /* Hosted page is a full redirect — there is no inline/access-code mode. */
    return res.json({ charge, next: 'redirect', detail: data.data.checkout_url });
  }

  const e = new Error('Nalopay supports mobile money and card payments only.');
  e.status = 400; throw e;
}));

/* store.charges.update() is version-checked and returns null when another
   writer got there first. `apply` is re-run against a freshly loaded copy on
   each attempt, so it must be safe to repeat — applyNalopayStatus is, because
   it refuses to change an already-terminal charge. The caller's object is
   updated in place with whatever finally landed. */
async function saveChargeWithRetry(charge, apply, attempts = 4) {
  let current = charge;
  for (let i = 0; i < attempts; i++) {
    const result = apply(current);
    if (await store.charges.update(current)) {
      if (current !== charge) Object.assign(charge, current);
      return result;
    }
    const fresh = await store.charges.byReference(charge.reference);
    if (!fresh) return null;           // charge deleted underneath us
    current = fresh;
  }
  const e = new Error('This charge is being updated, please try again.');
  e.status = 409; throw e;
}

/* Confirms a charge against Nalopay's own record. Never trusts a status that
   arrived over the wire — the order_id is looked up server-side. */
async function confirmWithNalopay(charge, orderId) {
  const id = orderId || charge.nalopayOrderId;
  if (!id) return { next: 'pending' };
  const data = await nalopay.collectionStatus(id);
  if (!data.success || !data.data) return { next: 'pending' };

  const result = await saveChargeWithRetry(charge, (c) => {
    if (!c.nalopayOrderId) c.nalopayOrderId = id;
    return applyNalopayStatus(c, data.data.status, { raw: data.data });
  });
  if (!result) return { next: 'pending' };
  await emitWebhookIfTerminal(charge);
  return result;
}

/* A pay-link IPN can land before its charge is flagged, or while a stale
   same-amount charge was still open. The checkout polls while the payer is on
   the waiting screen, so every poll retries the match — under exactly the
   webhook's uniqueness rules, in both directions: one unclaimed payment for
   the amount, and one open charge expecting it. */
async function settleFromRecordedIpns(charge) {
  /* Either figure identifies this charge: the fingerprint it displayed or the
     base payable amount — payers sometimes pay the round figure regardless,
     and records can predate a fingerprint assigned on a later attempt. */
  const figures = new Set([fees.payableAmount(charge)]);
  if (charge.mcashPayAmount) figures.add(charge.mcashPayAmount);
  const matches = (await store.mcashIpns.unclaimed()).filter((p) =>
    mcash.mapStatus(p.status) === 'success' && figures.has(mcash.toMinor(p.amount)));
  if (!matches.length) return;
  /* A payment whose payload names this very charge needs no uniqueness — the
     reference plus the amount already identify it. */
  let rec = matches.find((p) => p.chargeRefHint === charge.reference) || null;
  if (!rec) {
    const contenders = (await store.charges.pendingPaylink())
      .filter((c) => c.reference === charge.reference ||
        figures.has(c.mcashPayAmount || 0) || figures.has(fees.payableAmount(c)));
    /* Same recency tie-break as the webhook: this charge wins if it is the
       only contender, or the only one with a fresh attempt. */
    let mine = contenders.length === 1 && contenders[0].reference === charge.reference;
    if (!mine && contenders.length > 1) {
      const fresh = contenders.filter((c) => Date.now() - (c.lastAttemptAt || 0) <= 30 * 60_000);
      mine = fresh.length === 1 && fresh[0].reference === charge.reference;
    }
    if (!mine) return;
    /* Any of the unclaimed same-amount payments is a genuine payment of the
       right figure, so which record gets consumed doesn't matter — take the
       newest. */
    rec = matches.slice().sort((a, b) => b.at - a.at)[0];
  }
  if (!rec) return;
  await saveChargeWithRetry(charge, (c) => applyMcashStatus(c, rec.status, {
    raw: { amount: rec.amount, currency: rec.currency, payment_trx_id: rec.transactionId },
  }));
  await emitWebhookIfTerminal(charge);
  if (charge.status === 'success') {
    rec.matchedReference = charge.reference;
    rec.autoSettled = true;
    await store.mcashIpns.update(rec);
  }
}

/* Background reconciliation — the guarantee that a verified payment never
   stays unconfirmed just because nobody was looking. Every couple of minutes
   (driven from server.js) each unclaimed verified successful payment is
   re-matched against the open pay-link charges under the same rules the
   webhook applies: reference hint first, then unique amount, then the
   fresh-attempt tie-break, then a unique fingerprint. Ambiguity keeps a
   payment unclaimed for the admin — it is never guessed away. */
async function reconcileMcashPayments() {
  const unclaimed = (await store.mcashIpns.unclaimed()).filter((p) => mcash.mapStatus(p.status) === 'success');
  if (!unclaimed.length) return;
  const open = await store.charges.pendingPaylink();
  if (!open.length) return;

  for (const rec of unclaimed) {
    const minor = mcash.toMinor(rec.amount);
    const fits = (c) => c.status === 'pending' && (c.mcashPayAmount === minor || fees.payableAmount(c) === minor);

    let target = rec.chargeRefHint ? (open.find((c) => c.reference === rec.chargeRefHint && fits(c)) || null) : null;
    if (!target) {
      const cands = open.filter(fits);
      if (cands.length === 1) target = cands[0];
      else if (cands.length > 1) {
        const fresh = cands.filter((c) => Date.now() - (c.lastAttemptAt || 0) <= 30 * 60_000);
        if (fresh.length === 1) target = fresh[0];
        if (!target) {
          /* Fingerprints are minted unique among open charges, so an exact
             fingerprint hit identifies the payer even in a crowd. */
          const fp = cands.filter((c) => c.mcashPayAmount === minor);
          if (fp.length === 1) target = fp[0];
        }
      }
    }
    if (!target) continue;

    await saveChargeWithRetry(target, (c) => applyMcashStatus(c, rec.status, {
      raw: { amount: rec.amount, currency: rec.currency, payment_trx_id: rec.transactionId },
    }));
    await emitWebhookIfTerminal(target);
    if (target.status === 'success') {
      rec.matchedReference = target.reference;
      rec.autoSettled = true;
      await store.mcashIpns.update(rec);
      console.log('[MCASH reconcile] settled', JSON.stringify({ reference: target.reference, amount: rec.amount }));
    }
  }
}
router.reconcileMcashPayments = reconcileMcashPayments;

router.get('/charges/:reference/poll', payLimiter, loadCharge, ah(async (req, res) => {
  const charge = req.charge;
  if (charge.status === 'success' || charge.status === 'failed') return res.json({ charge, next: charge.status });
  if (charge.mcashPaylink) {
    await settleFromRecordedIpns(charge);
    return res.json({ charge, next: charge.status === 'pending' ? 'pending' : charge.status });
  }
  const result = await confirmWithNalopay(charge);
  res.json({ charge, next: result.next });
}));

/* Called when the shopper returns from the hosted checkout page. */
router.get('/charges/:reference/verify', payLimiter, loadCharge, ah(async (req, res) => {
  const charge = req.charge;
  if (charge.status === 'success' || charge.status === 'failed') return res.json({ charge });
  await confirmWithNalopay(charge);
  res.json({ charge });
}));

/* Nalopay callbacks carry NO signature, so the body is treated as an untrusted
   nudge: it tells us which order to look at, and nothing more. The status is
   always re-fetched from Nalopay before a charge is marked paid. Without this,
   anyone who learns the callback URL could POST a forged COMPLETED. */
router.post('/webhooks/nalopay', webhookLimiter, ah(async (req, res) => {
  const body = req.body || {};
  const orderId = body.order_id;
  const cowrieRef = cowrieRefFromCallback(body);
  console.log('[Nalopay callback]', JSON.stringify({ orderId, claimed: body.status, ref: cowrieRef }));

  if (!orderId || !cowrieRef) return res.json({ received: true });

  const charge = await store.charges.byReference(cowrieRef);
  if (!charge) return res.json({ received: true });
  if (charge.status === 'success' || charge.status === 'failed') return res.json({ received: true });

  await confirmWithNalopay(charge, orderId);
  res.json({ received: true });
}));

/* MCASH IPN — the ONLY settlement path for MCASH charges (there is no
   status-lookup endpoint to re-check against). It is trusted solely because
   of its HMAC: signature = HMAC-SHA256(amount + identifier, secret key),
   uppercase hex, which a forger cannot produce without the secret. The amount
   is additionally checked against our own record so even a validly-signed IPN
   can never settle a charge for less than the payer owed. */
/* Every notification is kept (newest first, capped) so money arriving at
   MCASH is visible in the admin console — before this, a payment's only
   trace was a line in the Render logs. */
/* MCASH's real IPNs arrived with EMPTY bodies for hours: they are not sent as
   JSON or urlencoded, so the global parsers skipped them and req.body stayed
   {} — every notification recorded as nulls, nothing ever matched. The
   webhook therefore accepts any content type: multipart/form-data (classic
   PHP curl), raw JSON, urlencoded text, whatever — parsed here by hand. */
function parseMultipart(buf, contentType) {
  const m = /boundary="?([^";]+)"?/i.exec(contentType || '');
  if (!m) return {};
  const out = {};
  for (const part of buf.toString('utf8').split('--' + m[1])) {
    const nm = /name="([^"]+)"/i.exec(part);
    if (!nm) continue;
    const idx = part.indexOf('\r\n\r\n');
    if (idx === -1) continue;
    out[nm[1]] = part.slice(idx + 4).replace(/\r\n$/, '');
  }
  return out;
}

/* PHP-style bracket keys (data[amount]=…) flattened by multipart or
   querystring parsing get nested back into objects. */
function normalizeBrackets(flat) {
  const out = {};
  for (const [k, v] of Object.entries(flat || {})) {
    const m = /^([^\[]+)\[([^\]]+)\]$/.exec(k);
    if (m) {
      if (!out[m[1]] || typeof out[m[1]] !== 'object') out[m[1]] = {};
      out[m[1]][m[2]] = v;
    } else out[k] = v;
  }
  return out;
}

function coerceIpnBody(req) {
  let b = req.body;
  if (Buffer.isBuffer(b)) {
    const ct = String(req.headers['content-type'] || '');
    req._ipnRawText = b.toString('utf8').slice(0, 4000);
    if (/multipart\/form-data/i.test(ct)) return parseMultipart(b, ct);
    const text = b.toString('utf8').trim();
    if (text) {
      try { return JSON.parse(text); } catch { /* not JSON */ }
      try { return Object.fromEntries(new URLSearchParams(text)); } catch { /* not a query string */ }
    }
    return {};
  }
  if (typeof b === 'string') {
    req._ipnRawText = b.slice(0, 4000);
    try { return JSON.parse(b); } catch { /* not JSON */ }
    try { return Object.fromEntries(new URLSearchParams(b)); } catch { /* not a query string */ }
    return {};
  }
  return b || {};
}

/* A cwr_ reference the payer carried through a note/description field —
   scanned across the whole payload, since MCASH does not document what its
   pay-link IPN contains. When present it beats amount matching. */
function chargeRefHintFrom(body) {
  try {
    const m = JSON.stringify(body).match(/cwr_[a-z0-9]{6,}/i);
    return m ? m[0] : null;
  } catch { return null; }
}

router.post('/webhooks/mcash', webhookLimiter,
  /* Capture everything the global parsers don't handle (multipart, text,
     missing content-type) as a raw buffer for coerceIpnBody. */
  express.raw({
    type: (req) => {
      const t = String(req.headers['content-type'] || '');
      return !/json|urlencoded/i.test(t);
    },
    limit: '256kb',
  }),
  ah(async (req, res) => {
  const body = normalizeBrackets(coerceIpnBody(req));
  const d = (body.data && typeof body.data === 'object') ? body.data : {};
  const amountRaw = d.amount != null ? String(d.amount) : String(body['data[amount]'] ?? '');
  const identifier = body.identifier != null ? String(body.identifier) : null;
  console.log('[MCASH IPN]', JSON.stringify({ identifier, claimed: body.status, contentType: req.headers['content-type'] }));

  /* The full payload is kept (capped) because MCASH's pay-link IPN format is
     undocumented — the admin console shows it, which is how any field usable
     for matching gets discovered. */
  let raw = null;
  try { raw = (req._ipnRawText || JSON.stringify(body)).slice(0, 4000); } catch { /* unserialisable */ }

  const record = {
    id: genId('ipn_'),
    at: Date.now(),
    contentType: String(req.headers['content-type'] || '') || null,
    identifier,
    status: body.status != null ? String(body.status) : null,
    amount: amountRaw || null,
    currency: d.currency ? String(d.currency) : null,
    transactionId: d.payment_trx_id || d.transaction_id || null,
    chargeRefHint: chargeRefHintFrom(body),
    raw,
    verified: false,          // HMAC checked out against our secret key
    matchedReference: null,   // the KassifyPay charge this was tied to
    autoSettled: false,       // true when this notification marked it paid
  };

  /* API-mode charges carry the identifier we minted; pay-link payments carry
     MCASH's own, so `charge` stays null for those. */
  let charge = identifier ? await store.charges.byMcashRef(identifier) : null;
  const mode = charge && charge.mcashMode === 'test' ? 'test' : 'live';
  record.verified = Boolean(identifier && body.signature &&
    mcash.verifySignature({ amountRaw, identifier, signature: body.signature, mode }));

  /* The record is written BEFORE any settlement is attempted, and a redelivery
     of the same MCASH transaction reuses its existing row. Whatever happens
     after this point — a version-conflict, a crash, a restart — the payment is
     on file and the reconciler or the admin can still confirm it. Losing the
     record was how a real payment became unconfirmable. */
  let rec = record.transactionId ? await store.mcashIpns.byTransactionId(String(record.transactionId)) : null;
  if (rec && rec.matchedReference) return res.json({ received: true });
  if (rec) {
    rec.verified = rec.verified || record.verified;
    rec.chargeRefHint = rec.chargeRefHint || record.chargeRefHint;
  } else {
    rec = record;
    await store.mcashIpns.insert(rec);
  }

  try {
    if (charge) {
      rec.matchedReference = charge.reference;
      const settled = charge.status === 'success' || charge.status === 'failed';
      if (!rec.verified) {
        console.warn('[MCASH IPN] rejected: bad signature', JSON.stringify({ identifier }));
        rec.matchedReference = null;
      } else if (!settled && mcash.toMinor(amountRaw) !== fees.payableAmount(charge)) {
        /* The signed amount must be what this charge's payer owed. */
        console.warn('[MCASH IPN] rejected: amount mismatch', JSON.stringify({ identifier, reported: amountRaw, expected: fees.payableAmount(charge) }));
        rec.matchedReference = null;
      } else if (!settled) {
        await saveChargeWithRetry(charge, (c) => applyMcashStatus(c, body.status, { raw: d }));
        await emitWebhookIfTerminal(charge);
        rec.autoSettled = charge.status === 'success';
      }
    } else if (rec.verified && mcash.mapStatus(body.status) === 'success') {
      /* Pay-link payment. Exact reference beats everything: when the payload
         carries a cwr_ reference (the payer pasted it into the note, as the
         checkout asks) naming an open charge whose amount matches, that
         charge settles with no guessing. */
      const hinted = rec.chargeRefHint ? await store.charges.byReference(rec.chargeRefHint) : null;
      let pick = null;
      if (hinted && hinted.status !== 'success' && hinted.status !== 'failed' &&
          (hinted.mcashPayAmount === mcash.toMinor(amountRaw) || fees.payableAmount(hinted) === mcash.toMinor(amountRaw))) {
        pick = hinted;
      } else {
        /* Otherwise settle ONLY when the signed amount identifies exactly one
           recent open pay-link charge — with a recency tie-break so stale
           test charges never block real money. Genuine ambiguity waits for
           the reconciler or the admin. Unverified notifications never settle
           anything: the endpoint is public, an amount trivial to guess. */
        const cutoff = Date.now() - 48 * 3600_000;
        const candidates = (await store.charges.pendingPaylink())
          .filter((c) => (c.lastAttemptAt || c.createdAt || 0) >= cutoff)
          .filter((c) => c.mcashPayAmount === mcash.toMinor(amountRaw) || fees.payableAmount(c) === mcash.toMinor(amountRaw));
        rec.candidates = candidates.length;
        pick = candidates.length === 1 ? candidates[0] : null;
        if (!pick && candidates.length > 1) {
          const fresh = candidates.filter((c) => Date.now() - (c.lastAttemptAt || 0) <= 30 * 60_000);
          if (fresh.length === 1) pick = fresh[0];
        }
      }
      if (pick) {
        charge = pick;
        await saveChargeWithRetry(charge, (c) => applyMcashStatus(c, body.status, { raw: d }));
        await emitWebhookIfTerminal(charge);
        rec.matchedReference = charge.reference;
        rec.autoSettled = charge.status === 'success';
      } else {
        console.log('[MCASH IPN] not auto-confirmed — reconciler will retry', JSON.stringify({ amount: amountRaw, candidates: rec.candidates }));
      }
    }
  } catch (e) {
    /* The record survives; the reconciler retries the match. */
    console.warn('[MCASH IPN] settle failed, record kept:', e.message);
  }

  await store.mcashIpns.update(rec);
  res.json({ received: true });
}));

router.get('/admin/mcash-payments', requireAdminAuth, ah(async (req, res) => {
  res.json({ payments: await store.mcashIpns.recent() });
}));

/* One-click confirmation from the admin console: applies a recorded MCASH
   payment to a specific charge. Restricted to signature-verified successful
   payments whose amount matches the charge exactly — an admin who wants to
   override those guards can still use the plain mark-paid route. */
router.post('/admin/mcash-payments/:id/apply', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const rec = await store.mcashIpns.byId(req.params.id);
  if (!rec) { const e = new Error('Payment record not found.'); e.status = 404; throw e; }
  if (!rec.verified || mcash.mapStatus(rec.status) !== 'success') {
    const e = new Error('Only signature-verified successful payments can be applied.'); e.status = 400; throw e;
  }
  if (rec.matchedReference) { const e = new Error('This payment is already applied to a charge.'); e.status = 409; throw e; }

  const charge = await store.charges.byReference(String((req.body || {}).reference || ''));
  if (!charge) { const e = new Error('Charge not found.'); e.status = 404; throw e; }
  if (charge.status === 'success' || charge.status === 'failed') {
    const e = new Error('That charge is already settled.'); e.status = 409; throw e;
  }
  const paidMinor = mcash.toMinor(rec.amount);
  if (paidMinor !== charge.mcashPayAmount && paidMinor !== fees.payableAmount(charge)) {
    const e = new Error('The payment amount does not match this charge.'); e.status = 400; throw e;
  }

  await saveChargeWithRetry(charge, (c) => applyMcashStatus(c, rec.status, {
    raw: { amount: rec.amount, currency: rec.currency, payment_trx_id: rec.transactionId },
  }));
  await emitWebhookIfTerminal(charge);
  rec.matchedReference = charge.reference;
  rec.appliedAt = Date.now();
  await store.mcashIpns.update(rec);
  res.json({ ok: true, charge: { reference: charge.reference, status: charge.status } });
}));

/* ========================= KYC ========================= */

router.post('/kyc', kycLimiter, requireAuth, requireActive, ah(async (req, res) => {
  const merchant = req.merchant;
  if (merchant.kycStatus === 'approved') {
    const e = new Error('Your account is already verified.'); e.status = 409; throw e;
  }
  const { fullName, phone, idType, idNumber, businessType, businessRegNumber, address, idFront, idBack, certificate } = req.body || {};
  if (!fullName || !phone || !idType || !idNumber || !address) {
    const e = new Error('fullName, phone, idType, idNumber and address are required.'); e.status = 400; throw e;
  }
  if (!idFront || !idBack) {
    const e = new Error('Front and back photos of your ID are required.'); e.status = 400; throw e;
  }
  if (!certificate) {
    const e = new Error('Business certificate or registration document is required.'); e.status = 400; throw e;
  }
  const MAX = 7 * 1024 * 1024; // base64 of a 5 MB file is ~6.7 MB; allow headroom
  for (const [label, val] of [['idFront', idFront], ['idBack', idBack], ['certificate', certificate]]) {
    if (typeof val !== 'string' || !val.startsWith('data:')) {
      const e = new Error(`${label} must be a valid data URL.`); e.status = 400; throw e;
    }
    if (val.length > MAX) {
      const e = new Error(`${label} exceeds the 5 MB limit.`); e.status = 400; throw e;
    }
  }
  /* Upload images to Cloudinary if configured; fall back to storing base64 */
  async function maybeUpload(dataUrl) {
    try {
      const url = await cloudinary.upload(dataUrl);
      return url || dataUrl;
    } catch (err) {
      console.warn('[KYC] Cloudinary upload failed, storing base64:', err.message);
      return dataUrl;
    }
  }
  const [storedFront, storedBack, storedCert] = await Promise.all([
    maybeUpload(idFront),
    maybeUpload(idBack),
    maybeUpload(certificate),
  ]);

  merchant.kycStatus = 'pending';
  merchant.kycData = {
    fullName: String(fullName).trim(),
    phone: String(phone).trim(),
    idType: String(idType).trim(),
    idNumber: String(idNumber).trim(),
    businessType: String(businessType || 'individual').trim(),
    businessRegNumber: String(businessRegNumber || '').trim(),
    address: String(address).trim(),
    idFront: storedFront,
    idBack: storedBack,
    certificate: storedCert,
  };
  merchant.kycSubmittedAt = Date.now();
  merchant.kycRejectionReason = null;
  await store.merchants.update(merchant);
  res.json({ merchant: publicMerchant(merchant) });
}));

router.get('/kyc', requireAuth, (req, res) => {
  const { kycStatus, kycData, kycSubmittedAt, kycReviewedAt, kycRejectionReason } = req.merchant;
  res.json({ kycStatus: kycStatus || 'none', kycData: kycData || null, kycSubmittedAt, kycReviewedAt, kycRejectionReason });
});

router.get('/admin/kyc', requireAdminAuth, ah(async (req, res) => {
  const all = await store.merchants.all();
  const merchants = all.filter(m => !m.demo).map(m => ({
    id: m.id, businessName: m.businessName, email: m.email,
    kycStatus: m.kycStatus || 'none', kycData: m.kycData || null,
    kycSubmittedAt: m.kycSubmittedAt, kycReviewedAt: m.kycReviewedAt,
    kycRejectionReason: m.kycRejectionReason,
  }));
  res.json({ merchants });
}));

router.post('/admin/kyc/:merchantId/approve', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  merchant.kycStatus = 'approved';
  merchant.kycReviewedAt = Date.now();
  merchant.kycRejectionReason = null;
  await store.merchants.update(merchant);
  sendKycApproved(merchant.email, merchant.businessName).catch(() => {});
  res.json({ merchant: publicMerchant(merchant) });
}));

/* Admin-created merchant account. Self-registration proves the email with an
   OTP; here the admin vouches for the merchant instead, so the account is
   created already verified. A password is generated when none is given and
   returned once in the response, along with the keys. */
router.post('/admin/merchants', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { businessName, email, password } = req.body || {};
  const name = String(businessName || '').trim();
  const lcEmail = String(email || '').trim().toLowerCase();
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(lcEmail)) {
    const e = new Error('businessName and a valid email are required.'); e.status = 400; throw e;
  }
  if (password != null && String(password).length < 8) {
    const e = new Error('password must be at least 8 characters.'); e.status = 400; throw e;
  }
  if (await store.merchants.byEmail(lcEmail)) {
    const e = new Error('An account with this email already exists.'); e.status = 409; throw e;
  }
  const pw = password != null ? String(password) : crypto.randomBytes(12).toString('base64url');
  const merchant = await store.merchants.insert({
    id: merchantId(),
    businessName: name,
    email: lcEmail,
    passwordHash: hashPassword(pw),
    publicKey:     apiKey('public', 'test'),
    secretKey:     apiKey('secret', 'test'),
    livePublicKey: apiKey('public', 'live'),
    liveSecretKey: apiKey('secret', 'live'),
    webhookSecret: 'whsec_' + apiKey('secret', 'test').slice(16),
    webhookUrl: null,
    demo: false,
    kycStatus: 'approved',
    kycReviewedAt: Date.now(),
    createdBy: req.adminEmail || 'admin',
    createdAt: Date.now(),
  });
  console.log(`[admin] ${req.adminEmail} created merchant ${merchant.id} (${name})`);
  res.status(201).json({ merchant: publicMerchant(merchant), password: password != null ? undefined : pw });
}));

router.post('/admin/kyc/:merchantId/reject', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const merchant = await store.merchants.byId(req.params.merchantId);
  if (!merchant) { const e = new Error('Merchant not found.'); e.status = 404; throw e; }
  const reason = String((req.body || {}).reason || '').trim() || 'Your submission did not meet our requirements.';
  merchant.kycStatus = 'rejected';
  merchant.kycReviewedAt = Date.now();
  merchant.kycRejectionReason = reason;
  await store.merchants.update(merchant);
  sendKycRejected(merchant.email, merchant.businessName, reason).catch(() => {});
  res.json({ merchant: publicMerchant(merchant) });
}));

/* ==================== Gateway Settings (Admin) ==================== */

const SUPPORTED_GATEWAYS = [
  /* ── Fully integrated ─────────────────────────────────────────────── */
  /* MCASH keys come from app.arkmah.com → Developer. test* = sandbox pair,
     live* = live pair. */
  { id: 'mcash',         name: 'MCASH (arkmah.com)', status: 'integrated', website: 'https://app.arkmah.com',       fields: { testPublicKey: 'Sandbox public key',                 testSecretKey: 'Sandbox secret key',                  livePublicKey: 'Live public key',                    liveSecretKey: 'Live secret key' } },
  /* Nalopay has no test/live key split — it uses a merchant_id + Basic token
     + secret key triple. The four generic slots are reused; the secret-bearing
     values must sit in *SecretKey fields because only those are masked. */
  { id: 'nalopay',       name: 'Nalopay',        status: 'integrated',   website: 'https://merchant.nalopay.com',   fields: { testPublicKey: 'Merchant ID',                        testSecretKey: 'Basic Auth token',                    livePublicKey: 'Not used — leave blank',             liveSecretKey: 'Secret key (for signing)' } },
  { id: 'paystack',      name: 'Paystack',       status: 'configurable', website: 'https://paystack.com',           fields: { testPublicKey: 'Test public key (pk_test_…)',        testSecretKey: 'Test secret key (sk_test_…)',         livePublicKey: 'Live public key (pk_live_…)',        liveSecretKey: 'Live secret key (sk_live_…)' } },

  /* ── Global ────────────────────────────────────────────────────────── */
  { id: 'stripe',        name: 'Stripe',          status: 'configurable', website: 'https://stripe.com',             fields: { testPublicKey: 'Test publishable key (pk_test_…)',  testSecretKey: 'Test secret key (sk_test_…)',         livePublicKey: 'Live publishable key (pk_live_…)',   liveSecretKey: 'Live secret key (sk_live_…)' } },
  { id: 'paypal',        name: 'PayPal',          status: 'configurable', website: 'https://developer.paypal.com',   fields: { testPublicKey: 'Sandbox client ID',                 testSecretKey: 'Sandbox client secret',               livePublicKey: 'Live client ID',                     liveSecretKey: 'Live client secret' } },
  { id: 'braintree',     name: 'Braintree',       status: 'configurable', website: 'https://braintreepayments.com',  fields: { testPublicKey: 'Sandbox merchant ID',               testSecretKey: 'Sandbox private key',                 livePublicKey: 'Production merchant ID',              liveSecretKey: 'Production private key' } },
  { id: 'adyen',         name: 'Adyen',           status: 'configurable', website: 'https://adyen.com',              fields: { testPublicKey: 'Test API key',                      testSecretKey: 'Test HMAC key',                       livePublicKey: 'Live API key',                        liveSecretKey: 'Live HMAC key' } },
  { id: 'checkoutcom',   name: 'Checkout.com',    status: 'configurable', website: 'https://checkout.com',           fields: { testPublicKey: 'Test public key (pk_test_…)',       testSecretKey: 'Test secret key (sk_test_…)',         livePublicKey: 'Live public key (pk_…)',              liveSecretKey: 'Live secret key (sk_…)' } },
  { id: 'worldpay',      name: 'Worldpay',        status: 'configurable', website: 'https://worldpay.com',           fields: { testPublicKey: 'Test client key',                   testSecretKey: 'Test service key',                    livePublicKey: 'Live client key',                     liveSecretKey: 'Live service key' } },
  { id: 'authorizenet',  name: 'Authorize.Net',   status: 'configurable', website: 'https://authorize.net',          fields: { testPublicKey: 'Test API login ID',                 testSecretKey: 'Test transaction key',                livePublicKey: 'Live API login ID',                   liveSecretKey: 'Live transaction key' } },
  { id: 'square',        name: 'Square',          status: 'configurable', website: 'https://squareup.com',           fields: { testPublicKey: 'Sandbox application ID',            testSecretKey: 'Sandbox access token',                livePublicKey: 'Production application ID',           liveSecretKey: 'Production access token' } },
  { id: 'twocheckout',   name: '2Checkout',       status: 'configurable', website: 'https://2checkout.com',          fields: { testPublicKey: 'Test merchant code',                testSecretKey: 'Test secret key',                     livePublicKey: 'Live merchant code',                  liveSecretKey: 'Live secret key' } },
  { id: 'klarna',        name: 'Klarna',          status: 'configurable', website: 'https://klarna.com',             fields: { testPublicKey: 'Playground username (UID)',         testSecretKey: 'Playground password',                 livePublicKey: 'Production username (UID)',            liveSecretKey: 'Production password' } },
  { id: 'mollie',        name: 'Mollie',          status: 'configurable', website: 'https://mollie.com',             fields: { testPublicKey: 'Test API key (test_…)',             testSecretKey: 'Test API key (same field)',            livePublicKey: 'Live API key (live_…)',               liveSecretKey: 'Live API key (same field)' } },
  { id: 'nuvei',         name: 'Nuvei',           status: 'configurable', website: 'https://nuvei.com',              fields: { testPublicKey: 'Test merchant ID',                  testSecretKey: 'Test merchant site secret key',       livePublicKey: 'Live merchant ID',                    liveSecretKey: 'Live merchant site secret key' } },
  { id: 'paysafe',       name: 'Paysafe',         status: 'configurable', website: 'https://paysafe.com',            fields: { testPublicKey: 'Test API key',                      testSecretKey: 'Test single-use token API key',       livePublicKey: 'Live API key',                        liveSecretKey: 'Live single-use token API key' } },
  { id: 'aeropay',       name: 'Aeropay',         status: 'configurable', website: 'https://aeropay.com',            fields: { testPublicKey: 'Test client ID',                    testSecretKey: 'Test client secret',                  livePublicKey: 'Live client ID',                      liveSecretKey: 'Live client secret' } },
  { id: 'amazonpay',     name: 'Amazon Pay',      status: 'configurable', website: 'https://pay.amazon.com',         fields: { testPublicKey: 'Sandbox merchant ID',               testSecretKey: 'Sandbox MWS auth token',              livePublicKey: 'Production merchant ID',              liveSecretKey: 'Production MWS auth token' } },

  /* ── Africa ────────────────────────────────────────────────────────── */
  { id: 'flutterwave',   name: 'Flutterwave',     status: 'configurable', website: 'https://flutterwave.com',        fields: { testPublicKey: 'Test public key (FLWPUBK_TEST-…)', testSecretKey: 'Test secret key (FLWSECK_TEST-…)',   livePublicKey: 'Live public key (FLWPUBK-…)',        liveSecretKey: 'Live secret key (FLWSECK-…)' } },
  { id: 'monnify',       name: 'Monnify',         status: 'configurable', website: 'https://monnify.com',            fields: { testPublicKey: 'Test API key',                      testSecretKey: 'Test secret key',                     livePublicKey: 'Live API key',                        liveSecretKey: 'Live secret key' } },
  { id: 'interswitch',   name: 'Interswitch',     status: 'configurable', website: 'https://developer.interswitch.com', fields: { testPublicKey: 'Test client ID',               testSecretKey: 'Test client secret',                  livePublicKey: 'Live client ID',                      liveSecretKey: 'Live client secret' } },
  { id: 'peachpayments', name: 'Peach Payments',  status: 'configurable', website: 'https://peachpayments.com',      fields: { testPublicKey: 'Test entity ID',                    testSecretKey: 'Test API key',                        livePublicKey: 'Live entity ID',                      liveSecretKey: 'Live API key' } },
  { id: 'payfast',       name: 'PayFast',         status: 'configurable', website: 'https://payfast.io',             fields: { testPublicKey: 'Test merchant ID',                  testSecretKey: 'Test merchant key',                   livePublicKey: 'Live merchant ID',                    liveSecretKey: 'Live merchant key' } },
  { id: 'ozow',          name: 'Ozow',            status: 'configurable', website: 'https://ozow.com',               fields: { testPublicKey: 'Test site code',                    testSecretKey: 'Test private key',                    livePublicKey: 'Live site code',                      liveSecretKey: 'Live private key' } },
  { id: 'dpopay',        name: 'DPO Pay',         status: 'configurable', website: 'https://dpopay.com',             fields: { testPublicKey: 'Test company token',                testSecretKey: 'Test service type code',              livePublicKey: 'Live company token',                  liveSecretKey: 'Live service type code' } },
  { id: 'pesapal',       name: 'Pesapal',         status: 'configurable', website: 'https://pesapal.com',            fields: { testPublicKey: 'Sandbox consumer key',              testSecretKey: 'Sandbox consumer secret',             livePublicKey: 'Live consumer key',                   liveSecretKey: 'Live consumer secret' } },
  { id: 'cellulant',     name: 'Cellulant / Tingg', status: 'configurable', website: 'https://cellulant.io',        fields: { testPublicKey: 'Test access key',                   testSecretKey: 'Test secret key',                     livePublicKey: 'Live access key',                     liveSecretKey: 'Live secret key' } },
  { id: 'fawry',         name: 'Fawry',           status: 'configurable', website: 'https://developer.fawrystaging.com', fields: { testPublicKey: 'Test merchant code',           testSecretKey: 'Test security key',                   livePublicKey: 'Live merchant code',                  liveSecretKey: 'Live security key' } },
  { id: 'vodapay',       name: 'VodaPay',         status: 'configurable', website: 'https://vodapay.vodacom.co.za',  fields: { testPublicKey: 'Staging app ID',                    testSecretKey: 'Staging app secret',                  livePublicKey: 'Production app ID',                   liveSecretKey: 'Production app secret' } },
  { id: 'ipay',          name: 'iPay Africa',     status: 'configurable', website: 'https://ipayafrica.com',         fields: { testPublicKey: 'Test vendor ID',                    testSecretKey: 'Test hash key',                       livePublicKey: 'Live vendor ID',                       liveSecretKey: 'Live hash key' } },

  /* ── Middle East ────────────────────────────────────────────────────── */
  { id: 'tap',           name: 'Tap Payments',    status: 'configurable', website: 'https://tap.company',            fields: { testPublicKey: 'Test public key (pk_test_…)',       testSecretKey: 'Test secret key (sk_test_…)',         livePublicKey: 'Live public key (pk_live_…)',        liveSecretKey: 'Live secret key (sk_live_…)' } },
  { id: 'paytabs',       name: 'PayTabs',         status: 'configurable', website: 'https://paytabs.com',            fields: { testPublicKey: 'Test profile ID',                   testSecretKey: 'Test server key',                     livePublicKey: 'Live profile ID',                     liveSecretKey: 'Live server key' } },

  /* ── Asia / India ───────────────────────────────────────────────────── */
  { id: 'razorpay',      name: 'Razorpay',        status: 'configurable', website: 'https://razorpay.com',           fields: { testPublicKey: 'Test key ID (rzp_test_…)',          testSecretKey: 'Test key secret',                     livePublicKey: 'Live key ID (rzp_live_…)',            liveSecretKey: 'Live key secret' } },
  { id: 'payu',          name: 'PayU',            status: 'configurable', website: 'https://payu.com',               fields: { testPublicKey: 'Test merchant key',                 testSecretKey: 'Test merchant salt',                  livePublicKey: 'Live merchant key',                   liveSecretKey: 'Live merchant salt' } },
  { id: 'ccavenue',      name: 'CCAvenue',        status: 'configurable', website: 'https://ccavenue.com',           fields: { testPublicKey: 'Test merchant ID',                  testSecretKey: 'Test working key',                    livePublicKey: 'Live merchant ID',                    liveSecretKey: 'Live working key' } },
  { id: 'cashfree',      name: 'Cashfree',        status: 'configurable', website: 'https://cashfree.com',           fields: { testPublicKey: 'Test app ID',                       testSecretKey: 'Test secret key',                     livePublicKey: 'Live app ID',                         liveSecretKey: 'Live secret key' } },
  { id: 'paymongo',      name: 'PayMongo',        status: 'configurable', website: 'https://paymongo.com',           fields: { testPublicKey: 'Test public key (pk_test_…)',       testSecretKey: 'Test secret key (sk_test_…)',         livePublicKey: 'Live public key (pk_live_…)',        liveSecretKey: 'Live secret key (sk_live_…)' } },
  /* ── Additional Africa ─────────────────────────────────────────────── */
  { id: 'moolre',        name: 'Moolre',          status: 'configurable', website: 'https://moolre.com',             fields: { testPublicKey: 'Test public key',                    testSecretKey: 'Test secret key',                     livePublicKey: 'Live public key',                    liveSecretKey: 'Live secret key' } },
  { id: 'fincra',        name: 'Fincra',          status: 'configurable', website: 'https://fincra.com',             fields: { testPublicKey: 'Test public key',                    testSecretKey: 'Test secret key',                     livePublicKey: 'Live public key',                    liveSecretKey: 'Live secret key' } },
  { id: 'bani',          name: 'Bani',            status: 'configurable', website: 'https://getbani.com',            fields: { testPublicKey: 'Test public key',                    testSecretKey: 'Test secret key',                     livePublicKey: 'Live public key',                    liveSecretKey: 'Live secret key' } },
  { id: 'korapay',       name: 'Korapay',         status: 'configurable', website: 'https://korapay.com',            fields: { testPublicKey: 'Test public key (pk_test_…)',        testSecretKey: 'Test secret key (sk_test_…)',          livePublicKey: 'Live public key (pk_live_…)',         liveSecretKey: 'Live secret key (sk_live_…)' } },
];

/* Maps the four generic key slots onto Nalopay's credential triple.
   Returns null when incomplete so the env vars stay in charge. */
function nalopayKeysFrom(g) {
  if (!g) return null;
  const keys = { merchantId: g.testPublicKey || '', basicAuth: g.testSecretKey || '', secretKey: g.liveSecretKey || '' };
  return (keys.merchantId && keys.basicAuth && keys.secretKey) ? keys : null;
}

/* MCASH uses the four slots as-is. ANY saved value loads — a lone secret key
   is exactly what pay-link mode needs (it verifies IPN signatures), and
   requiring a full pair silently discarded it: the key sat in the DB while
   verification ran with an empty secret and failed every notification.
   Hosted checkout still needs the full pair via configured(). Null keeps env
   vars in charge, as with Nalopay. */
function mcashKeysFrom(g) {
  if (!g) return null;
  if (!g.livePublicKey && !g.liveSecretKey && !g.testPublicKey && !g.testSecretKey) return null;
  return {
    livePublicKey: g.livePublicKey || '',
    liveSecretKey: g.liveSecretKey || '',
    testPublicKey: g.testPublicKey || '',
    testSecretKey: g.testSecretKey || '',
  };
}

function maskSecret(val) {
  if (!val || val.length < 8) return val || '';
  return val.slice(0, 8) + '•'.repeat(Math.min(val.length - 8, 24));
}

router.get('/admin/gateways', requireAdminAuth, ah(async (req, res) => {
  const gs = (await store.settings.get('gateways')) || { activeGateway: null, installed: [], gateways: {} };
  const installed = (gs.installed || []).map(id => {
    const meta = SUPPORTED_GATEWAYS.find(g => g.id === id);
    if (!meta) return null;
    const keys = (gs.gateways && gs.gateways[id]) || {};
    return {
      ...meta,
      active: gs.activeGateway === id,
      keys: {
        testPublicKey: keys.testPublicKey || '',
        testSecretKey: maskSecret(keys.testSecretKey),
        livePublicKey: keys.livePublicKey || '',
        liveSecretKey: maskSecret(keys.liveSecretKey),
      },
    };
  }).filter(Boolean);
  res.json({
    activeGateway: gs.activeGateway || null,
    installed,
    supported: SUPPORTED_GATEWAYS.map(g => ({ id: g.id, name: g.name, fields: g.fields })),
  });
}));

router.put('/admin/gateways/:id', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { id } = req.params;
  if (!SUPPORTED_GATEWAYS.find(g => g.id === id)) {
    const e = new Error('Unknown gateway.'); e.status = 400; throw e;
  }
  const { testPublicKey = '', testSecretKey = '', livePublicKey = '', liveSecretKey = '' } = req.body || {};
  const gs = (await store.settings.get('gateways')) || { activeGateway: null, installed: [], gateways: {} };
  const existing = (gs.gateways && gs.gateways[id]) || {};

  gs.gateways = gs.gateways || {};
  gs.installed = gs.installed || [];
  if (!gs.installed.includes(id)) gs.installed.push(id);

  gs.gateways[id] = {
    testPublicKey: testPublicKey || existing.testPublicKey || '',
    testSecretKey: testSecretKey && !testSecretKey.includes('•') ? testSecretKey : (existing.testSecretKey || ''),
    livePublicKey: livePublicKey || existing.livePublicKey || '',
    liveSecretKey: liveSecretKey && !liveSecretKey.includes('•') ? liveSecretKey : (existing.liveSecretKey || ''),
  };
  await store.settings.set('gateways', gs);
  if (id === 'nalopay') nalopay.configureKeys(nalopayKeysFrom(gs.gateways.nalopay));
  if (id === 'mcash') mcash.configureKeys(mcashKeysFrom(gs.gateways.mcash));
  res.json({ ok: true });
}));

router.put('/admin/gateways/:id/toggle', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { id } = req.params;
  if (!SUPPORTED_GATEWAYS.find(g => g.id === id)) {
    const e = new Error('Unknown gateway.'); e.status = 400; throw e;
  }
  const gs = (await store.settings.get('gateways')) || { activeGateway: null, installed: [], gateways: {} };
  gs.activeGateway = gs.activeGateway === id ? null : id;
  await store.settings.set('gateways', gs);
  if (gs.activeGateway === 'nalopay') nalopay.configureKeys(nalopayKeysFrom((gs.gateways || {}).nalopay));
  else if (id === 'nalopay') nalopay.configureKeys(null);
  if (gs.activeGateway === 'mcash') mcash.configureKeys(mcashKeysFrom((gs.gateways || {}).mcash));
  else if (id === 'mcash') mcash.configureKeys(null);
  res.json({ ok: true, activeGateway: gs.activeGateway });
}));

router.delete('/admin/gateways/:id', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { id } = req.params;
  const gs = (await store.settings.get('gateways')) || { activeGateway: null, installed: [], gateways: {} };
  gs.installed = (gs.installed || []).filter(x => x !== id);
  if (gs.activeGateway === id) gs.activeGateway = null;
  if (gs.gateways) delete gs.gateways[id];
  await store.settings.set('gateways', gs);
  if (id === 'nalopay') nalopay.configureKeys(null);
  if (id === 'mcash') mcash.configureKeys(null);
  res.json({ ok: true });
}));

/* ========================= Agents =========================
   People who apply on /agent to receive payments into their own Ghana or
   Nigeria bank accounts, or Ghana MoMo wallets.
     - An application is 'pending' until an admin approves it; nothing of
       theirs reaches checkout before then.
     - An approved agent switches themselves Online / Offline. Only online
       agents' approved, switched-on accounts join the pool (receivingPool).
     - A payment into an agent's account is confirmed by that agent
       (Received / Not received); the admin can still decide it instead.
     - The money sits in the agent's account, so the gateway keeps what each
       agent has collected and what the admin has recorded as handed over:
       the difference is what the agent owes.
   Accounts added after approval wait for the admin to approve them, so an
   approved agent cannot quietly swap in someone else's account. */
const GH_BANKS = [
  'Absa Bank Ghana','Access Bank Ghana','Agricultural Development Bank','Bank of Africa Ghana','CalBank',
  'Consolidated Bank Ghana','Ecobank Ghana','Fidelity Bank Ghana','First Atlantic Bank','First National Bank Ghana',
  'GCB Bank','Guaranty Trust Bank Ghana','National Investment Bank','OmniBSIC Bank','Prudential Bank',
  'Republic Bank Ghana','Societe Generale Ghana','Stanbic Bank Ghana','Standard Chartered Bank Ghana',
  'United Bank for Africa Ghana','Universal Merchant Bank','Zenith Bank Ghana',
];
const MAX_AGENT_ACCOUNTS = 6;
const agentErr = (msg, status = 400) => Object.assign(new Error(msg), { status });

/* One account as the agent typed it → the stored form, or a clear error. */
function cleanAgentAccount(a) {
  const type = String((a && a.type) || '').toLowerCase();
  const accountName = String(a.accountName || '').trim().replace(/\s+/g, ' ').slice(0, 100);
  const num = String(a.accountNumber || '').replace(/[\s-]/g, '');
  if (accountName.length < 2) throw agentErr('Each account needs the name registered on it.');
  const base = { id: genId('agac_'), accountName, active: true, approved: false, addedAt: Date.now() };
  if (type === 'gh_momo') {
    const network = MOMO_NETWORKS.find((x) => x.toLowerCase() === String(a.network || '').toLowerCase());
    if (!network) throw agentErr(`Choose the MoMo network (${MOMO_NETWORKS.join(', ')}).`);
    const n = /^\+?233\d{9}$/.test(num) ? '0' + num.slice(-9) : num;
    if (!/^0\d{9}$/.test(n)) throw agentErr(`${num || 'The MoMo number'} is not a valid 10-digit Ghana number (e.g. 024 123 4567).`);
    return { ...base, kind: 'momo', country: 'GH', currency: 'GHS', network, bankName: `${network} Mobile Money`, accountNumber: n };
  }
  if (type === 'gh_bank') {
    const bankName = GH_BANKS.find((x) => x === a.bankName);
    if (!bankName) throw agentErr('Choose your Ghana bank from the list.');
    if (!/^\d{8,16}$/.test(num)) throw agentErr('A Ghana bank account number is 8 to 16 digits.');
    return { ...base, kind: 'bank', country: 'GH', currency: 'GHS', bankName, accountNumber: num };
  }
  if (type === 'ng_bank') {
    const bankName = NG_BANKS.find((x) => x === a.bankName);
    if (!bankName) throw agentErr('Choose your Nigerian bank from the list.');
    if (!/^\d{10}$/.test(num)) throw agentErr('A Nigerian account number is 10 digits.');
    return { ...base, kind: 'bank', country: 'NG', currency: 'NGN', bankName, accountNumber: num };
  }
  throw agentErr('Choose the account type: Ghana MoMo, Ghana bank or Nigeria bank.');
}

/* The same account number must not belong to two agents, or to the owner. */
async function assertAccountsFree(accounts, exceptAgentId) {
  const taken = new Set();
  for (const ag of await store.agents.all()) {
    if (ag.id === exceptAgentId || ag.status === 'rejected') continue;
    (ag.accounts || []).forEach((x) => taken.add(x.accountNumber));
  }
  ((await store.settings.get('bank_accounts')) || []).forEach((x) => taken.add(String(x.accountNumber)));
  ((await store.settings.get('momo_numbers')) || []).forEach((x) => taken.add(String(x.number)));
  const seen = new Set();
  for (const a of accounts) {
    if (taken.has(a.accountNumber) || seen.has(a.accountNumber)) {
      throw agentErr(`The account ${a.accountNumber} is already registered. Use a different account.`, 409);
    }
    seen.add(a.accountNumber);
  }
}

function publicAgent(a) {
  const { passwordHash, ...rest } = a;
  return rest;
}

/* What the agent has taken in (confirmed payments into their accounts, fee
   included — that is what the payer sent) and what the admin has recorded as
   handed over, per currency. */
async function agentBalances(agent, charges) {
  const list = charges || await store.charges.forAgent(agent.id, 5000);
  const out = {};
  const row = (c) => (out[c] = out[c] || { collected: 0, settled: 0, owed: 0, count: 0 });
  list.filter((c) => c.status === 'success').forEach((c) => {
    const r = row(c.currency || 'GHS'); r.collected += fees.payableAmount(c); r.count++;
  });
  (agent.settlements || []).forEach((s) => { row(s.currency).settled += s.amount; });
  Object.values(out).forEach((r) => { r.owed = r.collected - r.settled; });
  return out;
}

function agentPaymentView(c) {
  const a = c.bankAccount || {};
  return {
    reference: c.reference,
    amount: fees.payableAmount(c),
    currency: c.currency || 'GHS',
    status: c.status,
    payerName: c.payerName || null,
    payerNumber: c.payerNumber || null,
    transferReference: c.transferReference || null,
    hasReceipt: !!c.hasReceipt,
    account: { kind: a.kind || 'bank', bankName: a.bankName, accountNumber: a.accountNumber },
    notifiedAt: c.notifiedAt || null,
    createdAt: c.createdAt,
    paidAt: c.paidAt || null,
    failure: c.failure ? c.failure.message : null,
    decidedBy: c.decidedBy ? c.decidedBy.type : null,
  };
}

async function requireAgent(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const payload = header.startsWith('Bearer ') && verifyToken(header.slice(7));
    const agent = payload && payload.role === 'agent' && await store.agents.byId(payload.sub);
    if (!agent) return next(agentErr('Please log in again.', 401));
    req.agent = agent;
    next();
  } catch (e) { next(e); }
}
const agentToken = (agent) => signToken({ sub: agent.id, role: 'agent', exp: Date.now() + cfg.TOKEN_TTL_MS });

/* Bank lists for the application form. */
router.get('/agent/options', (req, res) => {
  res.json({ networks: MOMO_NETWORKS, ghBanks: GH_BANKS, ngBanks: NG_BANKS, maxAccounts: MAX_AGENT_ACCOUNTS });
});

router.post('/agent/apply', authLimiter, ah(async (req, res) => {
  const b = req.body || {};
  const fullName = String(b.fullName || '').trim().replace(/\s+/g, ' ').slice(0, 100);
  const email = String(b.email || '').trim().toLowerCase().slice(0, 200);
  const phone = String(b.phone || '').replace(/[\s()-]/g, '').slice(0, 20);
  const password = String(b.password || '');
  if (fullName.length < 2) throw agentErr('Enter your full name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw agentErr('Enter a valid email address.');
  if (!/^\+?\d{9,15}$/.test(phone)) throw agentErr('Enter a valid phone number.');
  if (password.length < 8) throw agentErr('Choose a password of at least 8 characters.');
  if (b.agree !== true) throw agentErr('Tick the box to accept the agent terms.');
  const raw = Array.isArray(b.accounts) ? b.accounts : [];
  if (!raw.length) throw agentErr('Add at least one bank or MoMo account.');
  if (raw.length > MAX_AGENT_ACCOUNTS) throw agentErr(`At most ${MAX_AGENT_ACCOUNTS} accounts.`);
  const accounts = raw.map(cleanAgentAccount);
  if (await store.agents.byEmail(email)) throw agentErr('An agent with this email already exists. Log in instead.', 409);
  await assertAccountsFree(accounts, null);
  const agent = {
    id: genId('agt_'), email, fullName, phone, passwordHash: hashPassword(password),
    status: 'pending', online: false, accounts, settlements: [],
    agreedAt: Date.now(), createdAt: Date.now(),
  };
  if (!(await store.agents.insert(agent))) throw agentErr('An agent with this email already exists. Log in instead.', 409);
  adminEmails().then((to) => to.length && sendAgentApplicationAlert(to, agent))
    .catch((err) => console.warn('[agent-apply-alert]', err.message));
  res.status(201).json({ token: agentToken(agent), agent: publicAgent(agent) });
}));

router.post('/agent/login', authLimiter, ah(async (req, res) => {
  const { email, password } = req.body || {};
  const agent = email && await store.agents.byEmail(String(email).trim());
  if (!agent || !verifyPassword(String(password || ''), agent.passwordHash)) throw agentErr('Wrong email or password.', 401);
  res.json({ token: agentToken(agent), agent: publicAgent(agent) });
}));

router.get('/agent/me', requireAgent, ah(async (req, res) => {
  const charges = await store.charges.forAgent(req.agent.id, 5000);
  res.json({ agent: publicAgent(req.agent), balances: await agentBalances(req.agent, charges) });
}));

router.post('/agent/online', writeLimiter, requireAgent, ah(async (req, res) => {
  const online = req.body && req.body.online === true;
  const agent = await store.agents.patch(req.agent.id, (a) => {
    if (online && a.status !== 'approved') throw agentErr('You can go online once an admin approves your application.', 403);
    if (online && !(a.accounts || []).some((x) => x.approved && x.active !== false)) {
      throw agentErr('Switch on at least one approved account first.', 400);
    }
    a.online = online;
    a.lastOnlineChange = Date.now();
  });
  res.json({ agent: publicAgent(agent) });
}));

router.post('/agent/accounts', writeLimiter, requireAgent, ah(async (req, res) => {
  const acc = cleanAgentAccount(req.body || {});
  await assertAccountsFree([acc], req.agent.id);
  const agent = await store.agents.patch(req.agent.id, (a) => {
    if (a.status === 'rejected') throw agentErr('This application was not approved.', 403);
    if ((a.accounts || []).length >= MAX_AGENT_ACCOUNTS) throw agentErr(`At most ${MAX_AGENT_ACCOUNTS} accounts.`);
    if ((a.accounts || []).some((x) => x.accountNumber === acc.accountNumber)) throw agentErr('You already added this account.', 409);
    a.accounts = [...(a.accounts || []), acc];
  });
  adminEmails().then((to) => to.length && sendAgentApplicationAlert(to, { ...agent, accounts: [acc], fullName: `${agent.fullName} (new account)` }))
    .catch(() => {});
  res.status(201).json({ agent: publicAgent(agent) });
}));

router.post('/agent/accounts/:id/active', writeLimiter, requireAgent, ah(async (req, res) => {
  const active = req.body && req.body.active === true;
  const agent = await store.agents.patch(req.agent.id, (a) => {
    const acc = (a.accounts || []).find((x) => x.id === req.params.id);
    if (!acc) throw agentErr('Account not found.', 404);
    acc.active = active;
    /* No account left to receive into: stop being handed out. */
    if (!(a.accounts || []).some((x) => x.approved && x.active !== false)) a.online = false;
  });
  res.json({ agent: publicAgent(agent) });
}));

router.post('/agent/accounts/:id/remove', writeLimiter, requireAgent, ah(async (req, res) => {
  const agent = await store.agents.patch(req.agent.id, (a) => {
    const before = (a.accounts || []).length;
    a.accounts = (a.accounts || []).filter((x) => x.id !== req.params.id);
    if (a.accounts.length === before) throw agentErr('Account not found.', 404);
    if (!a.accounts.some((x) => x.approved && x.active !== false)) a.online = false;
  });
  res.json({ agent: publicAgent(agent) });
}));

router.get('/agent/payments', requireAgent, ah(async (req, res) => {
  const list = (await store.charges.forAgent(req.agent.id, 300)).filter((c) => c.transferNotified);
  res.json({
    pending: list.filter((c) => c.status === 'pending').map(agentPaymentView),
    history: list.filter((c) => c.status !== 'pending').slice(0, 100).map(agentPaymentView),
  });
}));

/* The charge, if it was paid into one of this agent's accounts. */
async function agentCharge(req) {
  const c = await store.charges.byReference(req.params.reference);
  if (!c || !c.bankAccount || c.bankAccount.agentId !== req.agent.id) throw agentErr('Payment not found.', 404);
  return c;
}

router.get('/agent/charges/:reference/receipt', requireAgent, ah(async (req, res) => {
  await agentCharge(req);
  const r = await store.receipts.get(req.params.reference);
  if (!r) throw agentErr('No screenshot was uploaded for this payment.', 404);
  res.set('Cache-Control', 'no-store');
  res.json({ mime: r.mime, dataUrl: `data:${r.mime};base64,${r.image.toString('base64')}` });
}));

router.post('/agent/charges/:reference/received', writeLimiter, requireAgent, ah(async (req, res) => {
  if (req.agent.status !== 'approved') throw agentErr('Your agent account is not active. Contact the admin.', 403);
  const c = await agentCharge(req);
  if (!c.transferNotified) throw agentErr('The customer has not said they paid yet.', 409);
  await markChargePaid(c, { type: 'agent', id: req.agent.id, name: req.agent.fullName });
  res.json({ payment: agentPaymentView(c) });
}));

router.post('/agent/charges/:reference/not-received', writeLimiter, requireAgent, ah(async (req, res) => {
  if (req.agent.status !== 'approved') throw agentErr('Your agent account is not active. Contact the admin.', 403);
  const c = await agentCharge(req);
  if (!c.transferNotified) throw agentErr('The customer has not said they paid yet.', 409);
  const reason = String((req.body && req.body.reason) || '').trim().slice(0, 200) || 'Payment not received.';
  await rejectCharge(c, reason, { type: 'agent', id: req.agent.id, name: req.agent.fullName });
  res.json({ payment: agentPaymentView(c) });
}));

/* ---- Admin side ---- */
router.get('/admin/agents', requireAdminAuth, ah(async (req, res) => {
  const all = await store.agents.all();
  const agents = await Promise.all(all.map(async (a) => {
    const charges = await store.charges.forAgent(a.id, 5000);
    return {
      ...publicAgent(a),
      balances: await agentBalances(a, charges),
      waiting: charges.filter((c) => c.transferNotified && c.status === 'pending').length,
    };
  }));
  res.json({ agents });
}));

/* approve | reject | suspend | reactivate */
router.post('/admin/agents/:id/:action(approve|reject|suspend|reactivate)', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const { action } = req.params;
  const reason = String((req.body && req.body.reason) || '').trim().slice(0, 200);
  let wasPending = false;
  const agent = await store.agents.patch(req.params.id, (a) => {
    wasPending = a.status === 'pending';
    if (action === 'approve' || action === 'reactivate') {
      a.status = 'approved';
      a.approvedAt = a.approvedAt || Date.now();
      a.approvedBy = req.adminEmail || 'admin';
      /* Approving the application approves the accounts it came with. */
      if (action === 'approve') (a.accounts || []).forEach((x) => { x.approved = true; });
    } else {
      a.status = action === 'reject' ? 'rejected' : 'suspended';
      a.online = false;
      a.statusReason = reason || null;
    }
  });
  if (!agent) throw agentErr('Agent not found.', 404);
  if (wasPending && (action === 'approve' || action === 'reject')) {
    sendAgentDecision(agent.email, { fullName: agent.fullName, approved: action === 'approve', reason })
      .catch((err) => console.warn('[agent-decision]', err.message));
  }
  res.json({ agent: publicAgent(agent) });
}));

router.post('/admin/agents/:id/accounts/:acc/:action(approve|remove)', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const agent = await store.agents.patch(req.params.id, (a) => {
    const acc = (a.accounts || []).find((x) => x.id === req.params.acc);
    if (!acc) throw agentErr('Account not found.', 404);
    if (req.params.action === 'approve') acc.approved = true;
    else a.accounts = a.accounts.filter((x) => x.id !== acc.id);
    if (!a.accounts.some((x) => x.approved && x.active !== false)) a.online = false;
  });
  if (!agent) throw agentErr('Agent not found.', 404);
  res.json({ agent: publicAgent(agent) });
}));

/* The agent handed over money they collected. amount is in major units
   (cedis / naira), as the admin types it. */
router.post('/admin/agents/:id/settlements', writeLimiter, requireAdminAuth, ah(async (req, res) => {
  const b = req.body || {};
  const currency = String(b.currency || '').toUpperCase();
  if (!['GHS', 'NGN'].includes(currency)) throw agentErr('Currency must be GHS or NGN.');
  const amount = Math.round(Number(b.amount) * 100);
  if (!Number.isFinite(amount) || amount <= 0) throw agentErr('Enter the amount the agent handed over.');
  const entry = { id: genId('ast_'), currency, amount, note: String(b.note || '').trim().slice(0, 200),
    by: req.adminEmail || 'admin', at: Date.now() };
  const agent = await store.agents.patch(req.params.id, (a) => { a.settlements = [...(a.settlements || []), entry]; });
  if (!agent) throw agentErr('Agent not found.', 404);
  res.status(201).json({ agent: publicAgent(agent), balances: await agentBalances(agent) });
}));

module.exports = router;
