const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_SECRET_KEY = String(
  process.env.ADMIN_KEY || process.env.ADMIN_SECRET || 'GW_ADMIN_9090'
).trim();

const TOKEN_SECRET = String(
  process.env.JWT_SECRET || process.env.TOKEN_SECRET || 'SPIN_APP_SECRET_2026'
).trim();

app.use(
  cors({
    origin: true,
    credentials: true,
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Admin-Key',
      'X-Api-Key',
      'Accept'
    ],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
  })
);
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));

/* =====================================================================
   AUTH & TOKEN HELPERS
   ===================================================================== */
function hashPassword(password) {
  const salt = crypto.randomBytes(8).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!password || !stored) return false;
  if (!stored.includes(':')) {
    return String(password) === String(stored);
  }
  const [salt, originalHash] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  if (derived.length !== originalHash.length) return false;
  return crypto.timingSafeEqual(Buffer.from(derived), Buffer.from(originalHash));
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, iat: Date.now() })).toString('base64url');
  const sig = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  try {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const expected = crypto
      .createHmac('sha256', TOKEN_SECRET)
      .update(`${header}.${body}`)
      .digest('base64url');
    if (sig.length !== expected.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function getBearerToken(req) {
  const auth = String(req.headers['authorization'] || '');
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return String(req.headers['x-auth-token'] || req.query?.token || '').trim();
}

function sanitizeUser(user) {
  if (!user) return null;
  const { password, password_hash, ...safe } = user;
  return safe;
}

function resolveUser(req) {
  const token = getBearerToken(req);
  if (token) {
    const decoded = verifyToken(token);
    if (decoded && decoded.userId) {
      const found = db.users.find((u) => u.id === decoded.userId);
      if (found) return found;
    }
  }
  return null;
}

function requireUser(req, res, next) {
  const user = resolveUser(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  if (user.status === 'blocked') {
    return res.status(403).json({ ok: false, error: 'Account blocked' });
  }
  req.user = user;
  next();
}

function extractAdminKey(req) {
  const auth = String(req.headers['authorization'] || '');
  const bearer = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
  return (
    String(req.headers['x-admin-key'] || '').trim() ||
    String(req.headers['x-api-key'] || '').trim() ||
    bearer ||
    String(req.body?.secret_key || req.body?.key || '').trim() ||
    String(req.query?.secret_key || req.query?.key || '').trim()
  );
}

function requireAdmin(req, res, next) {
  const key = extractAdminKey(req);
  if (!key || key !== ADMIN_SECRET_KEY) {
    return res.status(401).json({ ok: false, error: 'Invalid admin key' });
  }
  next();
}

/* =====================================================================
   SPIN APP DATA STORE
   ===================================================================== */
const db = {
  settings: {
    app_name: 'Spin & Win',
    start_spins: 2,
    invites_per_spin: 5,
    min_withdrawal: 20,
    max_withdrawal: 10000,
    wheel_segments: [0, 2, 4, 9, 80, 100, 600, 800, 2000]
  },
  users: [],
  withdrawals: []
};

function createInviteCode() {
  let code = '';
  let attempts = 0;
  do {
    code = 'SW' + Math.random().toString(36).slice(2, 6).toUpperCase();
    attempts++;
  } while (db.users.some((u) => u.invite_code === code) && attempts < 50);
  return code;
}

/* =====================================================================
   HEALTH & AUTH APIs
   ===================================================================== */
app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', app: db.settings.app_name });
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', app: db.settings.app_name });
});

app.get('/api/config', (req, res) => {
  res.json({ ok: true, config: db.settings });
});

app.post('/api/auth/register', (req, res) => {
  const b = req.body || {};
  const name = String(b.name || 'Player').trim();
  const mobile = String(b.mobile || b.phone || '').replace(/\D/g, '').trim();
  const password = String(b.password || '');
  const inviteInput = String(b.invite_code || b.referral_code || b.referralCode || '')
    .trim()
    .toUpperCase();

  if (!/^\d{10}$/.test(mobile)) {
    return res.status(400).json({ ok: false, error: 'Valid 10-digit mobile number required' });
  }
  if (password.length < 4) {
    return res.status(400).json({ ok: false, error: 'Password must be at least 4 characters' });
  }
  if (db.users.some((u) => u.mobile === mobile)) {
    return res.status(409).json({ ok: false, error: 'Mobile number already registered' });
  }

  let inviter = null;
  if (inviteInput) {
    inviter = db.users.find((u) => u.invite_code === inviteInput);
    if (!inviter) {
      return res.status(400).json({ ok: false, error: 'Invalid invite code' });
    }
  }

  const user = {
    id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 5),
    name,
    mobile,
    upi_id: '',
    password_hash: hashPassword(password),
    role: 'user',
    status: 'active',
    balance: 0,
    spins: db.settings.start_spins,
    invited_count: 0,
    invited_by: inviter ? inviter.invite_code : null,
    invite_code: createInviteCode(),
    created_at: new Date().toISOString()
  };

  db.users.unshift(user);

  if (inviter) {
    inviter.invited_count = Number(inviter.invited_count || 0) + 1;
    if (inviter.invited_count % db.settings.invites_per_spin === 0) {
      inviter.spins = Number(inviter.spins || 0) + 1;
    }
  }

  const token = signToken({ userId: user.id, role: user.role });
  return res.status(201).json({
    ok: true,
    token,
    user: sanitizeUser(user)
  });
});

app.post('/api/auth/login', (req, res) => {
  const b = req.body || {};
  const mobile = String(b.mobile || b.phone || '').replace(/\D/g, '').trim();
  const password = String(b.password || '');

  if (!/^\d{10}$/.test(mobile) || !password) {
    return res.status(400).json({ ok: false, error: 'Mobile number and password required' });
  }

  const user = db.users.find((u) => u.mobile === mobile);
  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Invalid mobile number or password' });
  }
  if (user.status === 'blocked') {
    return res.status(403).json({ ok: false, error: 'Account blocked' });
  }

  const token = signToken({ userId: user.id, role: user.role });
  return res.json({
    ok: true,
    token,
    user: sanitizeUser(user)
  });
});

app.get('/api/auth/me', requireUser, (req, res) => {
  res.json({ ok: true, user: sanitizeUser(req.user) });
});

/* =====================================================================
   PAYMENT DETAILS (UPI + MOBILE)
   ===================================================================== */
function handleUpdatePayment(req, res) {
  const b = req.body || {};
  const upiId = String(b.upi_id || b.upi || '').trim();
  const mobile = String(b.mobile || b.phone || req.user.mobile || '').replace(/\D/g, '').trim();

  if (!/^[\w.\-]{2,}@[\w.\-]{2,}$/.test(upiId)) {
    return res.status(400).json({ ok: false, error: 'Valid UPI ID required (e.g. name@upi)' });
  }
  if (!/^\d{10}$/.test(mobile)) {
    return res.status(400).json({ ok: false, error: 'Valid 10-digit mobile number required' });
  }

  const duplicateMobile = db.users.find((u) => u.mobile === mobile && u.id !== req.user.id);
  if (duplicateMobile) {
    return res.status(409).json({ ok: false, error: 'Mobile number already in use' });
  }

  req.user.upi_id = upiId;
  req.user.mobile = mobile;

  res.json({ ok: true, user: sanitizeUser(req.user) });
}

app.patch('/api/user/payment', requireUser, handleUpdatePayment);
app.post('/api/user/payment', requireUser, handleUpdatePayment);
app.patch('/api/user/upi', requireUser, handleUpdatePayment);

/* =====================================================================
   SPIN, INVITE & WITHDRAWAL APIs
   ===================================================================== */
app.post('/api/spin', requireUser, (req, res) => {
  const user = req.user;

  if (!user.upi_id) {
    return res.status(400).json({ ok: false, error: 'Please save your UPI ID first' });
  }
  if (Number(user.spins || 0) <= 0) {
    return res.status(400).json({ ok: false, error: 'No spins left' });
  }

  const segments = db.settings.wheel_segments;
  const idx = crypto.randomInt(0, segments.length);
  const reward = Number(segments[idx] || 0);

  user.spins = Number(user.spins) - 1;
  user.balance = Number(user.balance || 0) + reward;

  res.json({
    ok: true,
    reward,
    segment_index: idx,
    user: sanitizeUser(user)
  });
});

app.get('/api/invite', requireUser, (req, res) => {
  const u = req.user;
  const perSpin = db.settings.invites_per_spin;
  const invitedCount = Number(u.invited_count || 0);

  res.json({
    ok: true,
    invite_code: u.invite_code,
    invited_count: invitedCount,
    invites_per_spin: perSpin,
    progress_count: invitedCount % perSpin,
    spins_earned_from_invites: Math.floor(invitedCount / perSpin),
    spins_left: Number(u.spins || 0)
  });
});

app.get('/api/withdrawals', requireUser, (req, res) => {
  const list = db.withdrawals
    .filter((w) => w.user_id === req.user.id)
    .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  res.json({ ok: true, withdrawals: list });
});

app.post('/api/withdrawals', requireUser, (req, res) => {
  const user = req.user;
  const minWd = Number(db.settings.min_withdrawal || 20);
  const maxWd = Number(db.settings.max_withdrawal || 10000);
  const requestedAmount = req.body?.amount !== undefined ? Number(req.body.amount) : Number(user.balance || 0);
  const upiId = String(req.body?.upi_id || req.body?.upi || user.upi_id || '').trim();
  const mobile = String(req.body?.mobile || req.body?.phone || user.mobile || '').replace(/\D/g, '').trim();

  if (!/^[\w.\-]{2,}@[\w.\-]{2,}$/.test(upiId)) {
    return res.status(400).json({ ok: false, error: 'Valid UPI ID required' });
  }
  if (!/^\d{10}$/.test(mobile)) {
    return res.status(400).json({ ok: false, error: 'Valid 10-digit mobile number required' });
  }
  if (!requestedAmount || Number.isNaN(requestedAmount) || requestedAmount < minWd) {
    return res.status(400).json({ ok: false, error: `Minimum withdrawal is ₹${minWd}` });
  }
  if (requestedAmount > maxWd) {
    return res.status(400).json({ ok: false, error: `Maximum withdrawal is ₹${maxWd}` });
  }
  if (Number(user.balance || 0) < requestedAmount) {
    return res.status(400).json({ ok: false, error: 'Insufficient balance' });
  }

  user.upi_id = upiId;
  user.mobile = mobile;
  user.balance = Number(user.balance) - requestedAmount;

  const wd = {
    id: 'wd_' + Date.now() + '_' + Math.random().toString(36).slice(2, 5),
    user_id: user.id,
    name: user.name,
    mobile,
    upi_id: upiId,
    amount: requestedAmount,
    status: 'pending',
    created_at: new Date().toISOString()
  };

  db.withdrawals.unshift(wd);

  res.status(201).json({
    ok: true,
    withdrawal: wd,
    user: sanitizeUser(user)
  });
});

/* =====================================================================
   ADMIN APIs
   ===================================================================== */
app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const pendingAmount = db.withdrawals
    .filter((w) => w.status === 'pending')
    .reduce((sum, w) => sum + Number(w.amount || 0), 0);

  const paidAmount = db.withdrawals
    .filter((w) => w.status === 'success')
    .reduce((sum, w) => sum + Number(w.amount || 0), 0);

  res.json({
    ok: true,
    stats: {
      total_users: db.users.length,
      total_withdrawals: db.withdrawals.length,
      pending_withdrawals: db.withdrawals.filter((w) => w.status === 'pending').length,
      pending_amount: pendingAmount,
      paid_amount: paidAmount
    },
    users: db.users.map(sanitizeUser),
    withdrawals: [...db.withdrawals].sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
  });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  res.json({ ok: true, users: db.users.map(sanitizeUser) });
});

app.get('/api/admin/withdrawals', requireAdmin, (req, res) => {
  const list = [...db.withdrawals].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  res.json({ ok: true, withdrawals: list });
});

app.post('/api/admin/withdrawals/:id/status', requireAdmin, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) {
    return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  }

  const nextStatus = String(req.body?.status || '').toLowerCase();
  if (!['pending', 'success', 'rejected'].includes(nextStatus)) {
    return res.status(400).json({ ok: false, error: 'Invalid status' });
  }

  const prevStatus = wd.status;
  wd.status = nextStatus;

  const user = db.users.find((u) => u.id === wd.user_id);
  if (user && prevStatus !== 'rejected' && nextStatus === 'rejected') {
    user.balance = Number(user.balance || 0) + Number(wd.amount || 0);
  } else if (user && prevStatus === 'rejected' && nextStatus !== 'rejected') {
    user.balance = Math.max(0, Number(user.balance || 0) - Number(wd.amount || 0));
  }

  res.json({ ok: true, withdrawal: wd });
});

app.post('/api/admin/withdrawals/:id/approve', requireAdmin, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  wd.status = 'success';
  res.json({ ok: true, withdrawal: wd });
});

app.post('/api/admin/withdrawals/:id/reject', requireAdmin, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  if (wd.status !== 'rejected') {
    wd.status = 'rejected';
    const user = db.users.find((u) => u.id === wd.user_id);
    if (user) {
      user.balance = Number(user.balance || 0) + Number(wd.amount || 0);
    }
  }
  res.json({ ok: true, withdrawal: wd });
});

app.use((req, res) => {
  res.status(404).json({ ok: false, error: 'Route not found' });
});

app.listen(PORT, () => {
  console.log(`${db.settings.app_name} API running on port ${PORT}`);
});
