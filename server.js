const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_SECRET_KEY = String(
  process.env.ADMIN_KEY || process.env.ADMIN_SECRET || 'GW_ADMIN_9090'
).trim();

const TOKEN_SECRET = String(
  process.env.JWT_SECRET || process.env.TOKEN_SECRET || 'TW_API_SECRET_2026'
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
   DATA STORE (In-memory — replace with persistent DB for production)
   ===================================================================== */
const db = {
  settings: {
    app_name: 'TaskWave',
    min_withdrawal: 100,
    max_withdrawal: 10000,
    spin_pool: [0, 2, 4, 9]
  },
  users: [
    {
      id: 'u1',
      user_code: 'TW1001',
      name: 'Demo User',
      mobile: '9876543210',
      email: 'demo@example.com',
      password_hash: hashPassword('123456'),
      role: 'user',
      status: 'active',
      available_balance: 150,
      total_earned: 150,
      total_withdrawn: 0,
      spin_used: false,
      created_at: new Date().toISOString()
    }
  ],
  transactions: {
    u1: [
      {
        id: 'tx1',
        type: 'initial_credit',
        direction: 'credit',
        amount: 150,
        description: 'Initial Wallet Balance',
        created_at: new Date().toISOString()
      }
    ]
  },
  tasks: [
    {
      id: 't1',
      title: 'Complete Profile & Survey',
      description: 'Answer quick feedback questions to earn task reward.',
      reward: 20,
      status: 'active'
    }
  ],
  withdrawals: []
};

function addTxn(userId, amount, direction, description, type = 'wallet') {
  if (!db.transactions[userId]) db.transactions[userId] = [];
  db.transactions[userId].unshift({
    id: 'tx_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
    type,
    direction,
    amount: Number(amount),
    description,
    created_at: new Date().toISOString()
  });
}

/* =====================================================================
   HEALTH & AUTH APIs
   ===================================================================== */
app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy' });
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'healthy' });
});

app.post('/api/auth/register', (req, res) => {
  const b = req.body || {};
  const name = String(b.name || b.full_name || '').trim();
  const mobile = String(b.mobile || b.phone || '').replace(/\D/g, '').trim();
  const email = String(b.email || '').trim();
  const password = String(b.password || '');

  if (!name || !mobile || !password) {
    return res.status(400).json({ ok: false, error: 'Name, mobile, and password required' });
  }
  if (mobile.length < 10) {
    return res.status(400).json({ ok: false, error: 'Valid mobile number required' });
  }
  if (password.length < 6) {
    return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters' });
  }

  const exists = db.users.find(
    (u) => u.mobile === mobile || (email && u.email && u.email.toLowerCase() === email.toLowerCase())
  );
  if (exists) {
    return res.status(409).json({ ok: false, error: 'User already exists' });
  }

  const userCode = `TW${1000 + db.users.length + 1}${Math.floor(10 + Math.random() * 89)}`;
  const user = {
    id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 5),
    user_code: userCode,
    name,
    mobile,
    email,
    password_hash: hashPassword(password),
    role: 'user',
    status: 'active',
    available_balance: 0,
    total_earned: 0,
    total_withdrawn: 0,
    spin_used: false,
    created_at: new Date().toISOString()
  };

  db.users.unshift(user);
  db.transactions[user.id] = [];

  const token = signToken({ userId: user.id, role: user.role });
  return res.status(201).json({
    ok: true,
    token,
    user: sanitizeUser(user)
  });
});

app.post('/api/auth/login', (req, res) => {
  const b = req.body || {};
  const identifier = String(b.mobile || b.phone || b.email || '').trim();
  const password = String(b.password || '');

  if (!identifier || !password) {
    return res.status(400).json({ ok: false, error: 'Mobile/email and password required' });
  }

  const cleanMobile = identifier.replace(/\D/g, '');
  const user = db.users.find(
    (u) =>
      (cleanMobile && u.mobile === cleanMobile) ||
      (u.email && u.email.toLowerCase() === identifier.toLowerCase())
  );

  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Invalid credentials' });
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
   SPIN, TASKS, WALLET & WITHDRAWAL APIs
   ===================================================================== */
app.post('/api/spin', requireUser, (req, res) => {
  const user = req.user;
  if (user.spin_used) {
    return res.status(400).json({ ok: false, error: 'Spin already used for this account' });
  }

  const pool = db.settings.spin_pool;
  const idx = crypto.randomInt(0, pool.length);
  const amount = Number(pool[idx] || 0);

  user.spin_used = true;
  if (amount > 0) {
    user.available_balance = Number(user.available_balance || 0) + amount;
    user.total_earned = Number(user.total_earned || 0) + amount;
    addTxn(user.id, amount, 'credit', `Spin Reward: ₹${amount}`, 'spin_reward');
  }

  res.json({
    ok: true,
    reward: amount,
    pool,
    wallet: {
      available_balance: user.available_balance,
      total_earned: user.total_earned,
      total_withdrawn: user.total_withdrawn
    }
  });
});

app.get('/api/tasks', (req, res) => {
  res.json({ ok: true, tasks: db.tasks.filter((t) => t.status === 'active') });
});

app.post('/api/tasks/:id/complete', requireUser, (req, res) => {
  const task = db.tasks.find((t) => t.id === req.params.id && t.status === 'active');
  if (!task) {
    return res.status(404).json({ ok: false, error: 'Task not found' });
  }

  const reward = Number(task.reward || 0);
  req.user.available_balance = Number(req.user.available_balance || 0) + reward;
  req.user.total_earned = Number(req.user.total_earned || 0) + reward;
  addTxn(req.user.id, reward, 'credit', `Task Completed: ${task.title}`, 'task_reward');

  res.json({
    ok: true,
    reward,
    available_balance: req.user.available_balance
  });
});

app.get('/api/wallet', requireUser, (req, res) => {
  res.json({
    ok: true,
    wallet: {
      available_balance: Number(req.user.available_balance || 0),
      total_earned: Number(req.user.total_earned || 0),
      total_withdrawn: Number(req.user.total_withdrawn || 0)
    },
    transactions: db.transactions[req.user.id] || []
  });
});

app.get('/api/withdrawals', requireUser, (req, res) => {
  const list = db.withdrawals.filter((w) => w.user_id === req.user.id);
  res.json({ ok: true, withdrawals: list });
});

app.post('/api/withdrawals', requireUser, (req, res) => {
  const user = req.user;
  const amount = Number(req.body?.amount || 0);
  const upiId = String(req.body?.upi_id || req.body?.upi || '').trim();
  const mobile = String(req.body?.mobile || user.mobile || '').trim();

  if (!amount || amount < db.settings.min_withdrawal || amount > db.settings.max_withdrawal) {
    return res.status(400).json({
      ok: false,
      error: `Amount must be between ₹${db.settings.min_withdrawal} and ₹${db.settings.max_withdrawal}`
    });
  }
  if (!upiId || !upiId.includes('@')) {
    return res.status(400).json({ ok: false, error: 'Valid UPI ID required' });
  }
  if (Number(user.available_balance || 0) < amount) {
    return res.status(400).json({ ok: false, error: 'Insufficient balance' });
  }

  user.available_balance = Number(user.available_balance || 0) - amount;

  const wd = {
    id: 'wd_' + Date.now(),
    user_id: user.id,
    user_code: user.user_code,
    user_name: user.name,
    mobile,
    upi_id: upiId,
    amount,
    status: 'pending',
    created_at: new Date().toISOString()
  };

  db.withdrawals.unshift(wd);
  addTxn(user.id, amount, 'debit', `Withdrawal Request (${wd.id})`, 'withdrawal');

  res.status(201).json({ ok: true, withdrawal: wd, available_balance: user.available_balance });
});

/* =====================================================================
   ADMIN APIs
   ===================================================================== */
app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const totalWithdrawnAmount = db.withdrawals
    .filter((w) => w.status === 'success')
    .reduce((sum, w) => sum + Number(w.amount || 0), 0);

  res.json({
    ok: true,
    stats: {
      total_users: db.users.length,
      total_withdrawals: db.withdrawals.length,
      pending_withdrawals: db.withdrawals.filter((w) => w.status === 'pending').length,
      total_withdrawn_amount: totalWithdrawnAmount
    },
    users: db.users.map(sanitizeUser),
    withdrawals: db.withdrawals
  });
});

app.post('/api/admin/withdrawals/:id/approve', requireAdmin, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) {
    return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  }
  if (wd.status !== 'success') {
    wd.status = 'success';
    const user = db.users.find((u) => u.id === wd.user_id);
    if (user) {
      user.total_withdrawn = Number(user.total_withdrawn || 0) + Number(wd.amount || 0);
    }
  }
  res.json({ ok: true, withdrawal: wd });
});

app.post('/api/admin/withdrawals/:id/reject', requireAdmin, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) {
    return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  }
  if (wd.status === 'pending') {
    wd.status = 'rejected';
    const user = db.users.find((u) => u.id === wd.user_id);
    if (user) {
      user.available_balance = Number(user.available_balance || 0) + Number(wd.amount || 0);
      addTxn(user.id, wd.amount, 'credit', `Withdrawal Refund (${wd.id})`, 'refund');
    }
  }
  res.json({ ok: true, withdrawal: wd });
});

app.use((req, res) => {
  res.status(404).json({ ok: false, error: 'Route not found' });
});

app.listen(PORT, () => {
  console.log(`API server running on port ${PORT}`);
});
