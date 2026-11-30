const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Secret Key for Admin verification (default: GW_ADMIN_9090)
const ADMIN_SECRET_KEY = String(
  process.env.ADMIN_KEY || process.env.ADMIN_SECRET || 'GW_ADMIN_9090'
).trim();

const TOKEN_SECRET = String(
  process.env.JWT_SECRET || process.env.TOKEN_SECRET || 'TW_SECRET_KEY_2026_CHANGE_ME'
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
   TOKEN & PASSWORD HELPERS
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
  return crypto.timingSafeEqual(Buffer.from(hashHexSafe(derived)), Buffer.from(hashHexSafe(originalHash)));
}

function hashHexSafe(s) {
  return String(s || '');
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({ ...payload, iat: Date.now() })
  ).toString('base64url');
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
  return {
    ...safe,
    referral_code: safe.referral_code || safe.user_code
  };
}

function resolveUserFromReq(req) {
  const token = getBearerToken(req);
  if (token) {
    const decoded = verifyToken(token);
    if (decoded && decoded.userId) {
      const found = db.users.find((u) => u.id === decoded.userId);
      if (found) return found;
    }
  }
  const explicitId =
    req.body?.user_id ||
    req.body?.userId ||
    req.query?.user_id ||
    req.query?.userId ||
    req.headers['x-user-id'];
  if (explicitId) {
    const found = db.users.find(
      (u) => u.id === String(explicitId) || u.user_code === String(explicitId)
    );
    if (found) return found;
  }
  return null;
}

function requireUser(req, res, next) {
  const user = resolveUserFromReq(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Authentication required. Please sign in.' });
  }
  if (user.status === 'blocked') {
    return res.status(403).json({ ok: false, error: 'Your account is blocked' });
  }
  req.user = user;
  next();
}

/* =====================================================================
   DATA STORE (Replace with Firebase / Supabase / MongoDB / PostgreSQL)
   ===================================================================== */
const db = {
  settings: {
    app_name: 'TaskWave',
    maintenance_mode: false,
    auto_approve_tasks: false,
    min_withdrawal: 100,
    max_withdrawal: 10000,
    referral_type: 'percent',
    referral_value: 10,
    signup_bonus: 20,
    telegram_url: 'https://t.me/+Vw2LBF35PCkzNTM1',
    support_url: 'https://t.me/+Vw2LBF35PCkzNTM1'
  },
  users: [
    {
      id: 'u1',
      user_code: 'TW1001',
      referral_code: 'TW1001',
      name: 'Rahul Verma',
      mobile: '9876543210',
      email: 'rahul@example.com',
      password_hash: hashPassword('123456'),
      role: 'user',
      referred_by: null,
      status: 'active',
      available_balance: 450,
      total_earned: 1250,
      total_withdrawn: 800,
      referrals: 6,
      approved_tasks: 12,
      created_at: '2026-10-15T10:20:00Z'
    },
    {
      id: 'u2',
      user_code: 'TW1002',
      referral_code: 'TW1002',
      name: 'Aman Sharma',
      mobile: '9123456789',
      email: 'aman@example.com',
      password_hash: hashPassword('123456'),
      role: 'user',
      referred_by: 'TW1001',
      status: 'active',
      available_balance: 210,
      total_earned: 680,
      total_withdrawn: 470,
      referrals: 3,
      approved_tasks: 7,
      created_at: '2026-10-22T14:05:00Z'
    }
  ],
  transactions: {
    u1: [
      {
        id: 'tx1',
        txn_code: 'TXN-1001',
        type: 'task_reward',
        direction: 'credit',
        amount: 50,
        description: 'Task Approved: Join Telegram Channel',
        created_at: '2026-11-28T09:15:00Z'
      }
    ],
    u2: [
      {
        id: 'tx2',
        txn_code: 'TXN-1002',
        type: 'signup_bonus',
        direction: 'credit',
        amount: 20,
        description: 'Welcome Signup Bonus',
        created_at: '2026-10-22T14:05:00Z'
      }
    ]
  },
  tasks: [
    {
      id: 't1',
      title: 'Join Official Telegram Channel',
      category: 'social',
      priority: 'high',
      description: 'Join our Telegram channel, turn on notifications, and stay for 24+ hours.',
      instructions: [
        'Open the task link below',
        'Join the Telegram channel',
        'Take a clear screenshot showing joined status'
      ],
      task_link: 'https://t.me/+Vw2LBF35PCkzNTM1',
      image_url: null,
      reward: 25,
      referral_bonus: 5,
      daily_limit: 1,
      max_participants: 1000,
      participants: 18,
      deadline: '2026-12-31',
      status: 'active',
      icon: 'send',
      created_at: '2026-11-01T08:00:00Z',
      updated_at: '2026-11-01T08:00:00Z'
    },
    {
      id: 't2',
      title: 'Share & Invite a Friend',
      category: 'referral',
      priority: 'normal',
      description: 'Share your referral link and get a friend to complete their first task.',
      instructions: [
        'Copy your referral code/link',
        'Invite a new user',
        'Submit proof username/ID'
      ],
      task_link: 'https://t.me/taskwaveearn',
      image_url: null,
      reward: 50,
      referral_bonus: 10,
      daily_limit: 5,
      max_participants: 500,
      participants: 9,
      deadline: '2026-12-31',
      status: 'active',
      icon: 'users',
      created_at: '2026-11-05T12:00:00Z',
      updated_at: '2026-11-05T12:00:00Z'
    }
  ],
  submissions: [
    {
      id: 's1',
      user_id: 'u1',
      user_code: 'TW1001',
      user_name: 'Rahul Verma',
      task_id: 't1',
      task_title: 'Join Official Telegram Channel',
      reward: 25,
      status: 'pending_verification',
      screenshot_url: null,
      proof_text: '@rahul_tg_handle',
      rejection_reason: '',
      created_at: '2026-11-29T11:30:00Z'
    }
  ],
  withdrawals: [
    {
      id: 'w1',
      withdrawal_code: 'WD5001',
      user_id: 'u1',
      user_code: 'TW1001',
      user_name: 'Rahul Verma',
      amount: 200,
      upi_id: 'rahul@upi',
      status: 'pending',
      payment_reference: '',
      rejection_reason: '',
      created_at: '2026-11-29T15:10:00Z'
    }
  ],
  blogPosts: [
    {
      id: 'b1',
      user_id: 'u1',
      user_name: 'Rahul Verma',
      user_code: 'TW1001',
      message: 'Got my ₹200 UPI payout smoothly on TaskWave! Completing daily tasks is super easy.',
      image_url: null,
      likes: 14,
      liked_by: [],
      comments: 3,
      verified: true,
      created_at: '2026-11-29T12:00:00Z'
    }
  ],
  logs: [
    {
      id: 'l1',
      admin_name: 'Administrator',
      action: 'API_BOOT_V3',
      entity_type: 'system',
      entity_id: 'taskwave-api',
      details: 'Full feature TaskWave API (User + Admin) started',
      created_at: new Date().toISOString()
    }
  ]
};

function addLog(action, entityType, entityId, details = '') {
  db.logs.unshift({
    id: 'l_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
    admin_name: 'Administrator',
    action,
    entity_type: entityType,
    entity_id: String(entityId || ''),
    details,
    created_at: new Date().toISOString()
  });
  if (db.logs.length > 300) db.logs.length = 300;
}

function addUserTxn(userId, amount, direction, description, type = 'admin_action') {
  if (!db.transactions[userId]) db.transactions[userId] = [];
  const id = 'tx_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);
  db.transactions[userId].unshift({
    id,
    txn_code: 'TXN-' + String(Math.floor(100000 + Math.random() * 900000)),
    type,
    direction,
    amount: Number(amount),
    description,
    created_at: new Date().toISOString()
  });
}

function applyReferralCommission(refereeUser, baseReward) {
  if (!refereeUser || !refereeUser.referred_by) return null;
  const referrer = db.users.find(
    (u) =>
      u.user_code === refereeUser.referred_by ||
      u.referral_code === refereeUser.referred_by ||
      u.id === refereeUser.referred_by
  );
  if (!referrer || referrer.status !== 'active') return null;

  const val = Number(db.settings.referral_value || 0);
  const commission =
    db.settings.referral_type === 'percent'
      ? Math.round((Number(baseReward) * val) / 100)
      : val;

  if (commission > 0) {
    referrer.available_balance = Number(referrer.available_balance || 0) + commission;
    referrer.total_earned = Number(referrer.total_earned || 0) + commission;
    addUserTxn(
      referrer.id,
      commission,
      'credit',
      `Referral Bonus from ${refereeUser.name} (${refereeUser.user_code})`,
      'referral_commission'
    );
  }
  return { referrer_id: referrer.id, commission };
}

function approveSubmissionInternal(subId) {
  const sub = db.submissions.find((s) => s.id === subId);
  if (!sub) return { error: 'Submission not found', status: 404 };
  if (sub.status === 'approved') return { error: 'Already approved', status: 400 };

  sub.status = 'approved';
  const amt = Number(sub.reward || 0);
  const user = db.users.find((u) => u.id === sub.user_id);
  if (user) {
    user.available_balance = Number(user.available_balance || 0) + amt;
    user.total_earned = Number(user.total_earned || 0) + amt;
    user.approved_tasks = Number(user.approved_tasks || 0) + 1;
    addUserTxn(user.id, amt, 'credit', `Task Approved: ${sub.task_title}`, 'task_reward');
    applyReferralCommission(user, amt);
  }
  addLog('APPROVE_SUBMISSION', 'submission', sub.id, `Reward ₹${amt} -> ${sub.user_name}`);
  return { submission: sub };
}

function buildWalletSummary(userId) {
  const user = db.users.find((u) => u.id === userId);
  const pendingSubsAmount = db.submissions
    .filter(
      (s) =>
        s.user_id === userId &&
        (s.status === 'pending_verification' || s.status === 'pending' || s.status === 'submitted')
    )
    .reduce((sum, s) => sum + Number(s.reward || 0), 0);

  return {
    available_balance: Number(user?.available_balance || 0),
    balance: Number(user?.available_balance || 0),
    total_earned: Number(user?.total_earned || 0),
    pending: pendingSubsAmount,
    pending_rewards: pendingSubsAmount,
    total_withdrawn: Number(user?.total_withdrawn || 0)
  };
}

function buildReferralSummary(req, user) {
  const code = user.referral_code || user.user_code;
  const host = req.get('host') || 'taskwaveearn.app';
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const link = `${proto}://${host}/?ref=${encodeURIComponent(code)}`;

  const invitedUsers = db.users.filter(
    (u) => u.referred_by === code || u.referred_by === user.user_code || u.referred_by === user.id
  );
  const activeUsers = invitedUsers.filter((u) => u.status === 'active' && Number(u.approved_tasks || 0) > 0);

  const userTxns = db.transactions[user.id] || [];
  const commissionTxns = userTxns.filter(
    (t) => t.type === 'referral_commission' || t.type === 'referral_bonus'
  );
  const earnings = commissionTxns.reduce((sum, t) => sum + Number(t.amount || 0), 0);

  const history = invitedUsers.map((refUser) => {
    const qualified = Number(refUser.approved_tasks || 0) > 0;
    const earnedForUser = commissionTxns
      .filter((t) => String(t.description || '').includes(refUser.user_code))
      .reduce((sum, t) => sum + Number(t.amount || 0), 0);

    return {
      id: refUser.id,
      name: refUser.name,
      referee_name: refUser.name,
      user_code: refUser.user_code,
      created_at: refUser.created_at,
      status: qualified ? 'qualified' : 'signed_up',
      amount: earnedForUser
    };
  });

  return {
    code,
    referral_code: code,
    link,
    referral_link: link,
    invited: invitedUsers.length,
    total_invited: invitedUsers.length,
    active: activeUsers.length,
    active_referrals: activeUsers.length,
    earnings,
    total_earnings: earnings,
    history
  };
}

/* =====================================================================
   AUTH MIDDLEWARE (GW_ADMIN_9090)
   ===================================================================== */
function extractKey(req) {
  const auth = req.headers['authorization'] || '';
  const bearer = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
  const headerAdmin = String(req.headers['x-admin-key'] || '').trim();
  const headerApi = String(req.headers['x-api-key'] || '').trim();
  const bodyKey = String((req.body && (req.body.secret_key || req.body.key)) || '').trim();
  const queryKey = String((req.query && (req.query.secret_key || req.query.key)) || '').trim();
  return headerAdmin || bearer || headerApi || bodyKey || queryKey || '';
}

function requireAdminKey(req, res, next) {
  const provided = extractKey(req);
  if (!provided) {
    return res.status(401).json({ ok: false, valid: false, error: 'Admin secret key required' });
  }
  if (provided !== ADMIN_SECRET_KEY) {
    return res.status(401).json({ ok: false, valid: false, error: 'Invalid admin secret key' });
  }
  req.adminKey = provided;
  next();
}

/* =====================================================================
   PUBLIC & AUTH ROUTES
   ===================================================================== */
app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
});

app.get('/api/settings/public', (req, res) => {
  res.json({ ok: true, settings: db.settings });
});

// Register new user
function handleRegister(req, res) {
  const b = req.body || {};
  const name = String(b.name || b.full_name || b.fullName || '').trim();
  const mobile = String(b.mobile || b.phone || '').replace(/\D/g, '').trim();
  const email = String(b.email || '').trim();
  const password = String(b.password || '');
  const refInput = String(b.referralCode || b.referral_code || b.ref || '').trim();

  if (!name || !mobile || !password) {
    return res.status(400).json({ ok: false, error: 'Name, mobile number, and password are required' });
  }
  if (mobile.length < 10) {
    return res.status(400).json({ ok: false, error: 'Please provide a valid mobile number' });
  }
  if (password.length < 6) {
    return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters' });
  }

  const exists = db.users.find(
    (u) => u.mobile === mobile || (email && u.email && u.email.toLowerCase() === email.toLowerCase())
  );
  if (exists) {
    return res.status(409).json({ ok: false, error: 'Mobile number or email is already registered' });
  }

  let referredByCode = null;
  if (refInput) {
    const inviter = db.users.find(
      (u) =>
        String(u.user_code || '').toLowerCase() === refInput.toLowerCase() ||
        String(u.referral_code || '').toLowerCase() === refInput.toLowerCase()
    );
    if (inviter) {
      referredByCode = inviter.user_code;
      inviter.referrals = Number(inviter.referrals || 0) + 1;
    }
  }

  const numPart = 1000 + db.users.length + 1;
  const userCode = `TW${numPart}${Math.floor(10 + Math.random() * 89)}`;
  const signupBonus = Number(db.settings.signup_bonus || 0);

  const newUser = {
    id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 5),
    user_code: userCode,
    referral_code: userCode,
    name,
    mobile,
    email: email || '',
    password_hash: hashPassword(password),
    role: 'user',
    referred_by: referredByCode,
    status: 'active',
    available_balance: signupBonus,
    total_earned: signupBonus,
    total_withdrawn: 0,
    referrals: 0,
    approved_tasks: 0,
    created_at: new Date().toISOString()
  };

  db.users.unshift(newUser);
  db.transactions[newUser.id] = [];
  if (signupBonus > 0) {
    addUserTxn(newUser.id, signupBonus, 'credit', 'Welcome Signup Bonus', 'signup_bonus');
  }

  const token = signToken({ userId: newUser.id, role: newUser.role });
  addLog('REGISTER_USER', 'user', newUser.id, `${newUser.name} (${newUser.mobile})`);

  return res.status(201).json({
    ok: true,
    token,
    user: sanitizeUser(newUser),
    wallet: buildWalletSummary(newUser.id)
  });
}

app.post('/api/auth/register', handleRegister);
app.post('/api/register', handleRegister);
app.post('/auth/register', handleRegister);
app.post('/api/auth/signup', handleRegister);
app.post('/api/signup', handleRegister);

// Login user
function handleLogin(req, res) {
  const b = req.body || {};
  const identifier = String(b.mobile || b.phone || b.email || b.identifier || '').trim();
  const password = String(b.password || '');

  if (!identifier || !password) {
    return res.status(400).json({ ok: false, error: 'Mobile/email and password are required' });
  }

  const cleanMobile = identifier.replace(/\D/g, '');
  const user = db.users.find(
    (u) =>
      (cleanMobile && u.mobile === cleanMobile) ||
      (u.email && u.email.toLowerCase() === identifier.toLowerCase()) ||
      String(u.user_code || '').toLowerCase() === identifier.toLowerCase()
  );

  if (!user || !verifyPassword(password, user.password_hash || user.password)) {
    return res.status(401).json({ ok: false, error: 'Invalid mobile number or password' });
  }

  if (user.status === 'blocked') {
    return res.status(403).json({ ok: false, error: 'Your account is blocked' });
  }

  const token = signToken({ userId: user.id, role: user.role || 'user' });
  return res.json({
    ok: true,
    token,
    user: sanitizeUser(user),
    wallet: buildWalletSummary(user.id)
  });
}

app.post('/api/auth/login', handleLogin);
app.post('/api/login', handleLogin);
app.post('/auth/login', handleLogin);
app.post('/login', handleLogin);

// Current user profile
function handleMe(req, res) {
  const key = extractKey(req);
  if (key && key === ADMIN_SECRET_KEY && !getBearerToken(req)) {
    return res.json({
      ok: true,
      role: 'admin',
      user: {
        id: 'admin',
        user_code: 'ADMIN-01',
        name: 'Administrator',
        role: 'admin',
        status: 'active'
      }
    });
  }

  const user = resolveUserFromReq(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  return res.json({
    ok: true,
    user: sanitizeUser(user),
    wallet: buildWalletSummary(user.id)
  });
}

app.get('/api/auth/me', handleMe);
app.get('/api/me', handleMe);
app.get('/api/user', handleMe);
app.get('/api/profile', handleMe);

app.post('/api/auth/logout', (req, res) => {
  res.json({ ok: true, message: 'Logged out' });
});

/* =====================================================================
   USER TASK, WALLET, WITHDRAWAL, REFERRAL, BLOG & LEADERBOARD ROUTES
   ===================================================================== */

// Public / App active tasks list
app.get('/api/tasks', (req, res) => {
  if (db.settings.maintenance_mode) {
    return res.status(503).json({ ok: false, error: 'Platform is under maintenance' });
  }
  const category = String(req.query.category || '').trim();
  const activeTasks = db.tasks
    .filter((t) => t.status === 'active')
    .filter((t) => (!category || category === 'all' ? true : t.category === category));
  res.json({ ok: true, tasks: activeTasks });
});

// Single task detail
app.get('/api/tasks/:id', (req, res) => {
  const task = db.tasks.find((t) => t.id === req.params.id);
  if (!task) {
    return res.status(404).json({ ok: false, error: 'Task not found' });
  }
  res.json({ ok: true, task });
});

// User submits proof for a task
app.post('/api/tasks/:id/submit', (req, res) => {
  const task = db.tasks.find((t) => t.id === req.params.id);
  if (!task || task.status !== 'active') {
    return res.status(404).json({ ok: false, error: 'Active task not found' });
  }

  const resolved = resolveUserFromReq(req);
  const bodyUserId = req.body?.user_id || req.body?.userId;
  const user =
    resolved ||
    (bodyUserId
      ? db.users.find((u) => u.id === bodyUserId || u.user_code === bodyUserId)
      : db.users[0]);

  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
  if (user.status === 'blocked') return res.status(403).json({ ok: false, error: 'User is blocked' });

  const proofText = String(req.body?.proof_text || req.body?.text || '').trim();
  const screenshotUrl = req.body?.screenshot_url || req.body?.screenshot || null;

  const sub = {
    id: 's_' + Date.now(),
    user_id: user.id,
    user_code: user.user_code,
    user_name: user.name,
    task_id: task.id,
    task_title: task.title,
    reward: Number(task.reward || 0),
    status: 'pending_verification',
    screenshot_url: screenshotUrl,
    proof_text: proofText,
    rejection_reason: '',
    created_at: new Date().toISOString()
  };

  task.participants = Number(task.participants || 0) + 1;
  db.submissions.unshift(sub);

  if (db.settings.auto_approve_tasks) {
    approveSubmissionInternal(sub.id);
  }

  res.status(201).json({ ok: true, submission: sub });
});

// User wallet
app.get('/api/wallet', requireUser, (req, res) => {
  res.json({
    ok: true,
    wallet: buildWalletSummary(req.user.id)
  });
});

// User transactions
app.get('/api/transactions', requireUser, (req, res) => {
  const list = db.transactions[req.user.id] || [];
  res.json({ ok: true, transactions: list });
});

// User withdrawals list
app.get('/api/withdrawals', requireUser, (req, res) => {
  const list = db.withdrawals.filter((w) => w.user_id === req.user.id);
  res.json({ ok: true, withdrawals: list });
});

// User request withdrawal
app.post('/api/withdrawals', requireUser, (req, res) => {
  const user = req.user;
  const amount = Number(req.body?.amount || 0);
  const upiId = String(req.body?.upi_id || req.body?.upi || '').trim();

  const minWd = Number(db.settings.min_withdrawal || 100);
  const maxWd = Number(db.settings.max_withdrawal || 10000);

  if (!amount || Number.isNaN(amount) || amount < minWd) {
    return res.status(400).json({ ok: false, error: `Minimum withdrawal is ₹${minWd}` });
  }
  if (amount > maxWd) {
    return res.status(400).json({ ok: false, error: `Maximum withdrawal is ₹${maxWd}` });
  }
  if (!upiId || !upiId.includes('@')) {
    return res.status(400).json({ ok: false, error: 'Please enter a valid UPI ID' });
  }
  if (Number(user.available_balance || 0) < amount) {
    return res.status(400).json({ ok: false, error: 'Insufficient available balance' });
  }

  user.available_balance = Number(user.available_balance || 0) - amount;
  const code = 'WD' + String(Math.floor(10000 + Math.random() * 90000));

  const wd = {
    id: 'w_' + Date.now(),
    withdrawal_code: code,
    user_id: user.id,
    user_code: user.user_code,
    user_name: user.name,
    amount,
    upi_id: upiId,
    status: 'pending',
    payment_reference: '',
    rejection_reason: '',
    created_at: new Date().toISOString()
  };

  db.withdrawals.unshift(wd);
  addUserTxn(user.id, amount, 'debit', `Withdrawal Request (${code})`, 'withdrawal_debit');
  addLog('REQUEST_WITHDRAWAL', 'withdrawal', wd.id, `₹${amount} -> ${upiId} (${user.name})`);

  res.status(201).json({
    ok: true,
    withdrawal: wd,
    wallet: buildWalletSummary(user.id)
  });
});

// User referrals summary & history
app.get('/api/referrals', requireUser, (req, res) => {
  const summary = buildReferralSummary(req, req.user);
  res.json({
    ok: true,
    referrals: summary,
    ...summary
  });
});

app.get('/api/referrals/history', requireUser, (req, res) => {
  const summary = buildReferralSummary(req, req.user);
  res.json({
    ok: true,
    history: summary.history
  });
});

// Community Blog posts
app.get('/api/blog/posts', (req, res) => {
  const currentUser = resolveUserFromReq(req);
  const posts = db.blogPosts.map((p) => ({
    ...p,
    liked_by_me: currentUser ? (p.liked_by || []).includes(currentUser.id) : false
  }));
  res.json({ ok: true, posts });
});

app.post('/api/blog/posts', (req, res) => {
  const resolved = resolveUserFromReq(req);
  const author = resolved || db.users[0];
  const message = String(req.body?.message || req.body?.content || '').trim();
  const imageUrl = req.body?.image_url || req.body?.image || null;

  if (!message && !imageUrl) {
    return res.status(400).json({ ok: false, error: 'Message or image is required' });
  }

  const post = {
    id: 'b_' + Date.now(),
    user_id: author ? author.id : 'guest',
    user_name: author ? author.name : 'Community Member',
    user_code: author ? author.user_code : 'TW-MEMBER',
    message,
    image_url: imageUrl,
    likes: 0,
    liked_by: [],
    comments: 0,
    verified: Boolean(author && Number(author.total_withdrawn || 0) > 0),
    created_at: new Date().toISOString()
  };

  db.blogPosts.unshift(post);
  res.status(201).json({ ok: true, post });
});

app.post('/api/blog/posts/:id/like', (req, res) => {
  const post = db.blogPosts.find((p) => p.id === req.params.id);
  if (!post) {
    return res.status(404).json({ ok: false, error: 'Post not found' });
  }
  const user = resolveUserFromReq(req);
  post.liked_by = post.liked_by || [];

  if (user) {
    const idx = post.liked_by.indexOf(user.id);
    if (idx >= 0) {
      post.liked_by.splice(idx, 1);
      post.likes = Math.max(0, Number(post.likes || 0) - 1);
    } else {
      post.liked_by.push(user.id);
      post.likes = Number(post.likes || 0) + 1;
    }
  } else {
    post.likes = Number(post.likes || 0) + 1;
  }

  res.json({ ok: true, post });
});

// Leaderboard
app.get('/api/leaderboard', (req, res) => {
  const currentUser = resolveUserFromReq(req);
  const sort = String(req.query.sort || 'total').toLowerCase();

  const mapped = db.users
    .filter((u) => u.status !== 'blocked')
    .map((u) => {
      const txns = db.transactions[u.id] || [];
      const refEarn = txns
        .filter((t) => t.type === 'referral_commission' || t.type === 'referral_bonus')
        .reduce((sum, t) => sum + Number(t.amount || 0), 0);
      const taskEarn = Math.max(0, Number(u.total_earned || 0) - refEarn);

      return {
        id: u.id,
        name: u.name,
        user_code: u.user_code,
        earned: Number(u.total_earned || 0),
        task_earn: taskEarn,
        ref_earn: refEarn,
        tasks: Number(u.approved_tasks || 0),
        referrals: Number(u.referrals || 0),
        self: currentUser ? currentUser.id === u.id : false
      };
    });

  mapped.sort((a, b) => {
    if (sort === 'task') return b.task_earn - a.task_earn;
    if (sort === 'referral') return b.ref_earn - a.ref_earn;
    return b.earned - a.earned;
  });

  const ranked = mapped.map((item, index) => ({
    ...item,
    rank: index + 1
  }));

  res.json({
    ok: true,
    alltime: ranked,
    monthly: ranked,
    weekly: ranked,
    users: ranked
  });
});

/* =====================================================================
   ADMIN VERIFY & DASHBOARD
   ===================================================================== */
app.post('/api/admin/verify-key', (req, res) => {
  const provided = extractKey(req);
  if (!provided || provided !== ADMIN_SECRET_KEY) {
    return res.status(401).json({
      ok: false,
      valid: false,
      error: 'Invalid admin secret key'
    });
  }
  addLog('VERIFY_KEY', 'admin', 'session', 'Verified with secret key');
  return res.json({
    ok: true,
    valid: true,
    success: true,
    role: 'admin',
    admin: {
      name: 'Administrator',
      role: 'admin',
      user_code: 'ADMIN-01'
    }
  });
});

app.get('/api/admin/profile', requireAdminKey, (req, res) => {
  res.json({
    ok: true,
    role: 'admin',
    admin: {
      name: 'Administrator',
      role: 'admin',
      user_code: 'ADMIN-01'
    }
  });
});

app.get('/api/admin/dashboard', requireAdminKey, (req, res) => {
  const activeUsers = db.users.filter((u) => u.status === 'active').length;
  const blockedUsers = db.users.filter((u) => u.status === 'blocked').length;
  const activeTasks = db.tasks.filter((t) => t.status === 'active').length;
  const pendingSubs = db.submissions.filter(
    (s) => s.status === 'pending_verification' || s.status === 'submitted'
  ).length;
  const pendingWdList = db.withdrawals.filter((w) => w.status === 'pending');
  const paidWdList = db.withdrawals.filter((w) => w.status === 'success');
  const approvedTasks = db.submissions.filter((s) => s.status === 'approved').length;
  const totalRewards = db.submissions
    .filter((s) => s.status === 'approved')
    .reduce((sum, s) => sum + Number(s.reward || 0), 0);
  const totalPaidAmount = paidWdList.reduce((sum, w) => sum + Number(w.amount || 0), 0);
  const pendingWdAmount = pendingWdList.reduce((sum, w) => sum + Number(w.amount || 0), 0);

  res.json({
    ok: true,
    stats: {
      total_users: db.users.length,
      active_users: activeUsers,
      blocked_users: blockedUsers,
      total_tasks: db.tasks.length,
      active_tasks: activeTasks,
      pending_submissions: pendingSubs,
      pending_withdrawals: pendingWdList.length,
      pending_withdrawal_amount: pendingWdAmount,
      approved_tasks: approvedTasks,
      total_rewards: totalRewards,
      total_paid_amount: totalPaidAmount
    }
  });
});

/* =====================================================================
   ADMIN TASKS (CRUD + TOGGLE + CLONE + BULK)
   ===================================================================== */
app.get('/api/admin/tasks', requireAdminKey, (req, res) => {
  const status = String(req.query.status || '').trim();
  const category = String(req.query.category || '').trim();
  const q = String(req.query.q || '').trim().toLowerCase();

  let list = [...db.tasks];
  if (status && status !== 'all') list = list.filter((t) => t.status === status);
  if (category && category !== 'all') list = list.filter((t) => t.category === category);
  if (q) {
    list = list.filter(
      (t) => t.title.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
    );
  }
  res.json({ ok: true, tasks: list });
});

app.post('/api/admin/tasks', requireAdminKey, (req, res) => {
  const {
    title,
    category = 'general',
    priority = 'normal',
    description,
    instructions = [],
    task_link = '',
    image_url = null,
    reward = 0,
    referral_bonus = 0,
    daily_limit = 1,
    max_participants = 1000,
    deadline = '',
    status = 'active',
    icon = 'list-checks'
  } = req.body || {};

  if (!title || !description || Number(reward) <= 0) {
    return res.status(400).json({ ok: false, error: 'Title, description, and positive reward required' });
  }

  const now = new Date().toISOString();
  const task = {
    id: 't_' + Date.now(),
    title: String(title).trim(),
    category: String(category || 'general').trim(),
    priority: String(priority || 'normal').trim(),
    description: String(description).trim(),
    instructions: Array.isArray(instructions)
      ? instructions.map((x) => String(x).trim()).filter(Boolean)
      : String(instructions || '')
          .split('\n')
          .map((x) => x.trim())
          .filter(Boolean),
    task_link: String(task_link || '').trim(),
    image_url: image_url || null,
    reward: Number(reward),
    referral_bonus: Number(referral_bonus) || 0,
    daily_limit: Number(daily_limit) || 1,
    max_participants: Number(max_participants) || 1000,
    participants: 0,
    deadline: deadline || '',
    status: status || 'active',
    icon: icon || 'list-checks',
    created_at: now,
    updated_at: now
  };

  db.tasks.unshift(task);
  addLog('CREATE_TASK', 'task', task.id, `${task.title} (₹${task.reward})`);
  res.status(201).json({ ok: true, task });
});

app.patch('/api/admin/tasks/:id', requireAdminKey, (req, res) => {
  const task = db.tasks.find((t) => t.id === req.params.id);
  if (!task) return res.status(404).json({ ok: false, error: 'Task not found' });

  const allowed = [
    'title',
    'category',
    'priority',
    'description',
    'instructions',
    'task_link',
    'image_url',
    'reward',
    'referral_bonus',
    'daily_limit',
    'max_participants',
    'deadline',
    'status',
    'icon'
  ];
  for (const k of allowed) {
    if (req.body && req.body[k] !== undefined) {
      if (['reward', 'referral_bonus', 'daily_limit', 'max_participants'].includes(k)) {
        task[k] = Number(req.body[k]);
      } else if (k === 'instructions' && typeof req.body[k] === 'string') {
        task[k] = req.body[k].split('\n').map((x) => x.trim()).filter(Boolean);
      } else {
        task[k] = req.body[k];
      }
    }
  }
  task.updated_at = new Date().toISOString();
  addLog('UPDATE_TASK', 'task', task.id, task.title);
  res.json({ ok: true, task });
});

// Toggle task status (active <-> paused)
app.post('/api/admin/tasks/:id/toggle', requireAdminKey, (req, res) => {
  const task = db.tasks.find((t) => t.id === req.params.id);
  if (!task) return res.status(404).json({ ok: false, error: 'Task not found' });
  task.status = task.status === 'active' ? 'paused' : 'active';
  task.updated_at = new Date().toISOString();
  addLog('TOGGLE_TASK', 'task', task.id, `Status -> ${task.status}`);
  res.json({ ok: true, task });
});

// Duplicate/Clone task
app.post('/api/admin/tasks/:id/duplicate', requireAdminKey, (req, res) => {
  const src = db.tasks.find((t) => t.id === req.params.id);
  if (!src) return res.status(404).json({ ok: false, error: 'Task not found' });
  const now = new Date().toISOString();
  const copy = {
    ...src,
    id: 't_' + Date.now(),
    title: `${src.title} (Copy)`,
    participants: 0,
    status: 'draft',
    created_at: now,
    updated_at: now
  };
  db.tasks.unshift(copy);
  addLog('DUPLICATE_TASK', 'task', copy.id, `Cloned from ${src.id}`);
  res.status(201).json({ ok: true, task: copy });
});

// Bulk task actions (activate / pause / close / delete)
app.post('/api/admin/tasks/bulk', requireAdminKey, (req, res) => {
  const { ids = [], action } = req.body || {};
  if (!Array.isArray(ids) || !ids.length) {
    return res.status(400).json({ ok: false, error: 'Task IDs array required' });
  }
  let affected = 0;
  if (action === 'delete') {
    const before = db.tasks.length;
    db.tasks = db.tasks.filter((t) => !ids.includes(t.id));
    affected = before - db.tasks.length;
  } else {
    const statusMap = { activate: 'active', pause: 'paused', close: 'closed' };
    const nextStatus = statusMap[action];
    if (!nextStatus) return res.status(400).json({ ok: false, error: 'Invalid bulk action' });
    db.tasks.forEach((t) => {
      if (ids.includes(t.id)) {
        t.status = nextStatus;
        t.updated_at = new Date().toISOString();
        affected++;
      }
    });
  }
  addLog('BULK_TASK_ACTION', 'task', ids.join(','), `${action} (${affected})`);
  res.json({ ok: true, affected });
});

app.delete('/api/admin/tasks/:id', requireAdminKey, (req, res) => {
  const idx = db.tasks.findIndex((t) => t.id === req.params.id);
  if (idx === -1) return res.status(404).json({ ok: false, error: 'Task not found' });
  const [removed] = db.tasks.splice(idx, 1);
  addLog('DELETE_TASK', 'task', removed.id, removed.title);
  res.json({ ok: true, deleted: removed.id });
});

/* =====================================================================
   ADMIN USERS + WALLET ADJUSTMENT
   ===================================================================== */
app.get('/api/admin/users', requireAdminKey, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const status = String(req.query.status || '').trim();
  let list = db.users.map(sanitizeUser);
  if (status && status !== 'all') list = list.filter((u) => u.status === status);
  if (q) {
    list = list.filter(
      (u) =>
        u.name.toLowerCase().includes(q) ||
        String(u.mobile).toLowerCase().includes(q) ||
        String(u.user_code).toLowerCase().includes(q)
    );
  }
  res.json({ ok: true, users: list });
});

app.get('/api/admin/users/:id', requireAdminKey, (req, res) => {
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
  res.json({ ok: true, user: sanitizeUser(user) });
});

app.get('/api/admin/users/:id/transactions', requireAdminKey, (req, res) => {
  res.json({ ok: true, transactions: db.transactions[req.params.id] || [] });
});

// Add bonus or deduct balance from user wallet
app.post('/api/admin/users/:id/wallet', requireAdminKey, (req, res) => {
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });

  const direction = req.body?.direction === 'debit' ? 'debit' : 'credit';
  const amount = Number(req.body?.amount || 0);
  const reason = String(req.body?.reason || 'Admin wallet adjustment').trim();

  if (amount <= 0) return res.status(400).json({ ok: false, error: 'Amount must be greater than 0' });
  if (direction === 'debit' && Number(user.available_balance || 0) < amount) {
    return res.status(400).json({ ok: false, error: 'Insufficient user balance' });
  }

  if (direction === 'credit') {
    user.available_balance = Number(user.available_balance || 0) + amount;
    user.total_earned = Number(user.total_earned || 0) + amount;
  } else {
    user.available_balance = Number(user.available_balance || 0) - amount;
  }

  addUserTxn(user.id, amount, direction, reason, 'admin_wallet');
  addLog('WALLET_ADJUST', 'user', user.id, `${direction.toUpperCase()} ₹${amount} (${reason})`);
  res.json({ ok: true, user: sanitizeUser(user) });
});

app.post('/api/admin/users/:id/block', requireAdminKey, (req, res) => {
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
  user.status = 'blocked';
  addLog('BLOCK_USER', 'user', user.id, user.name);
  res.json({ ok: true, user: sanitizeUser(user) });
});

app.post('/api/admin/users/:id/unblock', requireAdminKey, (req, res) => {
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });
  user.status = 'active';
  addLog('UNBLOCK_USER', 'user', user.id, user.name);
  res.json({ ok: true, user: sanitizeUser(user) });
});

/* =====================================================================
   ADMIN SUBMISSIONS + BULK ACTIONS
   ===================================================================== */
app.get('/api/admin/submissions', requireAdminKey, (req, res) => {
  const status = String(req.query.status || '').trim();
  const list = status && status !== 'all'
    ? db.submissions.filter((s) => s.status === status)
    : db.submissions;
  res.json({ ok: true, submissions: list });
});

app.post('/api/admin/submissions/:id/approve', requireAdminKey, (req, res) => {
  const out = approveSubmissionInternal(req.params.id);
  if (out.error) return res.status(out.status || 400).json({ ok: false, error: out.error });
  res.json({ ok: true, submission: out.submission });
});

app.post('/api/admin/submissions/:id/reject', requireAdminKey, (req, res) => {
  const sub = db.submissions.find((s) => s.id === req.params.id);
  if (!sub) return res.status(404).json({ ok: false, error: 'Submission not found' });
  const reason = String((req.body && req.body.reason) || 'Rejected by admin').trim();
  sub.status = 'rejected';
  sub.rejection_reason = reason;
  addLog('REJECT_SUBMISSION', 'submission', sub.id, reason);
  res.json({ ok: true, submission: sub });
});

app.post('/api/admin/submissions/bulk', requireAdminKey, (req, res) => {
  const { ids = [], action, reason = 'Bulk rejected by admin' } = req.body || {};
  if (!Array.isArray(ids) || !ids.length) {
    return res.status(400).json({ ok: false, error: 'Submission IDs array required' });
  }
  let processed = 0;
  for (const id of ids) {
    if (action === 'approve') {
      const r = approveSubmissionInternal(id);
      if (!r.error) processed++;
    } else if (action === 'reject') {
      const sub = db.submissions.find((s) => s.id === id);
      if (sub && sub.status !== 'approved') {
        sub.status = 'rejected';
        sub.rejection_reason = String(reason).trim();
        processed++;
      }
    }
  }
  addLog('BULK_SUBMISSIONS', 'submission', ids.join(','), `${action} (${processed})`);
  res.json({ ok: true, processed });
});

/* =====================================================================
   ADMIN WITHDRAWALS
   ===================================================================== */
app.get('/api/admin/withdrawals', requireAdminKey, (req, res) => {
  const status = String(req.query.status || '').trim();
  const list = status && status !== 'all'
    ? db.withdrawals.filter((w) => w.status === status)
    : db.withdrawals;
  res.json({ ok: true, withdrawals: list });
});

app.post('/api/admin/withdrawals/:id/complete', requireAdminKey, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  const ref = String((req.body && req.body.payment_reference) || '').trim();
  if (!ref) return res.status(400).json({ ok: false, error: 'Payment reference ID required' });

  wd.status = 'success';
  wd.payment_reference = ref;
  const user = db.users.find((u) => u.id === wd.user_id);
  if (user) {
    user.total_withdrawn = Number(user.total_withdrawn || 0) + Number(wd.amount || 0);
  }
  addUserTxn(wd.user_id, wd.amount, 'debit', `Withdrawal Paid (${ref})`, 'withdrawal');
  addLog('COMPLETE_WITHDRAWAL', 'withdrawal', wd.id, `Ref: ${ref}`);
  res.json({ ok: true, withdrawal: wd });
});

app.post('/api/admin/withdrawals/:id/reject', requireAdminKey, (req, res) => {
  const wd = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wd) return res.status(404).json({ ok: false, error: 'Withdrawal not found' });
  const reason = String((req.body && req.body.reason) || 'Rejected by admin').trim();

  if (wd.status !== 'rejected') {
    wd.status = 'rejected';
    wd.rejection_reason = reason;
    const user = db.users.find((u) => u.id === wd.user_id);
    if (user) {
      user.available_balance = Number(user.available_balance || 0) + Number(wd.amount || 0);
      addUserTxn(user.id, wd.amount, 'credit', `Withdrawal Refunded: ${reason}`, 'refund');
    }
  }
  addLog('REJECT_WITHDRAWAL', 'withdrawal', wd.id, reason);
  res.json({ ok: true, withdrawal: wd });
});

/* =====================================================================
   REFERRALS, SETTINGS & LOGS
   ===================================================================== */
app.get('/api/admin/referrals', requireAdminKey, (req, res) => {
  const referredUsers = db.users.filter((u) => !!u.referred_by).map(sanitizeUser);
  const referralTxns = Object.values(db.transactions)
    .flat()
    .filter((t) => t.type === 'referral_bonus' || t.type === 'referral_commission');
  const totalCommissionPaid = referralTxns.reduce((sum, t) => sum + Number(t.amount || 0), 0);

  res.json({
    ok: true,
    config: {
      referral_type: db.settings.referral_type,
      referral_value: db.settings.referral_value,
      signup_bonus: db.settings.signup_bonus
    },
    stats: {
      total_referred_users: referredUsers.length,
      total_commission_paid: totalCommissionPaid
    },
    referred_users: referredUsers,
    recent_commissions: referralTxns.slice(0, 50)
  });
});

app.get('/api/admin/settings', requireAdminKey, (req, res) => {
  res.json({ ok: true, settings: db.settings });
});

app.put('/api/admin/settings', requireAdminKey, (req, res) => {
  const b = req.body || {};
  db.settings = {
    ...db.settings,
    app_name: b.app_name !== undefined ? String(b.app_name).trim() : db.settings.app_name,
    maintenance_mode:
      b.maintenance_mode !== undefined ? Boolean(b.maintenance_mode) : db.settings.maintenance_mode,
    auto_approve_tasks:
      b.auto_approve_tasks !== undefined ? Boolean(b.auto_approve_tasks) : db.settings.auto_approve_tasks,
    min_withdrawal:
      b.min_withdrawal !== undefined ? Number(b.min_withdrawal) : db.settings.min_withdrawal,
    max_withdrawal:
      b.max_withdrawal !== undefined ? Number(b.max_withdrawal) : db.settings.max_withdrawal,
    referral_type: b.referral_type || db.settings.referral_type,
    referral_value:
      b.referral_value !== undefined ? Number(b.referral_value) : db.settings.referral_value,
    signup_bonus: b.signup_bonus !== undefined ? Number(b.signup_bonus) : db.settings.signup_bonus,
    telegram_url:
      b.telegram_url !== undefined ? String(b.telegram_url).trim() : db.settings.telegram_url,
    support_url: b.support_url !== undefined ? String(b.support_url).trim() : db.settings.support_url
  };
  addLog('UPDATE_SETTINGS', 'settings', 'global', 'Settings updated');
  res.json({ ok: true, settings: db.settings });
});

app.get('/api/admin/logs', requireAdminKey, (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit || 100)));
  res.json({ ok: true, logs: db.logs.slice(0, limit) });
});

app.delete('/api/admin/logs', requireAdminKey, (req, res) => {
  db.logs = [];
  res.json({ ok: true, cleared: true });
});

// JSON 404 fallback (so unknown routes return clean JSON instead of raw HTML)
app.use((req, res) => {
  res.status(404).json({ ok: false, error: `Endpoint not found: ${req.method} ${req.originalUrl}` });
});

app.listen(PORT, () => {
  console.log(`TaskWave Full API running on port ${PORT}`);
});
