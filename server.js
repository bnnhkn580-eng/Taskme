require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const admin = require('firebase-admin');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'taskwave_super_secret_key_2026';
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'taskwave_admin_2026';

/* =====================================================================
   ██ FIREBASE INIT ██
   ===================================================================== */
let serviceAccount;
if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
} else {
  serviceAccount = require(path.resolve(process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './serviceAccountKey.json'));
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    ...(process.env.FIREBASE_STORAGE_BUCKET ? { storageBucket: process.env.FIREBASE_STORAGE_BUCKET } : {})
  });
}

const db = admin.firestore();
let bucket = null;
try {
  if (process.env.FIREBASE_STORAGE_BUCKET) bucket = admin.storage().bucket();
} catch (e) {
  console.warn('Storage bucket not set; using base64 fallback.');
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }
});

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

/* =====================================================================
   ██ HELPERS & MIDDLEWARE ██
   ===================================================================== */
function genCode(prefix = 'TW') {
  return `${prefix}-${Math.random().toString(36).substring(2, 8).toUpperCase()}`;
}

function signToken(userId) {
  return jwt.sign({ userId }, JWT_SECRET, { expiresIn: '30d' });
}

function sanitizeUser(u) {
  const { password_hash, ...safe } = u;
  return safe;
}

async function uploadImage(file, folder = 'uploads') {
  if (!file) return null;
  if (bucket) {
    const fileName = `${folder}/${Date.now()}_${file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
    const ref = bucket.file(fileName);
    await ref.save(file.buffer, { metadata: { contentType: file.mimetype } });
    await ref.makePublic();
    return `https://storage.googleapis.com/${bucket.name}/${fileName}`;
  }
  return `data:${file.mimetype};base64,${file.buffer.toString('base64')}`;
}

async function getSettingsDoc() {
  const doc = await db.collection('settings').doc('public').get();
  if (doc.exists) return doc.data();
  const defaults = {
    min_withdrawal: 100,
    max_withdrawal: 10000,
    referral_type: 'percent',
    referral_value: 10,
    telegram_url: 'https://t.me/taskwaveearn'
  };
  await db.collection('settings').doc('public').set(defaults, { merge: true });
  return defaults;
}

async function ensureUserWallet(userId) {
  const ref = db.collection('wallets').doc(userId);
  const snap = await ref.get();
  if (snap.exists) return snap.data();
  const init = {
    user_id: userId,
    available_balance: 0,
    total_earned: 0,
    pending: 0,
    total_withdrawn: 0,
    updated_at: new Date().toISOString()
  };
  await ref.set(init);
  return init;
}

async function authMiddleware(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) return res.status(401).json({ error: 'Unauthorized' });

    const decoded = jwt.verify(token, JWT_SECRET);
    const userDoc = await db.collection('users').doc(decoded.userId).get();
    if (!userDoc.exists) return res.status(401).json({ error: 'User not found' });

    const u = userDoc.data();
    if (u.status === 'blocked') return res.status(403).json({ error: 'Account blocked' });

    req.user = { id: userDoc.id, ...u };
    req.userId = userDoc.id;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminOnly(req, res, next) {
  const key = req.headers['x-admin-key'];
  if ((req.user && req.user.role === 'admin') || key === ADMIN_SECRET) {
    return next();
  }
  return res.status(403).json({ error: 'Admin access required' });
}

/* =====================================================================
   ██ HEALTH & SETTINGS ██
   ===================================================================== */
app.get(['/api/health', '/health'], (req, res) => {
  res.json({ ok: true, status: 'online', timestamp: new Date().toISOString() });
});

app.get(['/api/settings/public', '/api/settings'], async (req, res) => {
  try {
    const settings = await getSettingsDoc();
    res.json({ ok: true, settings, ...settings });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   ██ AUTH ROUTES ██
   ===================================================================== */
async function handleRegister(req, res) {
  try {
    const name = (req.body.name || req.body.full_name || '').trim();
    const mobile = (req.body.mobile || req.body.phone || '').trim();
    const email = (req.body.email || '').trim();
    const password = req.body.password || '';
    const refCodeInput = (req.body.referralCode || req.body.referral_code || '').trim().toUpperCase();

    if (!name || !mobile || !password) {
      return res.status(400).json({ error: 'Name, mobile and password are required' });
    }

    const exists = await db.collection('users').where('mobile', '==', mobile).limit(1).get();
    if (!exists.empty) return res.status(409).json({ error: 'Mobile number already registered' });

    let referredBy = null;
    if (refCodeInput) {
      const refSnap = await db.collection('users').where('referral_code', '==', refCodeInput).limit(1).get();
      if (!refSnap.empty) referredBy = refSnap.docs[0].id;
    }

    const password_hash = await bcrypt.hash(password, 10);
    const userRef = db.collection('users').doc();
    const userCode = genCode('TW');
    const referralCode = userCode.replace('TW-', 'REF');

    const userRecord = {
      id: userRef.id,
      name,
      mobile,
      email,
      password_hash,
      user_code: userCode,
      referral_code: referralCode,
      referred_by: referredBy,
      role: 'user',
      status: 'active',
      created_at: new Date().toISOString()
    };

    await userRef.set(userRecord);
    const wallet = await ensureUserWallet(userRef.id);

    if (referredBy) {
      await db.collection('referrals').add({
        referrer_id: referredBy,
        referee_id: userRef.id,
        referee_name: name,
        status: 'signed_up',
        amount: 0,
        created_at: new Date().toISOString()
      });
    }

    res.status(201).json({
      ok: true,
      token: signToken(userRef.id),
      user: sanitizeUser(userRecord),
      wallet
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}

async function handleLogin(req, res) {
  try {
    const identifier = (req.body.mobile || req.body.phone || req.body.email || '').trim();
    const password = req.body.password || '';
    if (!identifier || !password) return res.status(400).json({ error: 'Credentials required' });

    let snap = await db.collection('users').where('mobile', '==', identifier).limit(1).get();
    if (snap.empty && identifier.includes('@')) {
      snap = await db.collection('users').where('email', '==', identifier).limit(1).get();
    }
    if (snap.empty) return res.status(401).json({ error: 'Invalid credentials' });

    const doc = snap.docs[0];
    const user = { id: doc.id, ...doc.data() };
    const ok = await bcrypt.compare(password, user.password_hash || '');
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const wallet = await ensureUserWallet(user.id);
    res.json({
      ok: true,
      token: signToken(user.id),
      user: sanitizeUser(user),
      wallet
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}

app.post(['/api/auth/register', '/api/register', '/auth/register', '/register', '/api/auth/signup', '/api/signup', '/api/users'], handleRegister);
app.post(['/api/auth/login', '/api/login', '/auth/login', '/login', '/api/users/login'], handleLogin);
app.get(['/api/auth/me', '/api/me', '/api/user', '/api/users/me', '/api/profile', '/api/auth/profile'], authMiddleware, async (req, res) => {
  const wallet = await ensureUserWallet(req.userId);
  res.json({ ok: true, user: sanitizeUser(req.user), wallet });
});
app.post(['/api/auth/logout', '/api/logout', '/auth/logout'], (req, res) => res.json({ ok: true }));

/* =====================================================================
   ██ TASKS & SUBMISSIONS ██
   ===================================================================== */
app.get(['/api/tasks', '/api/user/tasks', '/tasks', '/api/tasks/available'], async (req, res) => {
  try {
    const snap = await db.collection('tasks').get();
    const tasks = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    res.json({ ok: true, tasks });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/tasks/:id', '/tasks/:id', '/api/user/tasks/:id'], async (req, res) => {
  try {
    const doc = await db.collection('tasks').doc(req.params.id).get();
    if (!doc.exists) return res.status(404).json({ error: 'Task not found' });
    res.json({ ok: true, task: { id: doc.id, ...doc.data() } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

async function handleSubmitTask(req, res) {
  try {
    const taskId = req.params.id || req.body.task_id || req.body.taskId;
    if (!taskId) return res.status(400).json({ error: 'task_id required' });

    const taskDoc = await db.collection('tasks').doc(String(taskId)).get();
    if (!taskDoc.exists) return res.status(404).json({ error: 'Task not found' });

    const dup = await db.collection('submissions')
      .where('user_id', '==', req.userId)
      .where('task_id', '==', String(taskId))
      .limit(1)
      .get();
    if (!dup.empty) return res.status(409).json({ error: 'Already submitted this task' });

    const screenshotUrl = await uploadImage(req.file, 'submissions');
    const proofText = req.body.proof_text || req.body.text || '';
    const ref = db.collection('submissions').doc();

    const submission = {
      id: ref.id,
      user_id: req.userId,
      user_name: req.user.name || 'User',
      task_id: String(taskId),
      task_title: taskDoc.data().title || 'Task',
      reward: Number(taskDoc.data().reward || 0),
      screenshot_url: screenshotUrl,
      proof_text: proofText,
      status: 'pending_verification',
      created_at: new Date().toISOString()
    };

    await ref.set(submission);
    await taskDoc.ref.update({ participants: (Number(taskDoc.data().participants) || 0) + 1 });

    res.status(201).json({ ok: true, submission });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}

app.post(['/api/tasks/:id/submit', '/tasks/:id/submit', '/api/user/tasks/:id/submit'], authMiddleware, upload.single('screenshot'), handleSubmitTask);
app.post('/api/submissions', authMiddleware, upload.single('screenshot'), handleSubmitTask);

/* =====================================================================
   ██ WALLET, TRANSACTIONS & WITHDRAWALS ██
   ===================================================================== */
app.get(['/api/wallet', '/api/user/wallet', '/wallet', '/api/auth/wallet'], authMiddleware, async (req, res) => {
  try {
    const wallet = await ensureUserWallet(req.userId);
    res.json({ ok: true, wallet, ...wallet });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/transactions', '/api/wallet/transactions', '/transactions', '/api/user/transactions'], authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('transactions').where('user_id', '==', req.userId).limit(100).get();
    const transactions = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, transactions });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/withdrawals', '/api/user/withdrawals', '/api/wallet/withdrawals'], authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('withdrawals').where('user_id', '==', req.userId).limit(100).get();
    const withdrawals = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, withdrawals });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post(['/api/withdrawals', '/api/withdrawals/request', '/api/user/withdrawals'], authMiddleware, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const upi = (req.body.upi_id || req.body.upi || '').trim();
    const settings = await getSettingsDoc();

    if (!amount || amount < settings.min_withdrawal || amount > settings.max_withdrawal) {
      return res.status(400).json({ error: `Amount must be between ₹${settings.min_withdrawal} and ₹${settings.max_withdrawal}` });
    }
    if (!upi || !upi.includes('@')) return res.status(400).json({ error: 'Valid UPI ID required' });

    const wdRecord = await db.runTransaction(async (tx) => {
      const wRef = db.collection('wallets').doc(req.userId);
      const wSnap = await tx.get(wRef);
      const bal = wSnap.exists ? Number(wSnap.data().available_balance || 0) : 0;
      if (amount > bal) throw new Error('INSUFFICIENT_BALANCE');

      tx.set(wRef, { available_balance: bal - amount, updated_at: new Date().toISOString() }, { merge: true });

      const wdRef = db.collection('withdrawals').doc();
      const rec = {
        id: wdRef.id,
        withdrawal_code: genCode('WD'),
        user_id: req.userId,
        amount,
        upi_id: upi,
        status: 'pending',
        payment_reference: '—',
        created_at: new Date().toISOString()
      };
      tx.set(wdRef, rec);

      const txnRef = db.collection('transactions').doc();
      tx.set(txnRef, {
        id: txnRef.id,
        txn_code: genCode('TXN'),
        user_id: req.userId,
        type: 'withdrawal_debit',
        direction: 'debit',
        amount,
        description: `Withdrawal to ${upi}`,
        created_at: new Date().toISOString()
      });

      return rec;
    });

    res.status(201).json({ ok: true, withdrawal: wdRecord, ...wdRecord });
  } catch (e) {
    if (e.message === 'INSUFFICIENT_BALANCE') return res.status(400).json({ error: 'Insufficient balance' });
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   ██ REFERRALS, BLOG & LEADERBOARD ██
   ===================================================================== */
async function getReferralData(user) {
  const snap = await db.collection('referrals').where('referrer_id', '==', user.id).get();
  const history = snap.docs.map(d => {
    const r = d.data();
    return {
      name: r.referee_name || 'User',
      date: (r.created_at || '').slice(0, 10),
      status: r.status || 'signed_up',
      amount: Number(r.amount || 0),
      earned: Number(r.amount || 0)
    };
  });
  const invited = history.length;
  const active = history.filter(x => x.status === 'qualified' || x.status === 'active').length;
  const earnings = history.reduce((a, b) => a + Number(b.earned || 0), 0);
  const code = user.referral_code || user.user_code || 'TW-REF';
  const link = `https://taskwaveearn.app/join?ref=${encodeURIComponent(code)}`;
  return { code, link, invited, active, earnings, history };
}

app.get(['/api/referrals', '/api/user/referrals', '/api/referrals/me'], authMiddleware, async (req, res) => {
  try {
    const referrals = await getReferralData(req.user);
    res.json({ ok: true, referrals, ...referrals });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/referrals/history', '/api/user/referrals/history'], authMiddleware, async (req, res) => {
  try {
    const data = await getReferralData(req.user);
    res.json({ ok: true, history: data.history });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/blog/posts', '/api/posts', '/api/blog', '/api/user/posts'], async (req, res) => {
  try {
    const snap = await db.collection('blog_posts').limit(50).get();
    const posts = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, posts });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post(['/api/blog/posts', '/api/posts', '/api/blog'], authMiddleware, upload.single('image'), async (req, res) => {
  try {
    const message = (req.body.message || req.body.content || '').trim();
    const imageUrl = await uploadImage(req.file, 'blog');
    if (!message && !imageUrl) return res.status(400).json({ error: 'Message or image required' });

    const ref = db.collection('blog_posts').doc();
    const post = {
      id: ref.id,
      user_id: req.userId,
      user_name: req.user.name || 'User',
      user_code: req.user.user_code || '',
      message,
      image_url: imageUrl,
      likes: 0,
      comments: 0,
      verified: req.user.role === 'admin',
      created_at: new Date().toISOString()
    };
    await ref.set(post);
    res.status(201).json({ ok: true, post });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post(['/api/blog/posts/:id/like', '/api/posts/:id/like'], authMiddleware, async (req, res) => {
  try {
    const postRef = db.collection('blog_posts').doc(req.params.id);
    const doc = await postRef.get();
    if (!doc.exists) return res.status(404).json({ error: 'Post not found' });

    const likeRef = postRef.collection('likes').doc(req.userId);
    const likeSnap = await likeRef.get();
    const cur = Number(doc.data().likes || 0);

    let liked, likes;
    if (likeSnap.exists) {
      await likeRef.delete();
      likes = Math.max(0, cur - 1);
      liked = false;
    } else {
      await likeRef.set({ created_at: new Date().toISOString() });
      likes = cur + 1;
      liked = true;
    }
    await postRef.update({ likes });
    res.json({ ok: true, liked, likes });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get(['/api/leaderboard', '/api/users/leaderboard'], async (req, res) => {
  try {
    const [usersSnap, walletsSnap] = await Promise.all([
      db.collection('users').limit(100).get(),
      db.collection('wallets').get()
    ]);
    const wallets = {};
    walletsSnap.docs.forEach(d => { wallets[d.id] = d.data(); });

    const list = usersSnap.docs.map(d => {
      const u = d.data();
      const w = wallets[d.id] || {};
      const earned = Number(w.total_earned || 0);
      return {
        user_id: d.id,
        name: u.name || 'User',
        user_code: u.user_code || '',
        earned,
        task_earn: earned,
        ref_earn: 0,
        tasks: 0,
        referrals: 0
      };
    });

    list.sort((a, b) => b.earned - a.earned);
    const ranked = list.slice(0, 50).map((item, idx) => ({ rank: idx + 1, ...item }));
    res.json({ ok: true, alltime: ranked, monthly: ranked, weekly: ranked, users: ranked });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   ██ USER-TO-USER & ADMIN CHAT ROUTES ██
   ===================================================================== */
app.get('/api/chat/users', authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('users').limit(100).get();
    const users = snap.docs
      .filter(d => d.id !== req.userId)
      .map(d => {
        const u = d.data();
        return { id: d.id, name: u.name || 'User', user_code: u.user_code || '', role: u.role || 'user' };
      });
    res.json({ ok: true, users });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/chat/messages/:peerId', authMiddleware, async (req, res) => {
  try {
    const peerId = req.params.peerId;
    const snap = await db.collection('messages').limit(300).get();
    const messages = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .filter(m =>
        (m.from_user_id === req.userId && m.to_user_id === peerId) ||
        (m.from_user_id === peerId && m.to_user_id === req.userId)
      )
      .sort((a, b) => (a.created_at || '').localeCompare(b.created_at || ''));
    res.json({ ok: true, messages });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/chat/messages', authMiddleware, async (req, res) => {
  try {
    const to_user_id = String(req.body.to_user_id || '').trim();
    const text = String(req.body.text || '').trim();
    if (!to_user_id || !text) return res.status(400).json({ error: 'Recipient and text required' });

    const ref = db.collection('messages').doc();
    const msg = {
      id: ref.id,
      from_user_id: req.userId,
      from_name: req.user.name || 'User',
      to_user_id,
      is_admin_msg: req.user.role === 'admin',
      text,
      created_at: new Date().toISOString()
    };
    await ref.set(msg);
    res.status(201).json({ ok: true, message: msg });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   ██ ADMIN ROUTES (ADD TASK WITH VIDEO + TASK LINK, GIFT, MESSAGE) ██
   ===================================================================== */
app.get('/api/admin/users', authMiddleware, adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('users').limit(100).get();
    const users = snap.docs.map(d => ({ id: d.id, ...sanitizeUser(d.data()) }));
    res.json({ ok: true, users });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/tasks', authMiddleware, adminOnly, async (req, res) => {
  try {
    const title = String(req.body.title || '').trim();
    const description = String(req.body.description || '').trim();
    const reward = Number(req.body.reward || 0);
    const video_url = String(req.body.video_url || '').trim();
    const task_link = String(req.body.task_link || '').trim();
    const deadline = String(req.body.deadline || '2026-12-31').trim();
    const max_participants = Number(req.body.max_participants || 5000);
    const instructions = Array.isArray(req.body.instructions)
      ? req.body.instructions
      : String(req.body.instructions || '').split('\n').map(s => s.trim()).filter(Boolean);

    if (!title || !task_link) {
      return res.status(400).json({ error: 'Title and task_link are required' });
    }

    const ref = db.collection('tasks').doc();
    const task = {
      id: ref.id,
      title,
      description,
      reward,
      video_url,
      task_link,
      instructions,
      deadline,
      participants: 0,
      max_participants,
      status: 'active',
      icon: req.body.icon || 'list-checks',
      created_at: new Date().toISOString()
    };

    await ref.set(task);
    res.status(201).json({ ok: true, task });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/send-gift', authMiddleware, adminOnly, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const note = String(req.body.note || '').trim();
    const userIdParam = String(req.body.user_id || '').trim();
    const mobileParam = String(req.body.mobile || '').trim();

    if (!amount || amount <= 0) return res.status(400).json({ error: 'Valid amount required' });

    let targetDoc = null;
    if (userIdParam) {
      const d = await db.collection('users').doc(userIdParam).get();
      if (d.exists) targetDoc = d;
    } else if (mobileParam) {
      const q = await db.collection('users').where('mobile', '==', mobileParam).limit(1).get();
      if (!q.empty) targetDoc = q.docs[0];
    }

    if (!targetDoc) return res.status(404).json({ error: 'Target user not found' });

    const targetId = targetDoc.id;
    await ensureUserWallet(targetId);

    await db.runTransaction(async (tx) => {
      const wRef = db.collection('wallets').doc(targetId);
      const wSnap = await tx.get(wRef);
      const curBal = Number(wSnap.data()?.available_balance || 0);
      const curEarned = Number(wSnap.data()?.total_earned || 0);

      tx.set(wRef, {
        available_balance: curBal + amount,
        total_earned: curEarned + amount,
        updated_at: new Date().toISOString()
      }, { merge: true });

      const txnRef = db.collection('transactions').doc();
      tx.set(txnRef, {
        id: txnRef.id,
        txn_code: genCode('GIFT'),
        user_id: targetId,
        type: 'gift_reward',
        direction: 'credit',
        amount,
        description: note ? `Gift: ${note}` : 'Admin Gift Reward',
        created_at: new Date().toISOString()
      });
    });

    res.json({ ok: true, message: `Gift of ₹${amount} sent to ${targetDoc.data().name}` });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/messages', authMiddleware, adminOnly, async (req, res) => {
  try {
    const to_user_id = String(req.body.to_user_id || '').trim();
    const text = String(req.body.text || '').trim();
    if (!to_user_id || !text) return res.status(400).json({ error: 'to_user_id and text required' });

    const ref = db.collection('messages').doc();
    const msg = {
      id: ref.id,
      from_user_id: req.userId,
      from_name: 'Admin',
      to_user_id,
      is_admin_msg: true,
      text,
      created_at: new Date().toISOString()
    };
    await ref.set(msg);
    res.status(201).json({ ok: true, message: msg });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.listen(PORT, () => {
  console.log(`TaskWave full backend running on port ${PORT}`);
});
