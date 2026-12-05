require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const admin = require('firebase-admin');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'taskwave_super_secret_key_2026';
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'taskwave_admin_2026';

/* =====================================================================
   1. FIREBASE ADMIN INITIALIZATION
   ===================================================================== */
let serviceAccount = null;

if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
  try {
    serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  } catch (e) {
    console.error('Invalid FIREBASE_SERVICE_ACCOUNT_JSON:', e.message);
  }
} else if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
  try {
    const decoded = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, 'base64').toString('utf8');
    serviceAccount = JSON.parse(decoded);
  } catch (e) {
    console.error('Invalid FIREBASE_SERVICE_ACCOUNT_BASE64:', e.message);
  }
} else if (fs.existsSync(path.join(__dirname, 'serviceAccountKey.json'))) {
  serviceAccount = require('./serviceAccountKey.json');
}

if (!admin.apps.length) {
  if (serviceAccount) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
      storageBucket: process.env.FIREBASE_STORAGE_BUCKET || undefined
    });
  } else {
    admin.initializeApp({
      credential: admin.credential.applicationDefault(),
      storageBucket: process.env.FIREBASE_STORAGE_BUCKET || undefined
    });
  }
}

const db = admin.firestore();

/* =====================================================================
   2. UPLOADS SETUP (GALLERY SCREENSHOTS & BLOG IMAGES)
   ===================================================================== */
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname || '.png').toLowerCase() || '.png';
    const safeExt = ['.png', '.jpg', '.jpeg', '.webp', '.gif'].includes(ext) ? ext : '.png';
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${safeExt}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith('image/')) return cb(null, true);
    cb(new Error('Only image files are allowed'));
  }
});

/* =====================================================================
   3. MIDDLEWARE & CORS
   ===================================================================== */
app.use(cors({
  origin: (origin, callback) => callback(null, true),
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));

function getBaseUrl(req) {
  if (process.env.PUBLIC_BASE_URL) {
    return process.env.PUBLIC_BASE_URL.replace(/\/+$/, '');
  }
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.headers['x-forwarded-host'] || req.get('host');
  return `${proto}://${host}`;
}

function genCode(prefix = 'TW') {
  return `${prefix}-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
}

function sanitizeUser(u = {}) {
  const { password_hash, password, ...safe } = u;
  return safe;
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    return res.status(401).json({ error: 'Authentication token required' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminOnly(req, res, next) {
  const key = req.headers['x-admin-key'] || req.headers['X-Admin-Key'] || req.body?.admin_secret || '';
  if (key && String(key).trim() === ADMIN_SECRET) {
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized: invalid secret key' });
}

/* =====================================================================
   4. HELPER FUNCTIONS FOR WALLET, SETTINGS & REFERRALS
   ===================================================================== */
const DEFAULT_SETTINGS = {
  min_withdrawal: 100,
  max_withdrawal: 10000,
  referral_type: 'percent',
  referral_value: 10,
  telegram_url: 'https://t.me/taskwaveearn'
};

async function getSettings() {
  const doc = await db.collection('settings').doc('global').get();
  if (!doc.exists) return { ...DEFAULT_SETTINGS };
  return { ...DEFAULT_SETTINGS, ...doc.data() };
}

async function ensureUserWallet(userId) {
  const ref = db.collection('wallets').doc(userId);
  const snap = await ref.get();
  if (!snap.exists) {
    const initial = {
      user_id: userId,
      available_balance: 0,
      total_earned: 0,
      pending_rewards: 0,
      total_withdrawn: 0,
      updated_at: new Date().toISOString()
    };
    await ref.set(initial);
    return initial;
  }
  return snap.data();
}

async function creditReferralCommission(referredUserId, rewardAmount, sourceTaskTitle) {
  if (!rewardAmount || rewardAmount <= 0) return;
  const userSnap = await db.collection('users').doc(referredUserId).get();
  if (!userSnap.exists) return;
  const userData = userSnap.data();
  const referredByCode = (userData.referred_by || '').trim();
  if (!referredByCode) return;

  const refQuery = await db.collection('users').where('referral_code', '==', referredByCode).limit(1).get();
  if (refQuery.empty) return;
  const referrerDoc = refQuery.docs[0];
  const referrerId = referrerDoc.id;
  if (referrerId === referredUserId) return;

  const settings = await getSettings();
  const commission = settings.referral_type === 'fixed'
    ? Number(settings.referral_value || 0)
    : Math.round((rewardAmount * Number(settings.referral_value || 10)) / 100);

  if (commission <= 0) return;

  await ensureUserWallet(referrerId);
  await db.runTransaction(async (tx) => {
    const wRef = db.collection('wallets').doc(referrerId);
    const wSnap = await tx.get(wRef);
    const curBal = Number(wSnap.data()?.available_balance || 0);
    const curEarned = Number(wSnap.data()?.total_earned || 0);

    tx.set(wRef, {
      available_balance: curBal + commission,
      total_earned: curEarned + commission,
      updated_at: new Date().toISOString()
    }, { merge: true });

    const txnRef = db.collection('transactions').doc();
    tx.set(txnRef, {
      id: txnRef.id,
      txn_code: genCode('REF'),
      user_id: referrerId,
      type: 'referral_commission',
      direction: 'credit',
      amount: commission,
      description: `Referral bonus (${userData.name || 'User'}) - ${sourceTaskTitle || 'Task'}`,
      created_at: new Date().toISOString()
    });
  });
}

/* =====================================================================
   5. HEALTH & PUBLIC SETTINGS
   ===================================================================== */
app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
});

app.get('/api/settings/public', async (req, res) => {
  try {
    const settings = await getSettings();
    res.json({ ok: true, settings });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   6. AUTHENTICATION (REGISTER, LOGIN, ME, LOGOUT)
   ===================================================================== */
app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const mobile = String(req.body.mobile || req.body.phone || '').trim();
    const password = String(req.body.password || '');
    const referralCodeInput = String(req.body.referralCode || req.body.referral_code || '').trim().toUpperCase();

    if (!name || !mobile || !password) {
      return res.status(400).json({ error: 'Name, mobile, and password are required' });
    }
    if (password.length < 4) {
      return res.status(400).json({ error: 'Password must be at least 4 characters' });
    }

    const existing = await db.collection('users').where('mobile', '==', mobile).limit(1).get();
    if (!existing.empty) {
      return res.status(409).json({ error: 'Mobile number already registered' });
    }

    const userRef = db.collection('users').doc();
    const userCode = genCode('USR');
    const ownReferralCode = `TW${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
    const password_hash = await bcrypt.hash(password, 10);
    const now = new Date().toISOString();

    const userDoc = {
      id: userRef.id,
      user_code: userCode,
      name,
      mobile,
      password_hash,
      referral_code: ownReferralCode,
      referred_by: referralCodeInput || '',
      status: 'active',
      created_at: now
    };

    await userRef.set(userDoc);
    const wallet = await ensureUserWallet(userRef.id);

    if (referralCodeInput) {
      const refOwnerQ = await db.collection('users').where('referral_code', '==', referralCodeInput).limit(1).get();
      if (!refOwnerQ.empty) {
        const refOwnerId = refOwnerQ.docs[0].id;
        await db.collection('referrals').add({
          referrer_id: refOwnerId,
          referred_user_id: userRef.id,
          referred_name: name,
          referred_mobile: mobile,
          code_used: referralCodeInput,
          status: 'active',
          created_at: now
        });
      }
    }

    const token = jwt.sign({ id: userRef.id, mobile, name }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({
      ok: true,
      token,
      user: sanitizeUser(userDoc),
      wallet
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const mobile = String(req.body.mobile || req.body.phone || req.body.email || '').trim();
    const password = String(req.body.password || '');

    if (!mobile || !password) {
      return res.status(400).json({ error: 'Mobile and password are required' });
    }

    let snap = await db.collection('users').where('mobile', '==', mobile).limit(1).get();
    if (snap.empty) {
      snap = await db.collection('users').where('email', '==', mobile).limit(1).get();
    }
    if (snap.empty) {
      return res.status(401).json({ error: 'Invalid mobile or password' });
    }

    const doc = snap.docs[0];
    const user = { id: doc.id, ...doc.data() };

    if (user.status === 'blocked') {
      return res.status(403).json({ error: 'Account is blocked' });
    }

    const valid = await bcrypt.compare(password, user.password_hash || '');
    if (!valid) {
      return res.status(401).json({ error: 'Invalid mobile or password' });
    }

    const wallet = await ensureUserWallet(user.id);
    const token = jwt.sign({ id: user.id, mobile: user.mobile, name: user.name }, JWT_SECRET, { expiresIn: '30d' });

    res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
      wallet
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const doc = await db.collection('users').doc(req.user.id).get();
    if (!doc.exists) return res.status(404).json({ error: 'User not found' });
    const user = { id: doc.id, ...doc.data() };
    const wallet = await ensureUserWallet(user.id);
    res.json({ ok: true, user: sanitizeUser(user), wallet });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  res.json({ ok: true, message: 'Logged out' });
});

/* =====================================================================
   7. TASKS & SCREENSHOT PROOF SUBMISSIONS
   ===================================================================== */
app.get('/api/tasks', async (req, res) => {
  try {
    const snap = await db.collection('tasks').get();
    const tasks = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .filter(t => (t.status || 'active') === 'active')
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, tasks });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/tasks/:id', async (req, res) => {
  try {
    const doc = await db.collection('tasks').doc(req.params.id).get();
    if (!doc.exists) return res.status(404).json({ error: 'Task not found' });
    res.json({ ok: true, task: { id: doc.id, ...doc.data() } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/tasks/:id/submit', authMiddleware, upload.single('screenshot'), async (req, res) => {
  try {
    const taskId = req.params.id;
    const taskDoc = await db.collection('tasks').doc(taskId).get();
    if (!taskDoc.exists) return res.status(404).json({ error: 'Task not found' });
    const task = taskDoc.data();

    const userDoc = await db.collection('users').doc(req.user.id).get();
    const userData = userDoc.exists ? userDoc.data() : {};

    const proofText = String(req.body.proof_text || '').trim();
    const screenshotUrl = req.file
      ? `${getBaseUrl(req)}/uploads/${req.file.filename}`
      : String(req.body.screenshot_url || '').trim();

    if (!screenshotUrl && !proofText) {
      return res.status(400).json({ error: 'Please select a screenshot or enter proof note' });
    }

    const subRef = db.collection('submissions').doc();
    const submission = {
      id: subRef.id,
      task_id: taskId,
      task_title: task.title || 'Task',
      reward: Number(task.reward || 0),
      user_id: req.user.id,
      user_name: userData.name || req.user.name || 'User',
      user_mobile: userData.mobile || '',
      proof_text: proofText,
      screenshot_url: screenshotUrl,
      status: 'pending_verification',
      created_at: new Date().toISOString()
    };

    await subRef.set(submission);

    await db.collection('tasks').doc(taskId).set({
      participants: admin.firestore.FieldValue.increment(1)
    }, { merge: true });

    res.status(201).json({ ok: true, submission });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   8. WALLET, TRANSACTIONS & WITHDRAWALS
   ===================================================================== */
app.get('/api/wallet', authMiddleware, async (req, res) => {
  try {
    const wallet = await ensureUserWallet(req.user.id);
    res.json({ ok: true, wallet });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/transactions', authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('transactions').where('user_id', '==', req.user.id).limit(100).get();
    const transactions = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, transactions });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/withdrawals', authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('withdrawals').where('user_id', '==', req.user.id).limit(100).get();
    const withdrawals = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, withdrawals });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/withdrawals', authMiddleware, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const upiId = String(req.body.upi_id || req.body.upi || '').trim();
    const settings = await getSettings();
    const minWd = Number(settings.min_withdrawal || 100);
    const maxWd = Number(settings.max_withdrawal || 10000);

    if (!amount || amount < minWd || amount > maxWd) {
      return res.status(400).json({ error: `Amount must be between ₹${minWd} and ₹${maxWd}` });
    }
    if (!upiId || !upiId.includes('@')) {
      return res.status(400).json({ error: 'Valid UPI ID is required' });
    }

    await ensureUserWallet(req.user.id);
    const userSnap = await db.collection('users').doc(req.user.id).get();
    const userData = userSnap.exists ? userSnap.data() : {};

    let createdWd = null;
    await db.runTransaction(async (tx) => {
      const wRef = db.collection('wallets').doc(req.user.id);
      const wSnap = await tx.get(wRef);
      const curBal = Number(wSnap.data()?.available_balance || 0);
      const curWithdrawn = Number(wSnap.data()?.total_withdrawn || 0);

      if (curBal < amount) {
        throw new Error('Insufficient wallet balance');
      }

      tx.set(wRef, {
        available_balance: curBal - amount,
        total_withdrawn: curWithdrawn + amount,
        updated_at: new Date().toISOString()
      }, { merge: true });

      const wdRef = db.collection('withdrawals').doc();
      const now = new Date().toISOString();
      createdWd = {
        id: wdRef.id,
        withdrawal_code: genCode('WD'),
        user_id: req.user.id,
        user_name: userData.name || req.user.name || 'User',
        user_mobile: userData.mobile || '',
        amount,
        upi_id: upiId,
        status: 'pending',
        created_at: now
      };
      tx.set(wdRef, createdWd);

      const txnRef = db.collection('transactions').doc();
      tx.set(txnRef, {
        id: txnRef.id,
        txn_code: genCode('TXN'),
        user_id: req.user.id,
        type: 'withdrawal',
        direction: 'debit',
        amount,
        description: `Withdrawal to ${upiId}`,
        created_at: now
      });
    });

    res.status(201).json({ ok: true, withdrawal: createdWd });
  } catch (e) {
    res.status(400).json({ error: e.message || 'Withdrawal failed' });
  }
});

/* =====================================================================
   9. REFERRALS, BLOG & LEADERBOARD
   ===================================================================== */
app.get('/api/referrals', authMiddleware, async (req, res) => {
  try {
    const userSnap = await db.collection('users').doc(req.user.id).get();
    const userData = userSnap.exists ? userSnap.data() : {};
    const code = userData.referral_code || '';

    const refSnap = await db.collection('referrals').where('referrer_id', '==', req.user.id).limit(100).get();
    const history = refSnap.docs.map(d => ({ id: d.id, ...d.data() }));

    const txnSnap = await db.collection('transactions')
      .where('user_id', '==', req.user.id)
      .where('type', '==', 'referral_commission')
      .limit(100)
      .get();

    const earnings = txnSnap.docs.reduce((sum, d) => sum + Number(d.data().amount || 0), 0);

    res.json({
      ok: true,
      referrals: {
        code,
        link: `${getBaseUrl(req)}/?ref=${encodeURIComponent(code)}`,
        invited: history.length,
        active: history.filter(h => h.status === 'active').length,
        earnings,
        history
      }
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/blog/posts', async (req, res) => {
  try {
    const snap = await db.collection('blog_posts').limit(100).get();
    const posts = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, posts });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/blog/posts', authMiddleware, upload.single('image'), async (req, res) => {
  try {
    const message = String(req.body.message || req.body.content || '').trim();
    const imageUrl = req.file
      ? `${getBaseUrl(req)}/uploads/${req.file.filename}`
      : String(req.body.image_url || '').trim() || null;

    if (!message && !imageUrl) {
      return res.status(400).json({ error: 'Message or image is required' });
    }

    const userSnap = await db.collection('users').doc(req.user.id).get();
    const userData = userSnap.exists ? userSnap.data() : {};

    const postRef = db.collection('blog_posts').doc();
    const post = {
      id: postRef.id,
      user_id: req.user.id,
      user_name: userData.name || req.user.name || 'User',
      user_code: userData.user_code || '',
      message,
      image_url: imageUrl,
      likes: 0,
      liked_by: [],
      created_at: new Date().toISOString()
    };

    await postRef.set(post);
    res.status(201).json({ ok: true, post });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/blog/posts/:id/like', authMiddleware, async (req, res) => {
  try {
    const postRef = db.collection('blog_posts').doc(req.params.id);
    const snap = await postRef.get();
    if (!snap.exists) return res.status(404).json({ error: 'Post not found' });

    const data = snap.data();
    const likedBy = Array.isArray(data.liked_by) ? [...data.liked_by] : [];
    const idx = likedBy.indexOf(req.user.id);
    let liked = false;

    if (idx >= 0) {
      likedBy.splice(idx, 1);
      liked = false;
    } else {
      likedBy.push(req.user.id);
      liked = true;
    }

    const likes = likedBy.length;
    await postRef.update({ liked_by: likedBy, likes });
    res.json({ ok: true, liked, likes });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/leaderboard', async (req, res) => {
  try {
    const [usersSnap, walletsSnap] = await Promise.all([
      db.collection('users').limit(100).get(),
      db.collection('wallets').limit(100).get()
    ]);

    const walletMap = {};
    walletsSnap.docs.forEach(d => {
      const w = d.data();
      walletMap[w.user_id || d.id] = Number(w.total_earned || 0);
    });

    const board = usersSnap.docs
      .map(d => {
        const u = d.data();
        return {
          user_id: d.id,
          name: u.name || 'User',
          user_code: u.user_code || '',
          earned: walletMap[d.id] || 0
        };
      })
      .sort((a, b) => b.earned - a.earned)
      .slice(0, 50)
      .map((item, idx) => ({ rank: idx + 1, ...item }));

    res.json({ ok: true, alltime: board });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   10. USER-TO-USER CHAT & ADMIN MESSAGES
   ===================================================================== */
app.get('/api/chat/users', authMiddleware, async (req, res) => {
  try {
    const snap = await db.collection('users').limit(100).get();
    const users = snap.docs
      .filter(d => d.id !== req.user.id)
      .map(d => {
        const u = d.data();
        return {
          id: d.id,
          name: u.name || 'User',
          user_code: u.user_code || '',
          status: u.status || 'active'
        };
      });
    res.json({ ok: true, users });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/chat/messages/:peerId', authMiddleware, async (req, res) => {
  try {
    const peerId = req.params.peerId;
    const myId = req.user.id;
    const snap = await db.collection('messages').limit(300).get();

    const messages = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .filter(m =>
        (m.from_user_id === myId && m.to_user_id === peerId) ||
        (m.from_user_id === peerId && m.to_user_id === myId) ||
        (peerId === 'admin' && m.to_user_id === myId && m.is_admin_msg)
      )
      .sort((a, b) => (a.created_at || '').localeCompare(b.created_at || ''));

    res.json({ ok: true, messages });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/chat/messages', authMiddleware, async (req, res) => {
  try {
    const toUserId = String(req.body.to_user_id || '').trim();
    const text = String(req.body.text || '').trim();
    if (!toUserId || !text) {
      return res.status(400).json({ error: 'to_user_id and text are required' });
    }

    const userSnap = await db.collection('users').doc(req.user.id).get();
    const userData = userSnap.exists ? userSnap.data() : {};

    const msgRef = db.collection('messages').doc();
    const message = {
      id: msgRef.id,
      from_user_id: req.user.id,
      from_name: userData.name || req.user.name || 'User',
      to_user_id: toUserId,
      is_admin_msg: false,
      text,
      created_at: new Date().toISOString()
    };

    await msgRef.set(message);
    res.status(201).json({ ok: true, message });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   11. ADMIN PANEL ROUTES (SECRET KEY x-admin-key ONLY)
   ===================================================================== */
app.get('/api/admin/users', adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('users').limit(200).get();
    const users = snap.docs.map(d => ({ id: d.id, ...sanitizeUser(d.data()) }));
    res.json({ ok: true, users });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/admin/submissions', adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('submissions').limit(200).get();
    const submissions = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, submissions });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/submissions/:id/review', adminOnly, async (req, res) => {
  try {
    const status = String(req.body.status || '').trim();
    if (!['approved', 'rejected'].includes(status)) {
      return res.status(400).json({ error: 'Invalid status (must be approved or rejected)' });
    }

    const subRef = db.collection('submissions').doc(req.params.id);
    const subSnap = await subRef.get();
    if (!subSnap.exists) return res.status(404).json({ error: 'Submission not found' });

    const sub = subSnap.data();
    if (sub.status === 'approved') {
      return res.status(400).json({ error: 'Submission already approved' });
    }

    await subRef.update({ status, reviewed_at: new Date().toISOString() });

    if (status === 'approved') {
      const reward = Number(sub.reward || 0);
      if (reward > 0 && sub.user_id) {
        await ensureUserWallet(sub.user_id);
        await db.runTransaction(async (tx) => {
          const wRef = db.collection('wallets').doc(sub.user_id);
          const wSnap = await tx.get(wRef);
          const curBal = Number(wSnap.data()?.available_balance || 0);
          const curEarned = Number(wSnap.data()?.total_earned || 0);

          tx.set(wRef, {
            available_balance: curBal + reward,
            total_earned: curEarned + reward,
            updated_at: new Date().toISOString()
          }, { merge: true });

          const txnRef = db.collection('transactions').doc();
          tx.set(txnRef, {
            id: txnRef.id,
            txn_code: genCode('TSK'),
            user_id: sub.user_id,
            type: 'task_reward',
            direction: 'credit',
            amount: reward,
            description: `Task Reward: ${sub.task_title || 'Task'}`,
            created_at: new Date().toISOString()
          });
        });

        await creditReferralCommission(sub.user_id, reward, sub.task_title || 'Task');
      }
    }

    res.json({ ok: true, status });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/tasks', adminOnly, async (req, res) => {
  try {
    const title = String(req.body.title || '').trim();
    const description = String(req.body.description || '').trim();
    const reward = Number(req.body.reward || 0);
    const video_url = String(req.body.video_url || '').trim();
    const task_link = String(req.body.task_link || '').trim();
    const deadline = String(req.body.deadline || '2026-12-31').trim();
    const max_participants = Number(req.body.max_participants || 5000);
    const instructions = Array.isArray(req.body.instructions)
      ? req.body.instructions.map(s => String(s).trim()).filter(Boolean)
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

app.post('/api/admin/send-gift', adminOnly, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const note = String(req.body.note || '').trim();
    const userIdParam = String(req.body.user_id || '').trim();
    const mobileParam = String(req.body.mobile || '').trim();

    if (!amount || amount <= 0) {
      return res.status(400).json({ error: 'Valid positive amount is required' });
    }

    let targetDoc = null;
    if (userIdParam) {
      const d = await db.collection('users').doc(userIdParam).get();
      if (d.exists) targetDoc = d;
    } else if (mobileParam) {
      const q = await db.collection('users').where('mobile', '==', mobileParam).limit(1).get();
      if (!q.empty) targetDoc = q.docs[0];
    }

    if (!targetDoc) {
      return res.status(404).json({ error: 'Target user not found' });
    }

    const targetId = targetDoc.id;
    const targetName = targetDoc.data().name || 'User';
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

    res.json({ ok: true, message: `Gift of ₹${amount} sent to ${targetName}` });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/admin/messages/all', adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('messages').limit(200).get();
    const messages = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (a.created_at || '').localeCompare(b.created_at || ''));
    res.json({ ok: true, messages });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/messages', adminOnly, async (req, res) => {
  try {
    const toUserId = String(req.body.to_user_id || '').trim();
    const text = String(req.body.text || '').trim();
    if (!toUserId || !text) {
      return res.status(400).json({ error: 'to_user_id and text are required' });
    }

    const msgRef = db.collection('messages').doc();
    const message = {
      id: msgRef.id,
      from_user_id: 'admin',
      from_name: 'Admin',
      to_user_id: toUserId,
      is_admin_msg: true,
      text,
      created_at: new Date().toISOString()
    };

    await msgRef.set(message);
    res.status(201).json({ ok: true, message });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/admin/withdrawals', adminOnly, async (req, res) => {
  try {
    const snap = await db.collection('withdrawals').limit(200).get();
    const withdrawals = snap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json({ ok: true, withdrawals });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/withdrawals/:id/review', adminOnly, async (req, res) => {
  try {
    const status = String(req.body.status || '').trim();
    if (!['approved', 'rejected', 'paid'].includes(status)) {
      return res.status(400).json({ error: 'Invalid withdrawal status' });
    }

    const wdRef = db.collection('withdrawals').doc(req.params.id);
    const wdSnap = await wdRef.get();
    if (!wdSnap.exists) return res.status(404).json({ error: 'Withdrawal not found' });

    const wd = wdSnap.data();
    await wdRef.update({ status, reviewed_at: new Date().toISOString() });

    if (status === 'rejected' && wd.status !== 'rejected' && wd.user_id) {
      await ensureUserWallet(wd.user_id);
      const amount = Number(wd.amount || 0);
      await db.runTransaction(async (tx) => {
        const wRef = db.collection('wallets').doc(wd.user_id);
        const wSnap = await tx.get(wRef);
        const curBal = Number(wSnap.data()?.available_balance || 0);
        const curWithdrawn = Number(wSnap.data()?.total_withdrawn || 0);
        tx.set(wRef, {
          available_balance: curBal + amount,
          total_withdrawn: Math.max(0, curWithdrawn - amount),
          updated_at: new Date().toISOString()
        }, { merge: true });
      });
    }

    res.json({ ok: true, status });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* =====================================================================
   12. ERROR HANDLER & SERVER START
   ===================================================================== */
app.use((err, req, res, next) => {
  if (err && err.message === 'Only image files are allowed') {
    return res.status(400).json({ error: err.message });
  }
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'File size exceeds 5MB limit' });
  }
  console.error('Server error:', err);
  res.status(500).json({ error: err?.message || 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`TaskWave server running on port ${PORT}`);
});
