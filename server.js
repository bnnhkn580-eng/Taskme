const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const admin = require('firebase-admin');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// ============================================================================
// FIREBASE FIRESTORE INIT
// ============================================================================
function initFirestore() {
  if (admin.apps.length) return admin.firestore();

  let serviceAccount = null;
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  } else {
    try {
      serviceAccount = require('./serviceAccountKey.json');
    } catch (_) {}
  }

  if (serviceAccount) {
    if (serviceAccount.private_key && !serviceAccount.privateKey) {
      serviceAccount.privateKey = serviceAccount.private_key;
    }
    admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
  } else {
    admin.initializeApp({ credential: admin.credential.applicationDefault() });
  }

  return admin.firestore();
}

const db = initFirestore();
const PORT = Number(process.env.PORT || 8000);
const ADMIN_API_KEY = String(process.env.ADMIN_API_KEY || 'GW_ADMIN_9090').trim();

const hashPass = (raw) => crypto.createHash('sha256').update(String(raw || '')).digest('hex');
const docsToArray = (snap) => snap.docs.map((d) => ({ id: d.id, ...d.data() }));

function requireAdmin(req, res, next) {
  const key = String(req.headers['x-admin-key'] || req.query.adminKey || req.body?.adminKey || '').trim();
  if (!key || key !== ADMIN_API_KEY) {
    return res.status(401).json({ success: false, message: 'Unauthorized: Invalid Admin Key' });
  }
  next();
}

function safeUser(id, u = {}) {
  return {
    id,
    name: u.name || 'Member',
    mobile: u.mobile || '',
    email: u.email || '',
    userCode: u.userCode || `GW-${id}`,
    status: u.status || 'active',
    role: u.role || 'user',
    wallet: {
      available: Number(u.wallet?.available || 0),
      totalEarned: Number(u.wallet?.totalEarned || 0),
      pending: Number(u.wallet?.pending || 0),
      withdrawn: Number(u.wallet?.withdrawn || 0)
    },
    referrals: {
      code: u.referralCode || u.userCode || `GW${id}`,
      invitedBy: u.invitedBy || null,
      invited: Number(u.referralStats?.invited || 0),
      active: Number(u.referralStats?.active || 0),
      earnings: Number(u.referralStats?.earnings || 0)
    }
  };
}

async function getPlatformSettings() {
  const ref = db.collection('settings').doc('global');
  const snap = await ref.get();
  const defaults = {
    brandName: 'GrowthWave Capital',
    minWithdrawal: 100,
    maxWithdrawal: 10000,
    referralType: 'fixed',
    referralValue: 10,
    telegramUrl: 'https://t.me/growthwavecapital'
  };
  if (!snap.exists) {
    await ref.set(defaults);
    return defaults;
  }
  return { ...defaults, ...snap.data() };
}

async function seedInitialData() {
  const tasksSnap = await db.collection('tasks').limit(1).get();
  if (tasksSnap.empty) {
    const initialTasks = [
      {
        id: 't1',
        title: 'Follow Official Telegram Channel',
        description: 'Join the official channel to get task alerts and updates.',
        instructions: ['Open the task link', 'Join the channel', 'Take a screenshot of joined view', 'Upload proof'],
        link: 'https://t.me/growthwavecapital',
        reward: 25,
        deadline: '2026-12-31',
        participants: 120,
        maxParticipants: 5000,
        status: 'active',
        icon: 'send'
      },
      {
        id: 't2',
        title: 'Share Referral Link on WhatsApp',
        description: 'Share your invite link with friends and upload a screenshot.',
        instructions: ['Copy your referral link', 'Share on WhatsApp', 'Capture screenshot', 'Submit proof'],
        link: 'https://whatsapp.com',
        reward: 30,
        deadline: '2026-12-31',
        participants: 85,
        maxParticipants: 3000,
        status: 'active',
        icon: 'share-2'
      }
    ];
    const batch = db.batch();
    initialTasks.forEach((t) => batch.set(db.collection('tasks').doc(t.id), t));
    await batch.commit();
  }
}

// ============================================================================
// HEALTH & SETTINGS
// ============================================================================
app.get('/', (req, res) => {
  res.json({ success: true, service: 'GrowthWave App API', status: 'online' });
});

app.get('/api/health', (req, res) => {
  res.json({ success: true, ok: true, ts: Date.now() });
});

app.get('/api/settings', async (req, res) => {
  try {
    const settings = await getPlatformSettings();
    res.json({ success: true, settings });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// AUTH (REGISTER / LOGIN)
// ============================================================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, mobile, email = '', password, referralCode = '' } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanMobile = String(mobile || '').trim();
    if (!cleanName || !/^\d{10}$/.test(cleanMobile) || String(password || '').length < 6) {
      return res.status(400).json({ success: false, message: 'Name, valid 10-digit mobile, and 6+ char password required' });
    }

    const dup = await db.collection('users').where('mobile', '==', cleanMobile).limit(1).get();
    if (!dup.empty) {
      return res.status(400).json({ success: false, message: 'Mobile number already registered' });
    }

    let inviterDoc = null;
    const cleanRef = String(referralCode || '').trim().toUpperCase();
    if (cleanRef) {
      const refSnap = await db.collection('users').where('referralCode', '==', cleanRef).limit(1).get();
      if (!refSnap.empty) inviterDoc = refSnap.docs[0];
    }

    const id = 'U-' + Date.now().toString().slice(-6);
    const code = 'GW' + id.replace('U-', '');
    const userObj = {
      id,
      name: cleanName,
      mobile: cleanMobile,
      email: String(email || '').trim(),
      passwordHash: hashPass(password),
      userCode: code,
      referralCode: code,
      invitedBy: inviterDoc ? inviterDoc.id : null,
      status: 'active',
      role: 'user',
      wallet: { available: 0, totalEarned: 0, pending: 0, withdrawn: 0 },
      referralStats: { invited: 0, active: 0, earnings: 0 },
      createdAt: new Date().toISOString()
    };

    await db.collection('users').doc(id).set(userObj);

    if (inviterDoc) {
      const invData = inviterDoc.data();
      await inviterDoc.ref.update({
        'referralStats.invited': Number(invData.referralStats?.invited || 0) + 1
      });
      await db.collection('referral_history').add({
        inviterId: inviterDoc.id,
        inviteeId: id,
        name: cleanName,
        date: new Date().toISOString().slice(0, 10),
        status: 'signed_up',
        earned: 0
      });
    }

    res.json({ success: true, user: safeUser(id, userObj) });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { mobile, password } = req.body || {};
    const snap = await db.collection('users').where('mobile', '==', String(mobile || '').trim()).limit(1).get();
    if (snap.empty) return res.status(404).json({ success: false, message: 'Account not found' });

    const doc = snap.docs[0];
    const u = doc.data();
    if (u.status === 'blocked') return res.status(403).json({ success: false, message: 'Account is blocked' });
    if (u.passwordHash !== hashPass(password)) return res.status(401).json({ success: false, message: 'Incorrect password' });

    res.json({ success: true, user: safeUser(doc.id, u) });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// DASHBOARD / HOME SYNC
// ============================================================================
app.get('/api/dashboard/:userId', async (req, res) => {
  try {
    const userId = String(req.params.userId);
    const uSnap = await db.collection('users').doc(userId).get();
    if (!uSnap.exists) return res.status(404).json({ success: false, message: 'User not found' });

    const [tasksSnap, subsSnap, txSnap, wdSnap, refHistSnap, settings] = await Promise.all([
      db.collection('tasks').where('status', '==', 'active').get(),
      db.collection('submissions').where('userId', '==', userId).get(),
      db.collection('transactions').where('userId', '==', userId).get(),
      db.collection('withdrawals').where('userId', '==', userId).get(),
      db.collection('referral_history').where('inviterId', '==', userId).get(),
      getPlatformSettings()
    ]);

    const transactions = docsToArray(txSnap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    const withdrawals = docsToArray(wdSnap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    const referralHistory = docsToArray(refHistSnap);

    res.json({
      success: true,
      user: safeUser(userId, uSnap.data()),
      tasks: docsToArray(tasksSnap),
      submissions: docsToArray(subsSnap),
      transactions,
      withdrawals,
      referralHistory,
      settings
    });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// TASKS & PROOF SUBMISSIONS
// ============================================================================
app.get('/api/tasks', async (req, res) => {
  try {
    await seedInitialData();
    const snap = await db.collection('tasks').get();
    res.json({ success: true, tasks: docsToArray(snap) });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/tasks/submit', async (req, res) => {
  try {
    const { userId, taskId, proofImage, proofText = '' } = req.body || {};
    if (!userId || !taskId || !proofImage) {
      return res.status(400).json({ success: false, message: 'userId, taskId, and proof screenshot are required' });
    }

    const [uSnap, tSnap] = await Promise.all([
      db.collection('users').doc(String(userId)).get(),
      db.collection('tasks').doc(String(taskId)).get()
    ]);
    if (!uSnap.exists) return res.status(404).json({ success: false, message: 'User not found' });
    if (!tSnap.exists) return res.status(404).json({ success: false, message: 'Task not found' });

    const existing = await db.collection('submissions')
      .where('userId', '==', String(userId))
      .where('taskId', '==', String(taskId))
      .limit(1)
      .get();
    if (!existing.empty) {
      return res.status(400).json({ success: false, message: 'You have already submitted proof for this task' });
    }

    const task = tSnap.data();
    const u = uSnap.data();
    const subId = 'S-' + Date.now().toString().slice(-6);
    const nowIso = new Date().toISOString();

    const subObj = {
      id: subId,
      userId: String(userId),
      userName: u.name || 'User',
      taskId: String(taskId),
      taskTitle: task.title,
      reward: Number(task.reward || 0),
      proofImage,
      proofText: String(proofText || '').trim(),
      status: 'pending_verification',
      date: nowIso.slice(0, 10),
      createdAt: nowIso
    };

    await db.collection('submissions').doc(subId).set(subObj);
    await db.collection('users').doc(String(userId)).update({
      'wallet.pending': Number(u.wallet?.pending || 0) + Number(task.reward || 0),
      'tasks.participants': Number(task.participants || 0) + 1
    }).catch(() => {});

    res.json({ success: true, submission: subObj, message: 'Proof submitted for verification' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// WALLET & WITHDRAWALS
// ============================================================================
app.post('/api/withdraw/request', async (req, res) => {
  try {
    const { userId, amount, upi } = req.body || {};
    const amt = Number(amount || 0);
    const cleanUpi = String(upi || '').trim();
    const settings = await getPlatformSettings();

    if (!userId || !amt || amt < Number(settings.minWithdrawal)) {
      return res.status(400).json({ success: false, message: `Minimum withdrawal is ₹${settings.minWithdrawal}` });
    }
    if (amt > Number(settings.maxWithdrawal)) {
      return res.status(400).json({ success: false, message: `Maximum withdrawal is ₹${settings.maxWithdrawal}` });
    }
    if (!cleanUpi.includes('@')) {
      return res.status(400).json({ success: false, message: 'Enter a valid UPI ID' });
    }

    const wdId = 'WD-' + Math.random().toString(36).slice(2, 8).toUpperCase();
    const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 16);

    await db.runTransaction(async (t) => {
      const uRef = db.collection('users').doc(String(userId));
      const uSnap = await t.get(uRef);
      if (!uSnap.exists) throw new Error('User not found');

      const w = uSnap.data().wallet || {};
      const avail = Number(w.available || 0);
      if (avail < amt) throw new Error('Insufficient available balance');

      t.update(uRef, {
        'wallet.available': avail - amt,
        'wallet.withdrawn': Number(w.withdrawn || 0) + amt
      });

      t.set(db.collection('withdrawals').doc(wdId), {
        id: wdId,
        userId: String(userId),
        amount: amt,
        upi: cleanUpi.replace(/(.{4}).*(@.*)/, '$1****$2'),
        rawUpi: cleanUpi,
        date: nowStr.slice(0, 10),
        status: 'pending',
        ref: '—',
        createdAt: new Date().toISOString()
      });

      const txId = 'TXN-' + Math.random().toString(36).slice(2, 10).toUpperCase();
      t.set(db.collection('transactions').doc(txId), {
        id: txId,
        userId: String(userId),
        type: 'withdrawal_debit',
        label: `Withdrawal Request — ${wdId}`,
        amount: amt,
        direction: 'debit',
        date: nowStr,
        createdAt: new Date().toISOString()
      });
    });

    res.json({ success: true, wdId, message: 'Withdrawal request submitted' });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

// ============================================================================
// COMMUNITY BLOG & LEADERBOARD
// ============================================================================
app.get('/api/blog/posts', async (req, res) => {
  try {
    const snap = await db.collection('blog_posts').get();
    const posts = docsToArray(snap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    res.json({ success: true, posts });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/blog/posts', async (req, res) => {
  try {
    const { userId, userName, userCode, message = '', image = null } = req.body || {};
    if (!String(message || '').trim() && !image) {
      return res.status(400).json({ success: false, message: 'Message or image is required' });
    }
    const id = 'b' + Date.now();
    const post = {
      id,
      userId: String(userId || ''),
      userName: String(userName || 'Member').trim(),
      userCode: String(userCode || '').trim(),
      message: String(message || '(Shared a photo)').trim(),
      image: image || null,
      date: 'Just now',
      likes: 0,
      comments: 0,
      verified: false,
      createdAt: new Date().toISOString()
    };
    await db.collection('blog_posts').doc(id).set(post);
    res.json({ success: true, post });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/blog/posts/:id/like', async (req, res) => {
  try {
    const ref = db.collection('blog_posts').doc(String(req.params.id));
    const snap = await ref.get();
    if (!snap.exists) return res.status(404).json({ success: false, message: 'Post not found' });
    const nextLikes = Math.max(0, Number(snap.data().likes || 0) + Number(req.body?.delta || 1));
    await ref.update({ likes: nextLikes });
    res.json({ success: true, likes: nextLikes });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.get('/api/leaderboard', async (req, res) => {
  try {
    const snap = await db.collection('users').get();
    const list = docsToArray(snap)
      .filter((u) => u.role !== 'admin')
      .map((u) => {
        const earned = Number(u.wallet?.totalEarned || 0);
        const refEarn = Number(u.referralStats?.earnings || 0);
        const taskEarn = Math.max(0, earned - refEarn);
        return {
          id: u.id,
          name: u.name || 'Member',
          code: u.userCode || u.id,
          earned,
          taskEarn,
          refEarn,
          tasks: Number(u.completedTasksCount || 0),
          referrals: Number(u.referralStats?.invited || 0)
        };
      })
      .sort((a, b) => b.earned - a.earned)
      .map((row, idx) => ({ ...row, rank: idx + 1 }));

    res.json({ success: true, leaderboard: list });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// ADMIN ROUTES (PROTECTED BY GW_ADMIN_9090)
// ============================================================================
app.get('/api/admin/overview', requireAdmin, async (req, res) => {
  try {
    const [usersSnap, tasksSnap, subsSnap, wdSnap, blogSnap, settings] = await Promise.all([
      db.collection('users').get(),
      db.collection('tasks').get(),
      db.collection('submissions').get(),
      db.collection('withdrawals').get(),
      db.collection('blog_posts').get(),
      getPlatformSettings()
    ]);

    const users = docsToArray(usersSnap).map((u) => safeUser(u.id, u));
    const tasks = docsToArray(tasksSnap);
    const submissions = docsToArray(subsSnap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    const withdrawals = docsToArray(wdSnap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
    const blogPosts = docsToArray(blogSnap).sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));

    const stats = {
      users: users.length,
      active: users.filter((u) => u.status === 'active').length,
      tasks: tasks.length,
      pendingSubs: submissions.filter((s) => s.status === 'pending_verification').length,
      approved: submissions.filter((s) => s.status === 'approved').length,
      rejected: submissions.filter((s) => s.status === 'rejected').length,
      pendingWd: withdrawals.filter((w) => w.status === 'pending').length,
      successWd: withdrawals.filter((w) => w.status === 'success').length
    };

    res.json({ success: true, stats, users, tasks, submissions, withdrawals, blogPosts, settings });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/users/toggle-status', requireAdmin, async (req, res) => {
  try {
    const { userId, status } = req.body || {};
    const nextStatus = status === 'blocked' ? 'blocked' : 'active';
    await db.collection('users').doc(String(userId)).update({ status: nextStatus });
    res.json({ success: true, message: `User ${nextStatus}` });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/tasks/create', requireAdmin, async (req, res) => {
  try {
    const { title, description, instructions = [], link = '#', reward, deadline = 'N/A', maxParticipants = 1000 } = req.body || {};
    if (!String(title || '').trim() || !(Number(reward) > 0)) {
      return res.status(400).json({ success: false, message: 'Title and positive reward required' });
    }
    const id = 't' + Date.now().toString().slice(-6);
    const task = {
      id,
      title: String(title).trim(),
      description: String(description || '').trim(),
      instructions: Array.isArray(instructions) ? instructions : String(instructions).split('\n').map((s) => s.trim()).filter(Boolean),
      link: String(link || '#').trim(),
      reward: Number(reward),
      deadline: String(deadline || 'N/A'),
      participants: 0,
      maxParticipants: Number(maxParticipants || 1000),
      status: 'active',
      icon: 'list-checks'
    };
    await db.collection('tasks').doc(id).set(task);
    res.json({ success: true, task, message: 'Task created' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/tasks/delete', requireAdmin, async (req, res) => {
  try {
    await db.collection('tasks').doc(String(req.body?.id)).delete();
    res.json({ success: true, message: 'Task deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/submissions/decide', requireAdmin, async (req, res) => {
  try {
    const { submissionId, decision, reason = '' } = req.body || {};
    if (!submissionId || !['approved', 'rejected'].includes(decision)) {
      return res.status(400).json({ success: false, message: 'Valid submissionId and decision required' });
    }

    await db.runTransaction(async (t) => {
      const sRef = db.collection('submissions').doc(String(submissionId));
      const sSnap = await t.get(sRef);
      if (!sSnap.exists) throw new Error('Submission not found');
      const sub = sSnap.data();
      if (sub.status !== 'pending_verification') throw new Error('Already reviewed');

      const uRef = db.collection('users').doc(String(sub.userId));
      const uSnap = await t.get(uRef);
      const reward = Number(sub.reward || 0);
      const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 16);

      t.update(sRef, { status: decision, reason: String(reason || ''), reviewedAt: new Date().toISOString() });

      if (uSnap.exists) {
        const u = uSnap.data();
        const w = u.wallet || {};
        const nextPending = Math.max(0, Number(w.pending || 0) - reward);

        if (decision === 'approved') {
          t.update(uRef, {
            'wallet.pending': nextPending,
            'wallet.available': Number(w.available || 0) + reward,
            'wallet.totalEarned': Number(w.totalEarned || 0) + reward,
            completedTasksCount: Number(u.completedTasksCount || 0) + 1
          });

          const txId = 'TXN-' + Math.random().toString(36).slice(2, 10).toUpperCase();
          t.set(db.collection('transactions').doc(txId), {
            id: txId,
            userId: String(sub.userId),
            type: 'task_reward',
            label: `Task Reward — ${sub.taskTitle}`,
            amount: reward,
            direction: 'credit',
            date: nowStr,
            createdAt: new Date().toISOString()
          });
        } else {
          t.update(uRef, { 'wallet.pending': nextPending });
        }
      }
    });

    res.json({ success: true, message: `Submission ${decision}` });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/withdrawals/decide', requireAdmin, async (req, res) => {
  try {
    const { wdId, decision, refCode = '' } = req.body || {};
    if (!wdId || !['success', 'rejected'].includes(decision)) {
      return res.status(400).json({ success: false, message: 'Valid wdId and decision required' });
    }

    await db.runTransaction(async (t) => {
      const wRef = db.collection('withdrawals').doc(String(wdId));
      const wSnap = await t.get(wRef);
      if (!wSnap.exists) throw new Error('Withdrawal not found');
      const wd = wSnap.data();
      if (wd.status !== 'pending') throw new Error('Already processed');

      const amt = Number(wd.amount || 0);
      const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 16);

      if (decision === 'success') {
        t.update(wRef, { status: 'success', ref: String(refCode || 'PAID'), processedAt: new Date().toISOString() });
      } else {
        t.update(wRef, { status: 'rejected', ref: String(refCode || 'Rejected'), processedAt: new Date().toISOString() });
        const uRef = db.collection('users').doc(String(wd.userId));
        const uSnap = await t.get(uRef);
        if (uSnap.exists) {
          const w = uSnap.data().wallet || {};
          t.update(uRef, {
            'wallet.available': Number(w.available || 0) + amt,
            'wallet.withdrawn': Math.max(0, Number(w.withdrawn || 0) - amt)
          });
        }
        const txId = 'TXN-' + Math.random().toString(36).slice(2, 10).toUpperCase();
        t.set(db.collection('transactions').doc(txId), {
          id: txId,
          userId: String(wd.userId),
          type: 'withdrawal_refund',
          label: `Refund — ${wdId}`,
          amount: amt,
          direction: 'credit',
          date: nowStr,
          createdAt: new Date().toISOString()
        });
      }
    });

    res.json({ success: true, message: decision === 'success' ? 'Marked as Paid' : 'Rejected & Refunded' });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/blog/delete', requireAdmin, async (req, res) => {
  try {
    await db.collection('blog_posts').doc(String(req.body?.postId)).delete();
    res.json({ success: true, message: 'Post deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/admin/settings/update', requireAdmin, async (req, res) => {
  try {
    const prev = await getPlatformSettings();
    const next = { ...prev, ...(req.body?.settings || req.body || {}) };
    delete next.adminKey;
    await db.collection('settings').doc('global').set(next);
    res.json({ success: true, settings: next, message: 'Settings saved' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ============================================================================
// START SERVER
// ============================================================================
app.listen(PORT, '0.0.0.0', async () => {
  console.log(`GrowthWave API running on port ${PORT}`);
  try {
    await seedInitialData();
  } catch (e) {
    console.warn('Seed note:', e.message);
  }
});
