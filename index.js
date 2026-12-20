// index.js - Complete Backend for Suspect Tracker
// Deploy on Vercel - With Domain Lock & Token Blacklisting & Stats Fix

const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const admin = require('firebase-admin');
const fetch = require('node-fetch');
const ExcelJS = require('exceljs');
require('dotenv').config();

// ==================== FIREBASE ADMIN INIT ====================
let firebaseInitialized = false;
let db = null;

// Token blacklist cache
const tokenBlacklist = new Set();

try {
  console.log('🔥 Starting Firebase Admin initialization...');

  if (!admin.apps.length) {
    let privateKey = process.env.FIREBASE_PRIVATE_KEY;
    if (privateKey) {
      privateKey = privateKey.replace(/\\n/g, '\n');
    }

    const credential = {
      projectId: process.env.FIREBASE_PROJECT_ID,
      privateKey: privateKey,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    };

    admin.initializeApp({
      credential: admin.credential.cert(credential),
    });

    db = admin.firestore();
    firebaseInitialized = true;
    console.log('✅ Firebase Admin initialized successfully');
  }
} catch (error) {
  console.error('❌ Firebase Admin init error:', error);
}

// ==================== EXPRESS SETUP ====================
const app = express();
const APP_VERSION = '1.0.7';
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret_change_me';

// Middleware
app.use(express.json());
app.use(cookieParser());

// ==================== CORS WITH DOMAIN LOCK ====================
const allowedOrigins = [
  'https://suspect-tracker.free.nf',
  'http://suspect-tracker.free.nf',
  'https://www.suspect-tracker.free.nf',
  'http://localhost:5500',
  'http://localhost:5000',
  'http://127.0.0.1:5500'
];

app.use(cors({
  origin: function(origin, callback) {
    // Allow requests with no origin (like mobile apps or curl)
    if (!origin) return callback(null, true);
    
    if (allowedOrigins.indexOf(origin) === -1) {
      console.log(`❌ CORS Blocked request from: ${origin}`);
      return callback(new Error('Access denied. This API can only be accessed from https://suspect-tracker.free.nf'), false);
    }
    return callback(null, true);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']
}));

// Domain check middleware
app.use((req, res, next) => {
  const referer = req.headers.referer || req.headers.origin;
  
  if (referer && !referer.includes('suspect-tracker.free.nf') && 
      !referer.includes('localhost') && !referer.includes('127.0.0.1')) {
    console.log(`❌ Domain Blocked request with referer: ${referer}`);
    return res.status(403).json({ 
      error: 'Access Denied', 
      message: 'This API can only be accessed from https://suspect-tracker.free.nf' 
    });
  }
  
  next();
});

// Log all requests
app.use((req, res, next) => {
  console.log(`${new Date().toISOString()} - ${req.method} ${req.path} - Origin: ${req.headers.origin || 'unknown'}`);
  next();
});

// ==================== AUTH MIDDLEWARE ====================
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access token required' });
  if (tokenBlacklist.has(token)) return res.status(403).json({ error: 'Session revoked. Please login again.' });
  try {
    const user = jwt.verify(token, JWT_SECRET);
    if (!user.uid) return res.status(403).json({ error: 'Invalid user session. Please login again.' });
    const userDoc = await db.collection('users').doc(user.uid).get();
    if (!userDoc.exists) { tokenBlacklist.add(token); return res.status(403).json({ error: 'User account no longer exists. Please login again.' }); }
    const userData = userDoc.data() || {};
    if (userData.status !== 'active') { tokenBlacklist.add(token); return res.status(403).json({ error: 'User account is blocked or inactive. Please login again.' }); }
    if (Number(userData.sessionVersion || 0) !== Number(user.sessionVersion || 0)) { tokenBlacklist.add(token); return res.status(403).json({ error: 'Your session was revoked by the administrator. Please login again.' }); }
    req.user = user;
    return next();
  } catch (error) {
    if (error && ['JsonWebTokenError','TokenExpiredError','NotBeforeError'].includes(error.name)) return res.status(403).json({ error: 'Invalid or expired token. Please login again.' });
    console.error('Authentication status check failed:', error);
    return res.status(503).json({ error: 'Unable to verify account status. Please retry when online.' });
  }
};

const authenticateAdmin = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Admin token required' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    
    if (decoded.email !== process.env.ADMIN_EMAIL) {
      return res.status(403).json({ error: 'Not authorized as admin' });
    }
    
    req.admin = decoded;
    next();
  } catch (err) {
    return res.status(403).json({ error: 'Invalid admin token' });
  }
};

// ==================== ROUTES ====================

// Health check
app.get('/', (req, res) => {
  res.json({ 
    status: '🟢 Suspect Tracker API Running',
    version: APP_VERSION,
    firebase: firebaseInitialized ? '✅ connected' : '❌ not connected',
    timestamp: new Date().toISOString()
  });
});

// ==================== 1. LOGIN ====================
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    let userRecord;
    try {
      userRecord = await admin.auth().getUserByEmail(email);
    } catch (authError) {
      return res.status(401).json({ error: 'User not found' });
    }

    const apiKey = process.env.FIREBASE_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ error: 'Firebase API key missing' });
    }

    const verifyResponse = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, returnSecureToken: true })
      }
    );

    if (!verifyResponse.ok) {
      const verifyData = await verifyResponse.json();
      return res.status(401).json({ error: verifyData.error?.message || 'Invalid password' });
    }

    const userDoc = await db.collection('users').doc(userRecord.uid).get();
    if (!userDoc.exists) return res.status(403).json({ error: 'This account is no longer available. Contact the administrator.' });
    const loginUserData = userDoc.data() || {};
    if (loginUserData.status !== 'active') return res.status(403).json({ error: 'Your account is blocked or inactive. Contact the administrator.' });
    const token = jwt.sign(
      { uid: userRecord.uid, email: userRecord.email, verified: true, sessionVersion: Number(loginUserData.sessionVersion || 0) },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    for (const blacklistedToken of tokenBlacklist) {
      try {
        const decoded = jwt.decode(blacklistedToken);
        if (decoded && decoded.uid === userRecord.uid) {
          tokenBlacklist.delete(blacklistedToken);
        }
      } catch(e) {}
    }

    const userData = loginUserData;

    res.json({
      token,
      user: {
        uid: userRecord.uid,
        email: userRecord.email,
        settings: userData.settings || {}
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 2. GET USER DATA ====================
app.get('/api/user-data', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const userDoc = await db.collection('users').doc(uid).get();

    if (!userDoc.exists) {
      return res.status(404).json({ error: 'User data not found' });
    }

    res.json(userDoc.data());
  } catch (error) {
    console.error('Get user data error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 3. SAVE USER SETTINGS ====================
app.post('/api/save-settings', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const settings = req.body;

    if (!settings) {
      return res.status(400).json({ error: 'Settings required' });
    }

    await db.collection('users').doc(uid).set({ settings: settings }, { merge: true });
    res.json({ success: true, message: 'Settings saved successfully' });
  } catch (error) {
    console.error('Save settings error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 4. SAVE OUTPUT (HISTORY) ====================
app.post('/api/save-output', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const { category, subCategory, numbers, outputData, refNo } = req.body;

    if (!category || !outputData) {
      return res.status(400).json({ error: 'Category and outputData required' });
    }

    if (String(category).toLowerCase() === 'larc') {
      const accessDoc = await db.collection('users').doc(uid).get();
      if (!accessDoc.exists || accessDoc.data().larcApproved !== true) {
        return res.status(403).json({ error: 'LARC access denied. Admin approval required.' });
      }
    }

    const historyEntry = {
      userId: uid,
      category,
      subCategory: subCategory || category,
      numbers: numbers || [],
      outputData,
      refNo: refNo || '',
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      outputHtml: outputData.html || '',
      outputText: outputData.text || ''
    };

    const docRef = await db.collection('history').add(historyEntry);

    // Update stats
    const statsRef = db.collection('stats').doc(uid);
    const statsDoc = await statsRef.get();
    const count = Array.isArray(numbers) ? numbers.length : 1;
    
    if (!statsDoc.exists) {
      await statsRef.set({
        cdrs: category === 'cdrs' ? count : 0,
        imei: category === 'imei' ? count : 0,
        total: (category === 'cdrs' || category === 'imei') ? count : 0
      });
    } else {
      const stats = statsDoc.data();
      const update = {};
      if (category === 'cdrs') {
        update.cdrs = (stats.cdrs || 0) + count;
        update.total = (stats.total || 0) + count;
        await statsRef.update(update);
      } else if (category === 'imei') {
        update.imei = (stats.imei || 0) + count;
        update.total = (stats.total || 0) + count;
        await statsRef.update(update);
      }
    }

    res.json({ success: true, id: docRef.id, message: 'Output saved to history' });
  } catch (error) {
    console.error('Save output error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 5. GET HISTORY ====================
app.get('/api/history', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const { category, limit = 50 } = req.query;

    let query = db.collection('history')
      .where('userId', '==', uid)
      .orderBy('createdAt', 'desc')
      .limit(parseInt(limit));

    if (category && category !== '') {
      query = query.where('category', '==', category);
    }

    const snapshot = await query.get();
    const history = [];
    snapshot.forEach(doc => {
      const data = doc.data();
      history.push({
        id: doc.id,
        ...data,
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : null
      });
    });

    res.json(history);
  } catch (error) {
    console.error('Get history error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 6. GET STATS ====================
app.get('/api/stats', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const statsDoc = await db.collection('stats').doc(uid).get();

    if (!statsDoc.exists) {
      return res.json({ cdrs: 0, imei: 0, total: 0 });
    }

    const stats = statsDoc.data();
    res.json({
      cdrs: stats.cdrs || 0,
      imei: stats.imei || 0,
      total: stats.total || 0
    });
  } catch (error) {
    console.error('Get stats error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 7. DELETE HISTORY ENTRY ====================
app.delete('/api/history/:id', authenticateToken, async (req, res) => {
  try {
    const uid = req.user.uid;
    const historyId = req.params.id;

    const historyRef = db.collection('history').doc(historyId);
    const historyDoc = await historyRef.get();

    if (!historyDoc.exists) {
      return res.status(404).json({ error: 'History entry not found' });
    }

    const historyData = historyDoc.data();
    if (historyData.userId !== uid) {
      return res.status(403).json({ error: 'Unauthorized' });
    }

    // Update stats before deleting
    try {
      const statsRef = db.collection('stats').doc(uid);
      const statsDoc = await statsRef.get();
      
      if (statsDoc.exists) {
        const stats = statsDoc.data();
        const count = Array.isArray(historyData.numbers) ? historyData.numbers.length : 1;
        const update = {};
        
        if (historyData.category === 'cdrs') {
          update.cdrs = Math.max(0, (stats.cdrs || 0) - count);
          update.total = Math.max(0, (stats.total || 0) - count);
          await statsRef.update(update);
        } else if (historyData.category === 'imei') {
          update.imei = Math.max(0, (stats.imei || 0) - count);
          update.total = Math.max(0, (stats.total || 0) - count);
          await statsRef.update(update);
        }
      }
    } catch (statsError) {
      console.error('Error updating stats during delete:', statsError);
    }

    await historyRef.delete();
    res.json({ success: true, message: 'History entry deleted' });
  } catch (error) {
    console.error('Delete history error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 8. VERIFY TOKEN ====================
app.post('/api/verify-token', authenticateToken, (req, res) => {
  res.json({ valid: true, user: { uid: req.user.uid, email: req.user.email } });
});

// ==================== 9. ADMIN: CREATE USER (WITH STATS FIX) ====================
app.post('/api/admin/create-user', authenticateAdmin, async (req, res) => {
  try {
    const { email, password, adminSecret } = req.body;
    
    if (adminSecret !== process.env.ADMIN_SECRET_KEY) {
      console.log('Admin create user: unauthorized - invalid secret');
      return res.status(403).json({ error: 'Unauthorized: Invalid admin secret key' });
    }

    console.log('Creating new user:', email);

    const userRecord = await admin.auth().createUser({ email, password });

    // Create user settings
    await db.collection('users').doc(userRecord.uid).set({
      status: 'active',
      sessionVersion: 0,
      larcApproved: false,
      settings: {
        refNo: '1/DO CCD',
        centerDo: 'PAKPATTAN',
        toDate: '01/01/2026',
        dateAfterTrack: '01/09/2025',
        fir: 'FIR-1112/24',
        us: '395/412',
        ps: 'Saddar Arifwala',
        io: 'ASI Muhammad Naeem',
        ioNo: '0300-9793362',
        divisionRo: 'SAHIWAL',
        divRef: '3097',
        divDate: '30/11/2025',
        refDate: '30/11/2025'
      }
    });

    // ✅ FIX: Create stats document with zero values for new user
    await db.collection('stats').doc(userRecord.uid).set({
      cdrs: 0,
      imei: 0,
      total: 0
    });

    console.log('User created successfully with stats:', userRecord.uid);
    res.json({ success: true, uid: userRecord.uid, message: 'User created successfully' });
  } catch (error) {
    console.error('Create user error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ==================== 10. ADMIN: DELETE USER ====================
app.post('/api/admin/delete-user', authenticateAdmin, async (req, res) => {
  try {
    const { email, adminSecret } = req.body;
    if (adminSecret !== process.env.ADMIN_SECRET_KEY) return res.status(403).json({ error: 'Unauthorized: Invalid admin secret key' });
    if (!email) return res.status(400).json({ error: 'User email required' });
    const userRecord = await admin.auth().getUserByEmail(email);
    const userRef = db.collection('users').doc(userRecord.uid);
    const existing = await userRef.get();
    const nextVersion = Number((existing.exists && existing.data().sessionVersion) || 0) + 1;
    await userRef.set({ status: 'deleted', sessionVersion: nextVersion, deletedAt: admin.firestore.FieldValue.serverTimestamp(), deletedBy: req.admin.email }, { merge: true });
    try { await admin.auth().revokeRefreshTokens(userRecord.uid); } catch (e) { console.error('Refresh-token revoke during delete:', e); }
    await admin.auth().deleteUser(userRecord.uid);
    await db.collection('stats').doc(userRecord.uid).delete();
    const historySnapshot = await db.collection('history').where('userId', '==', userRecord.uid).get();
    if (!historySnapshot.empty) { const batch = db.batch(); historySnapshot.docs.forEach(doc => batch.delete(doc.ref)); await batch.commit(); }
    await userRef.delete();
    res.json({ success: true, message: 'User deleted; all active sessions have been revoked.' });
  } catch (error) { console.error('Delete user error:', error); res.status(500).json({ error: error.message }); }
});

// ==================== 11. ADMIN: VERIFY TOKEN ====================
app.post('/api/admin/verify', authenticateAdmin, (req, res) => {
  res.json({ valid: true, admin: req.admin });
});

// ==================== 12. ADMIN: LOGIN ====================
app.post('/api/admin/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const adminEmail = process.env.ADMIN_EMAIL;
    const adminPassword = process.env.ADMIN_PASSWORD;
    
    if (!adminEmail || !adminPassword) {
      return res.status(500).json({ error: 'Admin configuration error' });
    }
    
    if (email !== adminEmail || password !== adminPassword) {
      return res.status(401).json({ error: 'Invalid admin credentials' });
    }
    
    const token = jwt.sign(
      { email: adminEmail, role: 'admin' },
      JWT_SECRET,
      { expiresIn: '1d' }
    );
    
    res.json({ success: true, token, admin: { email: adminEmail } });
  } catch (error) {
    console.error('Admin login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ==================== 13. ADMIN: GET ALL USERS ====================
app.get('/api/admin/all-users', authenticateAdmin, async (req, res) => {
  try {
    const listUsersResult = await admin.auth().listUsers(1000);
    const users = listUsersResult.users;
    const usersData = [];
    
    for (const user of users) {
      const userDoc = await db.collection('users').doc(user.uid).get();
      const userSettings = userDoc.exists ? userDoc.data() : {};
      const statsDoc = await db.collection('stats').doc(user.uid).get();
      const stats = statsDoc.exists ? statsDoc.data() : { cdrs: 0, imei: 0, total: 0 };
      const status = userSettings.status || 'active';
      
      usersData.push({
        uid: user.uid,
        email: user.email,
        createdAt: user.metadata.creationTime,
        lastLogin: user.metadata.lastSignInTime,
        status: status,
        stats: {
          cdrs: stats.cdrs || 0,
          imei: stats.imei || 0,
          total: stats.total || 0
        },
        settings: userSettings.settings || {},
        larcApproved: userSettings.larcApproved === true
      });
    }
    
    res.json({ users: usersData });
  } catch (error) {
    console.error('Get all users error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ==================== ADMIN: GRANT / REVOKE LARC ACCESS ====================
// Access is denied by default. Only an authenticated admin can change this flag.
app.post('/api/admin/larc-access', authenticateAdmin, async (req, res) => {
  try {
    const uid = String((req.body && req.body.uid) || '').trim();
    const approved = req.body && req.body.approved;
    if (!uid || typeof approved !== 'boolean') {
      return res.status(400).json({ error: 'User ID and boolean approval status are required.' });
    }

    const userRef = db.collection('users').doc(uid);
    const userDoc = await userRef.get();
    if (!userDoc.exists) return res.status(404).json({ error: 'User account not found.' });

    await userRef.set({
      larcApproved: approved,
      larcApprovalUpdatedAt: admin.firestore.FieldValue.serverTimestamp(),
      larcApprovalUpdatedBy: req.admin.email
    }, { merge: true });

    return res.json({ success: true, uid, larcApproved: approved });
  } catch (error) {
    console.error('Update LARC approval error:', error);
    return res.status(500).json({ error: 'Could not update LARC approval.' });
  }
});

// User-facing access check used by the LARC page. Missing approval always means locked.
app.get('/api/larc/access', authenticateToken, async (req, res) => {
  try {
    const userDoc = await db.collection('users').doc(req.user.uid).get();
    const approved = userDoc.exists && userDoc.data().larcApproved === true;
    return res.json({ approved });
  } catch (error) {
    console.error('Check LARC approval error:', error);
    return res.status(500).json({ error: 'Unable to verify LARC access.' });
  }
});

// ==================== 14. ADMIN: BLOCK USER ====================
app.post('/api/admin/block-user', authenticateAdmin, async (req, res) => {
  try {
    const { uid } = req.body;
    if (!uid) return res.status(400).json({ error: 'User ID required' });
    const userRef = db.collection('users').doc(uid);
    const existingUser = await userRef.get();
    const nextSessionVersion = Number((existingUser.exists && existingUser.data().sessionVersion) || 0) + 1;
    await userRef.set({ status: 'blocked', sessionVersion: nextSessionVersion, blockedAt: admin.firestore.FieldValue.serverTimestamp(), blockedBy: req.admin.email }, { merge: true });
    await admin.auth().updateUser(uid, { disabled: true });
    await admin.auth().revokeRefreshTokens(uid);
    res.json({ success: true, message: 'User blocked; all active sessions revoked.' });
  } catch (error) { console.error('Block user error:', error); res.status(500).json({ error: error.message }); }
});

// ==================== 15. ADMIN: UNBLOCK USER ====================
app.post('/api/admin/unblock-user', authenticateAdmin, async (req, res) => {
  try {
    const { uid } = req.body;
    if (!uid) return res.status(400).json({ error: 'User ID required' });
    const userRef = db.collection('users').doc(uid);
    const existingUser = await userRef.get();
    if (!existingUser.exists) return res.status(404).json({ error: 'User account not found.' });
    await userRef.set({ status: 'active' }, { merge: true });
    await admin.auth().updateUser(uid, { disabled: false });
    res.json({ success: true, message: 'User unblocked. Please log in again.' });
  } catch (error) { console.error('Unblock user error:', error); res.status(500).json({ error: error.message }); }
});

// ==================== 16. ADMIN: FORCE LOGOUT USER ====================
app.post('/api/admin/logout-user', authenticateAdmin, async (req, res) => {
  try {
    const { uid } = req.body;
    if (!uid) return res.status(400).json({ error: 'User ID required' });
    const userRef = db.collection('users').doc(uid);
    const userDoc = await userRef.get();
    if (!userDoc.exists) return res.status(404).json({ error: 'User account not found.' });
    const nextSessionVersion = Number(userDoc.data().sessionVersion || 0) + 1;
    await userRef.set({ sessionVersion: nextSessionVersion }, { merge: true });
    await admin.auth().revokeRefreshTokens(uid);
    res.json({ success: true, message: 'User logged out and active app sessions revoked.' });
  } catch (error) { console.error('Force logout error:', error); res.status(500).json({ error: error.message }); }
});


// ==================== ADDITIONAL REQUEST EXCEL EXPORTS ====================
const excelTemplateConfig = {
  cdr: {
    downloadName: 'CDR.xlsx',
    headers: ['mobile_number', 'from_date', 'to_date'],
    dateColumns: true
  },
  cnic: {
    downloadName: 'Get CNIC.xlsx',
    headers: ['cnic_number'],
    dateColumns: false
  },
  imei: {
    downloadName: 'IMEI.xlsx',
    headers: ['mobile_number', 'from_date', 'to_date'],
    dateColumns: true
  },
  'ownership-location': {
    downloadName: 'location.xlsx',
    headers: ['mobile_number', 'request_type'],
    dateColumns: false
  }
};

function parseExportDate(value, fieldName) {
  const raw = String(value || '').trim();
  if (!raw) throw new Error(`${fieldName} is required`);

  let match = raw.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4})$/);
  let day, month, year;
  if (match) {
    day = Number(match[1]);
    month = Number(match[2]);
    year = Number(match[3]);
  } else {
    match = raw.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if (!match) throw new Error(`${fieldName} must use DD/MM/YYYY`);
    year = Number(match[1]);
    month = Number(match[2]);
    day = Number(match[3]);
  }

  const date = new Date(Date.UTC(year, month - 1, day));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
    throw new Error(`${fieldName} is not a valid date`);
  }
  return date;
}

app.post('/api/download-excel', authenticateToken, async (req, res) => {
  try {
    const type = String((req.body && req.body.type) || '').trim().toLowerCase();
    let config = excelTemplateConfig[type];
    let larcRequestTypes = [];
    let larcColumnHeader = '';

    if (type === 'larc') {
      const accessDoc = await db.collection('users').doc(req.user.uid).get();
      if (!accessDoc.exists || accessDoc.data().larcApproved !== true) {
        return res.status(403).json({ error: 'LARC access denied. Admin approval required.' });
      }
      const allowedRequestTypes = ['CDR', 'IMEI', 'Location', 'Sub Info', 'Get CNIC'];
      const suppliedTypes = req.body && req.body.requestTypes;
      if (!Array.isArray(suppliedTypes) || !suppliedTypes.length || suppliedTypes.some(value => !allowedRequestTypes.includes(String(value)))) {
        return res.status(400).json({ error: 'Select one or more valid LARC request types' });
      }
      larcRequestTypes = [...new Set(suppliedTypes.map(value => String(value)))];
      const isLocationOwnershipOnly = larcRequestTypes.every(value => ['Location', 'Sub Info'].includes(value));
      const columnParts = [];
      if (larcRequestTypes.includes('IMEI')) columnParts.push('imei');
      if (larcRequestTypes.includes('Get CNIC')) columnParts.push('cnic');
      if (larcRequestTypes.some(value => ['CDR', 'Location', 'Sub Info'].includes(value))) columnParts.push('mobile_number');
      larcColumnHeader = columnParts.join('/');
      const hasDateColumns = larcRequestTypes.some(value => value === 'CDR' || value === 'IMEI');
      config = isLocationOwnershipOnly ? {
        downloadName: larcRequestTypes.length === 1 && larcRequestTypes[0] === 'Location'
          ? 'location.xlsx'
          : (larcRequestTypes.length === 1 && larcRequestTypes[0] === 'Sub Info' ? 'ownership.xlsx' : 'location-ownership.xlsx'),
        headers: ['mobile_number', 'request_type'],
        dateColumns: false,
        larcLocationOwnershipOnly: true,
        requestTypeLabels: larcRequestTypes.map(value => value === 'Location' ? 'location' : 'ownership')
      } : {
        downloadName: `${larcRequestTypes.join(' + ')}.xlsx`,
        headers: hasDateColumns ? [larcColumnHeader, 'from_date', 'to_date'] : [larcColumnHeader],
        dateColumns: hasDateColumns
      };
    }

    if (!config) {
      return res.status(400).json({ error: 'Invalid Excel export type' });
    }

    let downloadName = config.downloadName;
    const suppliedNumbers = req.body && req.body.numbers;
    if (!Array.isArray(suppliedNumbers)) {
      return res.status(400).json({ error: 'Numbers must be provided as a list' });
    }

    let numbers = [...new Set(suppliedNumbers
      .map(value => String(value == null ? '' : value).replace(/\D/g, ''))
      .filter(Boolean))];

    if (type === 'larc' && config.larcLocationOwnershipOnly) {
      const normalized = [];
      const invalid = [];
      numbers.forEach((digits) => {
        let msisdn = '';
        if (digits.startsWith('92') && digits.length === 12) msisdn = digits;
        else if (digits.startsWith('0') && digits.length === 11) msisdn = '92' + digits.slice(1);
        else if (digits.startsWith('3') && digits.length === 10) msisdn = '92' + digits;
        if (msisdn) normalized.push(msisdn);
        else invalid.push(digits);
      });
      if (invalid.length) {
        return res.status(400).json({ error: 'Invalid mobile number length. Use 11 digits starting with 0, 12 digits starting with 92, or 10 digits starting with 3.' });
      }
      numbers = [...new Set(normalized)];
    }

    if (!numbers.length) {
      return res.status(400).json({ error: 'At least one valid number is required' });
    }
    if (numbers.length > 50000) {
      return res.status(413).json({ error: 'A maximum of 50,000 entries can be exported at once' });
    }

    let fromDate = null;
    let toDate = null;
    if (config.dateColumns) {
      try {
        if (type === 'larc') {
          const rawFromDate = String((req.body && req.body.fromDate) || '').trim();
          const rawToDate = String((req.body && req.body.toDate) || '').trim();
          fromDate = rawFromDate ? parseExportDate(rawFromDate, 'Date After Track') : null;
          toDate = rawToDate ? parseExportDate(rawToDate, 'TO Date') : null;
        } else {
          fromDate = parseExportDate(req.body.fromDate, 'Date After Track');
          toDate = parseExportDate(req.body.toDate, 'TO Date');
        }
      } catch (dateError) {
        return res.status(400).json({ error: dateError.message });
      }
    }

    let requestType = '';
    if (type === 'ownership-location') {
      requestType = String((req.body && req.body.requestType) || '').trim().toLowerCase();
      if (!['location', 'ownership'].includes(requestType)) {
        return res.status(400).json({ error: 'Request type must be location or ownership' });
      }
      downloadName = requestType === 'location' ? 'location.xlsx' : 'ownership.xlsx';
    }

    // Build the workbook in memory. This deliberately avoids reading template files
    // from disk because Vercel serverless deployments do not always include runtime
    // assets alongside the function. The columns and layout match the supplied samples.
    const workbook = new ExcelJS.Workbook();
    workbook.creator = 'Suspect Tracker';
    workbook.created = new Date();
    const worksheet = workbook.addWorksheet('Sheet1');

    worksheet.addRow(config.headers);
    const thinBorder = {
      top: { style: 'thin' },
      left: { style: 'thin' },
      bottom: { style: 'thin' },
      right: { style: 'thin' }
    };

    const headerRow = worksheet.getRow(1);
    headerRow.height = 18;
    headerRow.font = { name: 'Calibri', size: 11, bold: true };
    headerRow.alignment = { horizontal: 'center', vertical: 'middle' };
    headerRow.eachCell((cell) => { cell.border = thinBorder; });

    const widths = type === 'larc' ? (config.larcLocationOwnershipOnly ? [22, 18] : (config.dateColumns ? [26, 15, 15] : [26])) : {
      cdr: [18, 15, 15],
      cnic: [18],
      imei: [18, 15, 15],
      'ownership-location': [18, 18]
    }[type];
    widths.forEach((width, index) => { worksheet.getColumn(index + 1).width = width; });

    numbers.forEach((number) => {
      if (type === 'larc' && config.larcLocationOwnershipOnly) {
        config.requestTypeLabels.forEach((label) => {
          const row = worksheet.addRow([String(number), label]);
          row.alignment = { horizontal: 'center', vertical: 'middle' };
          row.eachCell((cell) => {
            cell.border = thinBorder;
            cell.numFmt = '@';
          });
        });
        return;
      }

      const values = [String(number)];
      if (config.dateColumns) {
        values.push(fromDate || '', toDate || '');
      } else if (type === 'ownership-location') {
        values.push(requestType);
      }

      const row = worksheet.addRow(values);
      row.alignment = { horizontal: 'center', vertical: 'middle' };
      row.eachCell((cell, columnNumber) => {
        cell.border = thinBorder;
        if (columnNumber === 1) {
          // Keep mobile numbers, IMEIs and CNICs as text to preserve all digits.
          cell.numFmt = '@';
        } else if (config.dateColumns) {
          cell.numFmt = (type === 'cdr' || type === 'imei' || type === 'larc') ? 'mm/dd/yyyy' : 'dd/mm/yyyy';
        }
      });
    });

    worksheet.views = [{ state: 'frozen', ySplit: 1 }];
    const outputBuffer = await workbook.xlsx.writeBuffer();
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(Buffer.from(outputBuffer));
  } catch (error) {
    console.error('Excel export error:', { message: error && error.message, stack: error && error.stack });
    return res.status(500).json({ error: 'Excel generation failed on the server. Please contact the administrator.' });
  }
});

// ==================== EXPORT FOR VERCEL ====================
module.exports = app;
