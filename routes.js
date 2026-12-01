const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./database');
const { logFailedLogin, logSuccessfulLogin, logSpamAttempt } = require('./ops-logger');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || 'wanande_super_secret_key';
const OPS_JWT_SECRET = process.env.OPS_JWT_SECRET || 'fallback_ops_secret';

// ============ FILE UPLOAD CONFIG ============
const uploadsDir = './uploads';
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir);

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        const unique = Date.now() + '-' + Math.round(Math.random() * 1e9);
        cb(null, unique + ext);
    }
});

const upload = multer({
    storage,
    limits: { fileSize: 15 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/jpg', 'image/png', 'image/webp', 'image/gif'];
        if (allowed.includes(file.mimetype)) cb(null, true);
        else cb(new Error('Only JPG, PNG, WEBP, and GIF images are allowed.'));
    }
});

// ============ EMAIL HELPER ============
async function sendEnquiryEmail({ name, email, phone, message, design_title }) {
    try {
        const nodemailer = require('nodemailer');
        const transporter = nodemailer.createTransport({
            service: 'gmail',
            auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS },
            tls: { rejectUnauthorized: false }
        });
        await transporter.sendMail({
            from: `"Wanande Website" <${process.env.EMAIL_USER}>`,
            to: 'abbyanande@gmail.com',
            subject: `New Enquiry: ${design_title || 'General'} — from ${name}`,
            html: `
                <h2>New enquiry received</h2>
                <p><strong>Design:</strong> ${design_title || 'General'}</p>
                <p><strong>Name:</strong> ${name}</p>
                <p><strong>Email:</strong> <a href="mailto:${email}">${email}</a></p>
                <p><strong>Phone:</strong> ${phone || '—'}</p>
                <p><strong>Message:</strong></p>
                <p style="background:#f4f4f4;padding:12px;border-radius:6px;">${message}</p>
                <hr>
                <p style="color:#888;font-size:12px;">Reply directly to ${email}.</p>
            `
        });
        console.log('✅ Enquiry email sent to owner');
    } catch (e) {
        console.error('❌ Email error:', e.message);
    }
}

// ============ MIDDLEWARE ============
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Access Denied: No token provided' });
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ message: 'Access Denied: Invalid token' });
        req.user = user;
        next();
    });
}

function authorizeRole(roles) {
    return (req, res, next) => {
        if (!req.user || !roles.includes(req.user.role)) {
            return res.status(403).json({ message: 'Access Denied: Insufficient permissions' });
        }
        next();
    };
}

function authenticateOps(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Access Denied' });
    jwt.verify(token, OPS_JWT_SECRET, (err, decoded) => {
        if (err || decoded.role !== 'ops') {
            return res.status(403).json({ message: 'Invalid ops token' });
        }
        req.ops = decoded;
        next();
    });
}

// ============ AUTH ROUTES ============

router.post('/register', async (req, res) => {
    const { name, email, password, role } = req.body;
    if (!name || !email || !password) return res.status(400).json({ message: 'Name, email and password are required.' });
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const userRole = role === 'owner' ? 'owner' : 'client';
        const result = await db.query('INSERT INTO users (name, email, password, role) VALUES ($1, $2, $3, $4) RETURNING id', [name, email, hashedPassword, userRole]);
        const token = jwt.sign({ id: result.rows[0].id, email, role: userRole }, JWT_SECRET, { expiresIn: '24h' });
        res.status(201).json({ message: 'User registered successfully', token, user: { id: result.rows[0].id, name, email, role: userRole } });
    } catch (error) {
        if (error.code === '23505') return res.status(409).json({ message: 'Email already registered.' });
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

router.post('/login', async (req, res) => {
    const { email, password } = req.body;
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip || 'unknown';
    const ua = req.headers['user-agent'];
    if (!email || !password) return res.status(400).json({ message: 'Email and password are required.' });

    try {
        const result = await db.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length === 0) {
            logFailedLogin(ip, email, ua);
            return res.status(401).json({ message: 'Invalid email or password.' });
        }
        const user = result.rows[0];
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
            logFailedLogin(ip, email, ua);
            return res.status(401).json({ message: 'Invalid email or password.' });
        }
        logSuccessfulLogin(ip, email, ua);
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
        res.json({ message: 'Login successful', token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ============ PASSWORD RESET ROUTES ============

router.post('/forgot-password', async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'Email is required.' });

    try {
        const result = await db.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length === 0) return res.json({ message: 'If that email is registered, a reset link has been sent.' });

        const token = crypto.randomBytes(32).toString('hex');
        const expires = new Date(Date.now() + 60 * 60 * 1000);
        
        await db.query('UPDATE users SET reset_token = $1, reset_expires = $2 WHERE email = $3', [token, expires, email]);
        
        const protocol = req.headers['x-forwarded-proto'] || req.protocol;
        const host = req.headers['host'];
        const resetLink = `${protocol}://${host}/reset-password?token=${token}`;
        
        console.log('🔗 RESET LINK:', resetLink);

        try {
            if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
                const nodemailer = require('nodemailer');
                const transporter = nodemailer.createTransport({
                    service: 'gmail',
                    auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS },
                    tls: { rejectUnauthorized: false }
                });
                await transporter.sendMail({
                    from: `"Wanande Support" <${process.env.EMAIL_USER}>`,
                    to: email,
                    subject: 'Password Reset Request — Wanande Investments',
                    html: `<h2>Password Reset</h2><p><a href="${resetLink}">Reset My Password</a></p><p>Expires in 1 hour.</p>`
                });
            }
        } catch (emailErr) {
            console.error('❌ Email error (Ignored):', emailErr.message);
        }
        return res.json({ message: 'If that email is registered, a reset link has been sent.' });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.post('/reset-password', async (req, res) => {
    const { token, newPassword } = req.body;
    if (!token || !newPassword) return res.status(400).json({ message: 'Token and new password are required.' });
    if (newPassword.length < 6) return res.status(400).json({ message: 'Password must be at least 6 characters.' });

    try {
        const result = await db.query('SELECT * FROM users WHERE reset_token = $1 AND reset_expires > NOW()', [token]);
        if (result.rows.length === 0) return res.status(400).json({ message: 'Invalid or expired reset link.' });

        const hash = await bcrypt.hash(newPassword, 10);
        await db.query('UPDATE users SET password = $1, reset_token = NULL, reset_expires = NULL WHERE id = $2', [hash, result.rows[0].id]);
        res.json({ message: 'Password successfully reset! You can now log in.' });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ============ DESIGN ROUTES ============

router.get('/designs', async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM designs ORDER BY created_at DESC');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.post('/designs', authenticateToken, authorizeRole(['owner']), async (req, res) => {
    const { title, category, description, image_url, price, show_price } = req.body;
    if (!title || !category) return res.status(400).json({ message: 'Title and category are required.' });

    try {
        const result = await db.query(
            'INSERT INTO designs (title, category, description, image_url, price, show_price) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id',
            [title, category, description || '', image_url || '', price || 0, show_price || false]
        );
        res.status(201).json({ message: 'Design uploaded successfully', design: { id: result.rows[0].id, title, category, image_url } });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.put('/designs/:id', authenticateToken, authorizeRole(['owner']), async (req, res) => {
    const { id } = req.params;
    const { title, category, description, image_url, price, show_price } = req.body;
    if (!title || !category) return res.status(400).json({ message: 'Title and category are required.' });

    try {
        const result = await db.query(
            'UPDATE designs SET title = $1, category = $2, description = $3, image_url = $4, price = $5, show_price = $6 WHERE id = $7 RETURNING id',
            [title, category, description || '', image_url || '', price || 0, show_price || false, id]
        );
        if (result.rowCount === 0) return res.status(404).json({ message: 'Design not found.' });
        res.json({ message: 'Design updated successfully', id: Number(id) });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.delete('/designs/:id', authenticateToken, authorizeRole(['owner']), async (req, res) => {
    const { id } = req.params;
    try {
        const result = await db.query('DELETE FROM designs WHERE id = $1 RETURNING id', [id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Design not found.' });
        res.json({ message: 'Design deleted successfully' });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.post('/upload', authenticateToken, authorizeRole(['owner']), upload.single('image'), (req, res) => {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded.' });
    res.status(201).json({ message: 'File uploaded successfully', url: '/uploads/' + req.file.filename });
});

// ============ ENQUIRY ROUTES ============

router.post('/enquiries', async (req, res) => {
    const { design_id, design_title, name, email, phone, message, website_url } = req.body;
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip || 'unknown';
    const ua = req.headers['user-agent'];

    if (website_url) {
        logSpamAttempt(ip, ua);
        return res.status(400).json({ message: 'Spam detected.' });
    }

    if (!name || !email || !message) return res.status(400).json({ message: 'Name, email, and message are required.' });

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) return res.status(400).json({ message: 'Please provide a valid email address.' });

    try {
        const result = await db.query(
            'INSERT INTO enquiries (design_id, design_title, name, email, phone, message) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id',
            [design_id || null, design_title || '', name, email, phone || '', message]
        );
        console.log(`📩 New enquiry from ${name} <${email}>`);
        if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
            sendEnquiryEmail({ name, email, phone, message, design_title }).catch(e => console.error(e.message));
        }
        res.status(201).json({ message: 'Thank you! Your enquiry has been received.', id: result.rows[0].id });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.get('/enquiries', authenticateToken, authorizeRole(['owner']), async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM enquiries ORDER BY created_at DESC');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.put('/enquiries/:id', authenticateToken, authorizeRole(['owner']), async (req, res) => {
    const { id } = req.params;
    const { status } = req.body;
    const validStatuses = ['New', 'Replied', 'Quoted', 'Closed'];
    if (!validStatuses.includes(status)) return res.status(400).json({ message: 'Invalid status.' });

    try {
        const result = await db.query('UPDATE enquiries SET status = $1 WHERE id = $2 RETURNING id', [status, id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Enquiry not found.' });
        res.json({ message: 'Status updated.', id: Number(id), status });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ============ OPS ROUTES ============

router.post('/ops-login', async (req, res) => {
    const { username, password } = req.body;
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip || 'unknown';
    const ua = req.headers['user-agent'];

    if (!username || !password) return res.status(400).json({ message: 'Username and password required.' });

    try {
        const result = await db.query('SELECT * FROM ops_users WHERE username = $1', [username]);
        if (result.rows.length === 0) {
            logFailedLogin(ip, 'ops:' + username, ua);
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        const user = result.rows[0];
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
            logFailedLogin(ip, 'ops:' + username, ua);
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        logSuccessfulLogin(ip, 'ops:' + username, ua);
        const token = jwt.sign({ id: user.id, username: user.username, role: 'ops' }, OPS_JWT_SECRET, { expiresIn: '12h' });
        res.json({ message: 'Authentication successful', token, user: { id: user.id, username: user.username, role: 'ops' } });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.get('/ops-stats', authenticateOps, async (req, res) => {
    try {
        const stats = {};
        const visits = await db.query("SELECT COUNT(*) FROM access_logs WHERE timestamp > NOW() - INTERVAL '24 hours'");
        stats.visits24h = parseInt(visits.rows[0].count);
        
        const failed = await db.query("SELECT COUNT(*) FROM security_events WHERE event_type = 'failed_login' AND timestamp > NOW() - INTERVAL '24 hours'");
        stats.failedLogins24h = parseInt(failed.rows[0].count);
        
        const suspicious = await db.query("SELECT COUNT(*) FROM security_events WHERE event_type = 'suspicious_path' AND timestamp > NOW() - INTERVAL '24 hours'");
        stats.suspiciousPaths24h = parseInt(suspicious.rows[0].count);
        
        const critical = await db.query("SELECT COUNT(*) FROM security_events WHERE severity = 'critical' AND timestamp > NOW() - INTERVAL '24 hours'");
        stats.critical24h = parseInt(critical.rows[0].count);

        const offenders = await db.query("SELECT ip, COUNT(*) as hits FROM security_events WHERE timestamp > NOW() - INTERVAL '24 hours' GROUP BY ip ORDER BY hits DESC LIMIT 5");
        stats.topOffenders = offenders.rows;
        
        res.json(stats);
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

router.get('/ops-events', authenticateOps, async (req, res) => {
    try {
        const result = await db.query('SELECT * FROM security_events ORDER BY timestamp DESC LIMIT 100');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

module.exports = router;
