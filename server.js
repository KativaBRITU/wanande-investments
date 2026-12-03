const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const { accessLogger } = require('./ops-logger');
require('dotenv').config();

const app = express();

// Trust the proxy (Render/Railway/Cloudflare)
app.set('trust proxy', 1);

// Security & Middleware
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());

// Serve static files
app.use(express.static(path.join(__dirname)));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Rate Limiting
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 1000,
    message: 'Too many requests from this IP, please try again later.'
});
app.use(limiter);
app.use(accessLogger);

// API routes
const authRoutes = require('./routes');
app.use('/api/auth', authRoutes);

// ---- PUBLIC PAGES ----
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'gallery.html')));
app.get('/gallery', (req, res) => res.sendFile(path.join(__dirname, 'gallery.html')));
app.get('/services', (req, res) => res.sendFile(path.join(__dirname, 'services.html')));
app.get('/about', (req, res) => res.sendFile(path.join(__dirname, 'about.html')));
app.get('/contact', (req, res) => res.sendFile(path.join(__dirname, 'contact.html')));
app.get('/privacy', (req, res) => res.sendFile(path.join(__dirname, 'privacy.html')));

// ---- ADMIN PAGES ----
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin-login.html')));
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/forgot-password', (req, res) => res.sendFile(path.join(__dirname, 'forgot-password.html')));
app.get('/reset-password', (req, res) => res.sendFile(path.join(__dirname, 'reset-password.html')));

// ---- OPS CONSOLE ----
app.get('/ops-7721', (req, res) => res.sendFile(path.join(__dirname, 'ops-login.html')));
app.get('/ops-7721/console', (req, res) => res.sendFile(path.join(__dirname, 'ops-console.html')));

// 404 Handler
app.use((req, res) => {
    res.status(404).sendFile(path.join(__dirname, '404.html'));
});

// Start Server
const PORT = process.env.PORT || 3000;
const server = app.listen(PORT, '0.0.0.0', () => {
    console.log('Server running on port ' + PORT);
    console.log('Public site:  http://localhost:' + PORT + '/');
    console.log('Admin login:  http://localhost:' + PORT + '/admin');
    console.log('Ops Console:  http://localhost:' + PORT + '/ops-7721');
});

server.timeout = 300000; 