const db = require('./database');

const SUSPICIOUS_PATHS = ['/wp-admin', '/wp-login', '/wp-config', '/xmlrpc.php', '/.env', '/.git', '/.aws', '/config.php', '/phpmyadmin', '/admin.php', '/administrator', '/backup', '/.htaccess', '/vendor/phpunit', '/cgi-bin', '/shell', '/eval', '/wp-content'];
const SUSPICIOUS_AGENTS = ['sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'python-requests', 'curl/', 'wget/', 'scrapy', 'go-http-client', 'postman'];

function isSuspiciousPath(path) { const lower = (path || '').toLowerCase(); return SUSPICIOUS_PATHS.some(p => lower.startsWith(p)); }
function isSuspiciousAgent(ua) { const lower = (ua || '').toLowerCase(); return SUSPICIOUS_AGENTS.some(a => lower.includes(a)); }

function accessLogger(req, res, next) {
    if (req.path === '/favicon.ico') return next();
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip || 'unknown';
    const ua = req.headers['user-agent'] || '';

    res.on('finish', () => {
        db.query('INSERT INTO access_logs (ip, method, path, status_code, user_agent) VALUES ($1, $2, $3, $4, $5)', [ip, req.method, req.path, res.statusCode, ua.slice(0, 300)]).catch(e => console.error(e));

        if (isSuspiciousPath(req.path)) {
            db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['suspicious_path', ip, `Tried: ${req.method} ${req.path}`, 'high', ua.slice(0, 300)]).catch(e => console.error(e));
        }
        if (isSuspiciousAgent(ua)) {
            db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['malicious_bot', ip, `Agent: ${ua.slice(0, 150)}`, 'critical', ua.slice(0, 300)]).catch(e => console.error(e));
        }
        if (res.statusCode === 429) {
            db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['rate_limit_hit', ip, `Path: ${req.path}`, 'high', ua.slice(0, 300)]).catch(e => console.error(e));
        }
    });
    next();
}

function logFailedLogin(ip, email, ua) {
    db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['failed_login', ip, `Email: ${email || 'unknown'}`, 'medium', ua || 'unknown']).catch(e => console.error(e));
    
    db.query("SELECT COUNT(*) as c FROM security_events WHERE event_type = 'failed_login' AND ip = $1 AND timestamp > NOW() - INTERVAL '10 minutes'", [ip]).then(result => {
        if (parseInt(result.rows[0].c) >= 5) {
            db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['brute_force', ip, '5 failed logins in 10 min', 'critical', ua || 'unknown']).catch(e => console.error(e));
        }
    }).catch(e => console.error(e));
}

function logSuccessfulLogin(ip, email, ua) {
    db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['login_success', ip, `User: ${email}`, 'low', ua || 'unknown']).catch(e => console.error(e));
}

function logSpamAttempt(ip, ua) {
    db.query('INSERT INTO security_events (event_type, ip, details, severity, user_agent) VALUES ($1, $2, $3, $4, $5)', ['spam_bot_blocked', ip, 'Filled honeypot field', 'medium', ua || 'unknown']).catch(e => console.error(e));
}

module.exports = { accessLogger, logFailedLogin, logSuccessfulLogin, logSpamAttempt };