const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env'), override: true });
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const { pool, adminPool } = require('./db');
const { runBackup } = require('./backup');
const { DDC_CATEGORIES, DDC_BOOKS } = require('./ddc-books');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
// เปิด HTTPS โดยตรงเมื่อระบุไฟล์ใบรับรอง TLS (ไม่ตั้งก็รัน HTTP ได้ตามเดิม)
const HTTPS_KEY_PATH = process.env.HTTPS_KEY_PATH || '';
const HTTPS_CERT_PATH = process.env.HTTPS_CERT_PATH || '';
const HTTPS_ENABLED = !!(HTTPS_KEY_PATH && HTTPS_CERT_PATH);
const FINE_PER_DAY = 5;
const MAX_ACTIVE_LOANS = 5;
const DEFAULT_LOAN_DAYS = 14;

/* ---------------- Security settings ---------------- */
const BCRYPT_ROUNDS = 12;
const MAX_LOGIN_FAILS = 5;
const LOCK_MINUTES = 15;
const CAPTCHA_AFTER_FAILS = 3;
const IP_FAIL_LIMIT = 20;
const IP_WINDOW_MINUTES = 15;
const SESSION_TTL_MS = 1000 * 60 * 60 * 8;
const SESSION_IDLE_MS = 1000 * 60 * 30;
const COOKIE_NAME = 'library.sid';
// ใช้เทียบเวลาเมื่อไม่พบอีเมล เพื่อไม่ให้เดาได้ว่ามีบัญชีอยู่หรือไม่
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing-only', BCRYPT_ROUNDS);

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra || null;
  }
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function hashUa(req) {
  return crypto.createHash('sha256').update(String(req.get('user-agent') || '')).digest('hex');
}

function getClientIp(req) {
  return String(req.ip || (req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '');
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => req.session.regenerate((err) => (err ? reject(err) : resolve())));
}

function saveSession(req) {
  return new Promise((resolve, reject) => req.session.save((err) => (err ? reject(err) : resolve())));
}

// ยกเลิกเซสชันทั้งหมดของผู้ใช้ (เช่น หลังเปลี่ยนบทบาท รีเซ็ตรหัสผ่าน หรือลบผู้ใช้)
async function revokeUserSessions(userId, exceptSid) {
  try {
    if (exceptSid) {
      await pool.query('DELETE FROM "session" WHERE sess #>> \'{user,id}\' = $1 AND sid <> $2', [String(userId), exceptSid]);
    } else {
      await pool.query('DELETE FROM "session" WHERE sess #>> \'{user,id}\' = $1', [String(userId)]);
    }
  } catch (err) {
    console.error('[revoke-session]', err.message);
  }
}

// ตรวจเซสชัน: ต้องมีผู้ใช้, user-agent ต้องตรงกับตอน login และไม่หมดอายุจากการไม่ใช้งาน
function sessionProblem(req) {
  const s = req.session;
  if (!s || !s.user) return { status: 401, message: 'กรุณาเข้าสู่ระบบ' };
  if (s.uaHash && s.uaHash !== hashUa(req)) {
    return { status: 401, message: 'เซสชันไม่ถูกต้อง กรุณาเข้าสู่ระบบใหม่', destroy: true };
  }
  if (s.lastSeen && Date.now() - s.lastSeen > SESSION_IDLE_MS) {
    return { status: 401, message: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่', destroy: true };
  }
  s.lastSeen = Date.now();
  return null;
}

function denySession(req, res, problem) {
  logSecurity(req, 'unauthorized_access', 'warning', { reason: problem.message });
  const send = () => res.status(problem.status).json({ error: problem.message });
  if (problem.destroy && req.session) {
    req.session.destroy(() => {
      res.clearCookie(COOKIE_NAME);
      send();
    });
  } else send();
}

function requireAuth(req, res, next) {
  const problem = sessionProblem(req);
  if (problem) return denySession(req, res, problem);
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    const problem = sessionProblem(req);
    if (problem) return denySession(req, res, problem);
    if (!roles.includes(req.session.user.role)) {
      logSecurity(req, 'forbidden_access', 'warning', { role: req.session.user.role, required: roles });
      return res.status(403).json({ error: 'ไม่มีสิทธิ์ทำรายการนี้' });
    }
    next();
  };
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length < 8) return 'รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร';
  if (password.length > 72) return 'รหัสผ่านต้องไม่เกิน 72 ตัวอักษร';
  if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) return 'รหัสผ่านต้องมีทั้งตัวอักษรและตัวเลข';
  return null;
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}

// จำกัดจำนวน Request ต่อ IP/ผู้ใช้ (in-memory sliding window)
function createRateLimiter({ windowMs, max, name, byUser = false }) {
  const hits = new Map();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, 60 * 1000);
  cleanup.unref();
  return (req, res, next) => {
    const who = byUser && req.session && req.session.user ? 'u' + req.session.user.id : 'ip' + getClientIp(req);
    const key = name + '|' + who;
    const now = Date.now();
    let rec = hits.get(key);
    if (!rec || rec.reset <= now) {
      rec = { count: 0, reset: now + windowMs };
      hits.set(key, rec);
    }
    rec.count++;
    res.setHeader('X-RateLimit-Limit', String(max));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, max - rec.count)));
    if (rec.count > max) {
      res.setHeader('Retry-After', String(Math.ceil((rec.reset - now) / 1000)));
      // บันทึกเหตุการณ์เป็นตัวอย่าง (ไม่บันทึกทุกคำขอเพื่อกัน log ท่วม)
      if (rec.count === max + 1 || rec.count % 25 === 0) {
        logSecurity(req, 'rate_limited', 'warning', { limiter: name, ip: getClientIp(req) });
      }
      return res.status(429).json({ error: 'เรียกใช้งานบ่อยเกินไป กรุณาลองใหม่ภายหลัง' });
    }
    next();
  };
}

/* ---------------- Security logging & threat detection ---------------- */

// บันทึกเหตุการณ์ด้านความปลอดภัยลงตาราง security_logs (ไม่ทำให้คำขอพังถ้าบันทึกไม่สำเร็จ)
async function logSecurity(req, eventType, level, details = {}) {
  try {
    const user = req.session && req.session.user;
    const email = cleanText(details.email || (user ? user.email : '') || '', 150).toLowerCase();
    await pool.query(
      `INSERT INTO security_logs (level, event_type, user_id, email, ip, user_agent, path, method, details)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        level,
        eventType,
        user ? user.id : null,
        email || null,
        getClientIp(req),
        String(req.get('user-agent') || '').slice(0, 255),
        String(req.path || '').slice(0, 255),
        String(req.method || '').slice(0, 10),
        JSON.stringify(details),
      ]
    );
    if (level === 'critical') notifyAlert(req, eventType, details);
  } catch (err) {
    console.error('[security-log]', err.message);
  }
}

// แจ้งเตือนเหตุวิกฤตออกไปยัง Webhook หากตั้งค่า ALERT_WEBHOOK_URL ไว้
function notifyAlert(req, eventType, details) {
  const url = process.env.ALERT_WEBHOOK_URL;
  if (!url) return;
  const payload = JSON.stringify({
    text: `[แจ้งเตือนความปลอดภัย] ${eventType} จาก IP ${getClientIp(req)} — ${JSON.stringify(details)}`,
  });
  fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: payload,
    signal: AbortSignal.timeout(5000),
  }).catch(() => {});
}

// รูปแบบที่บ่งชี้ความพยายามโจมตี (SQL Injection / XSS / Path Traversal / Command Injection)
const ATTACK_PATTERNS = [
  { name: 'SQL Injection', re: /(?:'|")\s*(?:or|and)\s+(?:'|"|\d)|union\s+select|;\s*drop\s+table|'\s*--/i },
  { name: 'XSS', re: /<\s*script\b|<\s*[a-z][^>]*\bon(?:error|load|click|mouseover)\s*=|javascript\s*:/i },
  { name: 'Path Traversal', re: /\.\.[\/\\]|%2e%2e/i },
  { name: 'Command Injection', re: /;\s*(?:rm|cat|ls|wget|curl|nc)\s|\$\([^)]*\)/i },
];

const blockedIps = new Map(); // ip -> เวลาหมดการระงับ
const attackHits = new Map(); // ip -> { count, reset }

// ตรวจจับและบันทึกพฤติกรรมน่าสงสัย/การโจมตี และระงับ IP ที่โจมตีซ้ำ
function suspiciousActivityGuard(req, res, next) {
  const ip = getClientIp(req);
  const now = Date.now();
  const until = blockedIps.get(ip);
  if (until) {
    if (until > now) {
      return res.status(429).json({ error: 'ถูกระงับการใช้งานชั่วคราวเนื่องจากพฤติกรรมที่น่าสงสัย กรุณาลองใหม่ภายหลัง' });
    }
    blockedIps.delete(ip);
  }
  if (String(req.path || '').startsWith('/api/')) {
    let rawUrl = String(req.originalUrl || '');
    try {
      rawUrl = decodeURIComponent(rawUrl);
    } catch {
      /* ใช้ค่าเดิม */
    }
    let payload = rawUrl;
    try {
      if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) payload += ' ' + JSON.stringify(req.body);
    } catch {
      /* ignore */
    }
    for (const pattern of ATTACK_PATTERNS) {
      if (pattern.re.test(payload)) {
        logSecurity(req, 'attack_detected', 'critical', { attack: pattern.name, target: req.path, method: req.method });
        let hit = attackHits.get(ip);
        if (!hit || hit.reset <= now) {
          hit = { count: 0, reset: now + 15 * 60 * 1000 };
          attackHits.set(ip, hit);
        }
        hit.count++;
        if (hit.count >= 3) {
          blockedIps.set(ip, now + 15 * 60 * 1000);
          logSecurity(req, 'ip_blocked', 'critical', { reason: 'พยายามโจมตีซ้ำหลายครั้ง', attack: pattern.name });
        }
        break;
      }
    }
  }
  next();
}

const apiLimiter = createRateLimiter({ windowMs: 5 * 60 * 1000, max: 400, name: 'api' });
const writeLimiter = createRateLimiter({ windowMs: 5 * 60 * 1000, max: 150, name: 'write', byUser: true });
const loginLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 40, name: 'login' });
const registerLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 10, name: 'register' });
const captchaLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 150, name: 'captcha' });

function cleanText(value, max = 255) {
  if (typeof value !== 'string') return '';
  // ลบอักขระควบคุม (control characters) และตัดช่องว่างส่วนเกิน
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\u0000-\u001F\u007F]/g, ' ').trim().slice(0, max);
}

function toNullableId(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  return Number.isInteger(n) && n > 0 && n <= 2147483647 ? n : null;
}

// ตรวจรหัสใน URL/:id ต้องเป็นจำนวนเต็มบวก ป้องกันค่าผิดรูปแบบและ IDOR โดยอ้อม
function parseId(value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 2147483647) throw new HttpError(400, 'รหัสอ้างอิงไม่ถูกต้อง');
  return n;
}

function toNullableIsbn(value) {
  if (value === undefined || value === null) return null;
  const s = cleanText(value, 32);
  if (s === '') return null;
  if (!/^[0-9Xx-]{5,32}$/.test(s)) throw new HttpError(400, 'ISBN ไม่ถูกต้อง (ใช้ตัวเลข ตัว X หรือเครื่องหมาย - เท่านั้น)');
  return s;
}

// เลขดิวอี้: 3 หลัก (000-900) และเติมทศนิยมได้ เช่น 500 หรือ 823.92
function parseDdc(value) {
  const s = cleanText(value, 20);
  if (s === '') return null;
  if (!/^[0-9]{3}(\.[0-9]+)?$/.test(s)) {
    throw new HttpError(400, 'เลขดิวอี้ต้องเป็นเลข 3 หลัก 000-900 และเติมทศนิยมได้ เช่น 500 หรือ 823.92');
  }
  return s;
}

// เลขผู้แต่ง (Cutter) แบบย่อ 3 ตัวอักษรแรกจากชื่อผู้แต่ง
function authorCutter(author) {
  const s = String(author || '').replace(/[^A-Za-z0-9\u0E00-\u0E7F]/g, '').slice(0, 3).toUpperCase();
  return s || 'X';
}

function withDdcFields(row) {
  return {
    ...row,
    ddc_class: row.ddc ? row.ddc.slice(0, 1) + '00' : null,
    call_number: row.ddc ? `${row.ddc} ${authorCutter(row.author)}` : null,
  };
}

app.disable('x-powered-by');
// ปฏิเสธการเข้าถึงไฟล์ที่ขึ้นต้นด้วยจุด เช่น .env, .git ทุกกรณี
app.use((req, res, next) => {
  let p = req.path;
  try {
    p = decodeURIComponent(p);
  } catch {
    return res.status(400).json({ error: 'คำขอไม่ถูกต้อง' });
  }
  if (p.split('/').some((seg) => seg.startsWith('.') && seg.length > 1)) {
    return res.status(404).json({ error: 'ไม่พบ' });
  }
  next();
});
if (process.env.NODE_ENV === 'production') app.set('env', 'production');
if (process.env.TRUST_PROXY === 'true') app.set('trust proxy', 1);

// Security headers (CSP, clickjacking, MIME sniffing, referrer)
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('X-Download-Options', 'noopen');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  const csp =
    "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" +
    (req.secure ? "; upgrade-insecure-requests" : '');
  res.setHeader('Content-Security-Policy', csp);
  if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  // ไม่ให้เบราว์เซอร์หรือ proxy เก็บหน้าเว็บ/ข้อมูล API ไว้ในแคช
  if (req.path.startsWith('/api/') || req.path === '/' || req.path === '/login' || req.path.endsWith('.html')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});

// บังคับ HTTPS เมื่อตั้งค่า FORCE_HTTPS=true (สำหรับ production ที่มี reverse proxy)
app.use((req, res, next) => {
  if (process.env.FORCE_HTTPS !== 'true' || req.secure) return next();
  if (req.method === 'GET' && !req.path.startsWith('/api/')) {
    const host = String(req.get('host') || '');
    if (!/^[A-Za-z0-9.\-:\[\]]+$/.test(host)) return res.status(400).send('Bad Request');
    return res.redirect(301, 'https://' + host + req.originalUrl);
  }
  return res.status(403).json({ error: 'ต้องใช้การเชื่อมต่อแบบ HTTPS เท่านั้น' });
});

// ป้องกัน Directory Traversal: ปฏิเสธ path ที่มี .., backslash หรือ null byte
app.use((req, res, next) => {
  let p = req.path;
  try {
    p = decodeURIComponent(p);
  } catch {
    return res.status(400).json({ error: 'คำขอไม่ถูกต้อง' });
  }
  if (p.includes('\0') || p.includes('\\') || p.split('/').includes('..')) {
    return res.status(400).json({ error: 'คำขอไม่ถูกต้อง' });
  }
  next();
});

// ไม่รับการอัปโหลดไฟล์ และรับเฉพาะ JSON สำหรับคำขอที่ส่งข้อมูล
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
    const ct = String(req.headers['content-type'] || '');
    if (ct.includes('multipart/form-data')) return res.status(415).json({ error: 'ไม่อนุญาตให้อัปโหลดไฟล์' });
    if (ct && !ct.includes('application/json')) return res.status(415).json({ error: 'รองรับเฉพาะข้อมูลแบบ JSON' });
  }
  next();
});

app.use(express.json({ limit: '100kb', strict: true }));
app.use((req, res, next) => {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) req.body = {};
  next();
});

app.use(
  session({
    name: COOKIE_NAME,
    store: new PgSession({ pool, tableName: 'session', createTableIfMissing: false }),
    // ถ้าไม่ตั้ง SESSION_SECRET ในโหมด dev ให้สุ่มใหม่ทุกครั้งที่เริ่มระบบ กันการปลอม cookie
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    proxy: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      // บังคับ Secure cookie อัตโนมัติเมื่อรันใน production
      secure: process.env.COOKIE_SECURE === 'true' || process.env.NODE_ENV === 'production' || HTTPS_ENABLED,
      maxAge: SESSION_TTL_MS,
      path: '/',
    },
  })
);

// ตรวจจับ IP ที่ถูกระงับและพฤติกรรมการโจมตี
app.use(suspiciousActivityGuard);

// CSRF protection: ทุกคำขอที่เปลี่ยนแปลงข้อมูลต้องมีโทเคนใน header X-CSRF-Token ที่ตรงกับ session
function ensureCsrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  return req.session.csrfToken;
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

app.use((req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (origin) {
    let originHost = '';
    try {
      originHost = new URL(origin).host;
    } catch {
      originHost = '';
    }
    if (originHost !== req.get('host')) return res.status(403).json({ error: 'คำขอไม่ได้รับอนุญาต (CSRF)' });
  }
  const token = String(req.get('x-csrf-token') || '');
  const expected = req.session && req.session.csrfToken;
  if (!expected || !safeEqual(token, expected)) {
    logSecurity(req, 'csrf_failed', 'warning', { path: req.path, method: req.method });
    return res.status(403).json({ error: 'โทเคนความปลอดภัยไม่ถูกต้อง กรุณารีเฟรชหน้าเว็บ' });
  }
  next();
});

// จำกัดจำนวน Request ทั้งหมดของ API
app.use('/api', apiLimiter);
// จำกัดการเขียนข้อมูล (POST/PUT/DELETE) ต่อผู้ใช้
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return writeLimiter(req, res, next);
  next();
});

app.get('/api/auth/csrf', (req, res) => {
  res.json({ csrfToken: ensureCsrfToken(req) });
});

/* ---------------- Auth ---------------- */

const CAPTCHA_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function makeCaptchaCode(length = 5) {
  let code = '';
  for (let i = 0; i < length; i++) code += CAPTCHA_CHARS[crypto.randomInt(CAPTCHA_CHARS.length)];
  return code;
}

// วาดรหัสยืนยันเป็นรูป SVG พร้อมเส้นรบกวนและตัวอักษรเอียง
function captchaSvg(code) {
  const colors = ['#1f6f5c', '#b45309', '#be123c', '#4338ca', '#0f766e', '#7c3aed'];
  const W = 168;
  const H = 54;
  let noise = '';
  for (let i = 0; i < 7; i++) {
    const x1 = crypto.randomInt(W), y1 = crypto.randomInt(H), x2 = crypto.randomInt(W), y2 = crypto.randomInt(H);
    noise += `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${colors[crypto.randomInt(colors.length)]}" stroke-width="1.4" opacity="0.35"/>`;
  }
  let chars = '';
  for (let i = 0; i < code.length; i++) {
    const x = 24 + i * 29 + crypto.randomInt(5);
    const y = 34 + crypto.randomInt(9) - 4;
    const rot = crypto.randomInt(41) - 20;
    const color = colors[crypto.randomInt(colors.length)];
    chars += `<text x="${x}" y="${y}" font-family="'Courier New',monospace" font-size="30" font-weight="700" fill="${color}" transform="rotate(${rot} ${x} ${y})">${code[i]}</text>`;
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="${W}" height="${H}" rx="10" fill="#fbf3e2"/>${noise}${chars}</svg>`;
}

app.get('/api/auth/captcha', captchaLimiter, (req, res) => {
  const code = makeCaptchaCode();
  req.session.captcha = code;
  req.session.captchaAt = Date.now();
  res.set('Cache-Control', 'no-store');
  res.type('image/svg+xml').send(captchaSvg(code));
});

app.post(
  '/api/auth/register',
  registerLimiter,
  wrap(async (req, res) => {
    const name = cleanText(req.body.name, 100);
    const email = cleanText(req.body.email, 150).toLowerCase();
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const captcha = cleanText(req.body.captcha, 10).toUpperCase();
    const expected = req.session.captcha;
    if (!expected || !captcha || !safeEqual(captcha, expected)) throw new HttpError(400, 'รหัสยืนยันไม่ถูกต้อง กรุณาลองใหม่');
    if (Date.now() - (req.session.captchaAt || 0) > 5 * 60 * 1000) {
      delete req.session.captcha;
      throw new HttpError(400, 'รหัสยืนยันหมดอายุ กรุณาขอรหัสใหม่');
    }
    delete req.session.captcha;
    delete req.session.captchaAt;
    if (!name) throw new HttpError(400, 'กรุณากรอกชื่อ');
    if (!isValidEmail(email)) throw new HttpError(400, 'อีเมลไม่ถูกต้อง');
    const passError = validatePassword(password);
    if (passError) throw new HttpError(400, passError);

    const exists = await pool.query('SELECT 1 FROM users WHERE email = $1', [email]);
    if (exists.rowCount > 0) throw new HttpError(409, 'อีเมลนี้ถูกใช้แล้ว');

    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const result = await pool.query(
      "INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, 'member') RETURNING id, name, email, role",
      [name, email, hash]
    );
    const user = result.rows[0];
    // ออก session ใหม่หลังสมัครสำเร็จ กัน Session Fixation
    await regenerateSession(req);
    req.session.user = user;
    req.session.uaHash = hashUa(req);
    req.session.lastSeen = Date.now();
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    await saveSession(req);
    await logSecurity(req, 'register_success', 'info', { email });
    res.status(201).json({ ...user, csrfToken: req.session.csrfToken });
  })
);

function isLockedNow(row) {
  return !!(row && row.locked_until && new Date(row.locked_until).getTime() > Date.now());
}

// บันทึกการเข้าสู่ระบบผิด และล็อกบัญชีชั่วคราวเมื่อผิดเกินกำหนด
async function recordLoginFailure(email, ip) {
  await pool.query('INSERT INTO login_logs (email, ip, success) VALUES ($1, $2, false)', [email, ip]);
  const r = await pool.query(
    `INSERT INTO login_locks (email, failed_count, locked_until, updated_at)
     VALUES ($1, 1, CASE WHEN $2 <= 1 THEN now() + make_interval(mins => $3) ELSE NULL END, now())
     ON CONFLICT (email) DO UPDATE SET
       failed_count = CASE
         WHEN login_locks.locked_until IS NOT NULL AND login_locks.locked_until <= now() THEN 1
         ELSE login_locks.failed_count + 1
       END,
       locked_until = CASE
         WHEN (CASE
           WHEN login_locks.locked_until IS NOT NULL AND login_locks.locked_until <= now() THEN 1
           ELSE login_locks.failed_count + 1
         END) >= $2 THEN now() + make_interval(mins => $3)
         ELSE login_locks.locked_until
       END,
       updated_at = now()
     RETURNING failed_count, locked_until`,
    [email, MAX_LOGIN_FAILS, LOCK_MINUTES]
  );
  return r.rows[0];
}

async function verifyCaptcha(req, bodyCaptcha) {
  const expected = req.session.captcha;
  const captcha = cleanText(bodyCaptcha, 10).toUpperCase();
  const expired = Date.now() - (req.session.captchaAt || 0) > 5 * 60 * 1000;
  delete req.session.captcha;
  delete req.session.captchaAt;
  if (!expected || !captcha || expired || !safeEqual(captcha, expected)) return false;
  return true;
}

app.post(
  '/api/auth/login',
  loginLimiter,
  wrap(async (req, res) => {
    const email = cleanText(req.body.email, 150).toLowerCase();
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    if (!email || !password) throw new HttpError(400, 'กรุณากรอกอีเมลและรหัสผ่าน');
    const ip = getClientIp(req);

    // ตรวจว่าบัญชีถูกล็อกชั่วคราวอยู่หรือไม่
    const lockRes = await pool.query('SELECT failed_count, locked_until FROM login_locks WHERE email = $1', [email]);
    const lockRow = lockRes.rows[0];
    if (isLockedNow(lockRow)) {
      const mins = Math.max(1, Math.ceil((new Date(lockRow.locked_until).getTime() - Date.now()) / 60000));
      await logSecurity(req, 'login_blocked_locked', 'warning', { email, minutesLeft: mins });
      throw new HttpError(429, `บัญชีถูกล็อกชั่วคราวจากการใส่รหัสผ่านผิดหลายครั้ง กรุณาลองใหม่ใน ${mins} นาที`, { captchaRequired: true });
    }

    // จำกัดจำนวนครั้งที่ผิดต่อ IP
    const ipRes = await pool.query(
      "SELECT count(*)::int AS c FROM login_logs WHERE ip = $1 AND success = false AND created_at > now() - make_interval(mins => $2)",
      [ip, IP_WINDOW_MINUTES]
    );
    const ipFails = ipRes.rows[0].c;
    if (ipFails >= IP_FAIL_LIMIT) {
      await logSecurity(req, 'login_blocked_ip', 'critical', { email, ipFails, reason: 'พยายามเข้าสู่ระบบผิดเกินกำหนดจาก IP เดียวกัน' });
      throw new HttpError(429, `มีการพยายามเข้าสู่ระบบผิดปกติจากเครื่องนี้ กรุณาลองใหม่ภายหลัง (${IP_WINDOW_MINUTES} นาที)`);
    }
    if (ipFails === 4) {
      await logSecurity(req, 'suspicious_activity', 'critical', { email, ipFails: ipFails + 1, reason: 'เข้าสู่ระบบผิดหลายครั้งจาก IP เดียวกัน' });
    }

    // แสดง CAPTCHA เมื่อมีพฤติกรรมผิดปกติ
    const failedCount = lockRow ? lockRow.failed_count : 0;
    const captchaRequired = failedCount >= CAPTCHA_AFTER_FAILS || ipFails >= 5;
    if (captchaRequired) {
      const passed = await verifyCaptcha(req, req.body.captcha);
      if (!passed) {
        await logSecurity(req, 'captcha_failed', 'warning', { email });
        throw new HttpError(400, 'รหัสยืนยันไม่ถูกต้อง กรุณาลองใหม่', { captchaRequired: true });
      }
    }

    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const row = result.rows[0];
    // เปรียบเทียบกับ hash จำลองเมื่อไม่พบอีเมล เพื่อลดการเดาว่ามีบัญชีหรือไม่จากเวลา
    const ok = row ? await bcrypt.compare(password, row.password_hash) : (await bcrypt.compare(password, DUMMY_HASH), false);

    if (!ok) {
      const next = await recordLoginFailure(email, ip);
      const lockedNow = isLockedNow(next);
      await logSecurity(req, 'login_failed', lockedNow ? 'critical' : 'warning', {
        email,
        failedCount: next.failed_count,
        locked: lockedNow,
      });
      if (lockedNow) {
        await logSecurity(req, 'account_locked', 'critical', { email, lockMinutes: LOCK_MINUTES });
        throw new HttpError(429, `ใส่รหัสผ่านผิดเกินกำหนด บัญชีถูกล็อกชั่วคราว ${LOCK_MINUTES} นาที`, { captchaRequired: true });
      }
      throw new HttpError(401, 'อีเมลหรือรหัสผ่านไม่ถูกต้อง', { captchaRequired: true });
    }

    // ล็อกอินสำเร็จ: ล้างประวัติผิด บันทึกเวลาเข้าสู่ระบบล่าสุด และอัปเดต hash หากใช้รอบต่ำกว่าเกณฑ์
    await pool.query('DELETE FROM login_locks WHERE email = $1', [email]);
    await pool.query('INSERT INTO login_logs (email, ip, success) VALUES ($1, $2, true)', [email, ip]);
    await pool.query('UPDATE users SET last_login_at = now() WHERE id = $1', [row.id]);
    if (bcrypt.getRounds(row.password_hash) < BCRYPT_ROUNDS) {
      const newHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
      await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, row.id]);
    }

    const user = { id: row.id, name: row.name, email: row.email, role: row.role };
    // ออก session ใหม่ทุกครั้งที่เข้าสู่ระบบ กัน Session Fixation
    await regenerateSession(req);
    req.session.user = user;
    req.session.uaHash = hashUa(req);
    req.session.lastSeen = Date.now();
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    await saveSession(req);
    await logSecurity(req, 'login_success', 'info', { email, role: row.role });
    res.json({ ...user, csrfToken: req.session.csrfToken });
  })
);

app.post('/api/auth/logout', requireAuth, (req, res) => {
  logSecurity(req, 'logout', 'info', {});
  req.session.destroy(() => {
    res.clearCookie(COOKIE_NAME);
    res.json({ ok: true });
  });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json(req.session.user);
});

// ค่าเริ่มต้น: ทุก API หลังจากนี้ต้องเข้าสู่ระบบก่อน (กันลืมใส่ requireAuth ในเส้นทางใหม่)
app.use('/api', requireAuth);

/* ---------------- Categories ---------------- */

app.get(
  '/api/categories',
  requireAuth,
  wrap(async (req, res) => {
    const result = await pool.query('SELECT id, name FROM categories ORDER BY name');
    res.json(result.rows);
  })
);

app.post(
  '/api/categories',
  requireRole('admin', 'staff'),
  wrap(async (req, res) => {
    const name = cleanText(req.body.name, 100);
    if (!name) throw new HttpError(400, 'กรุณากรอกชื่อหมวดหมู่');
    const result = await pool.query('INSERT INTO categories (name) VALUES ($1) RETURNING id, name', [name]);
    await logSecurity(req, 'admin_action', 'info', { action: 'create_category', targetId: result.rows[0].id, name });
    res.status(201).json(result.rows[0]);
  })
);

// รายชื่อผู้ใช้แบบย่อ สำหรับให้บรรณารักษ์เลือกผู้ยืม
app.get(
  '/api/members',
  requireRole('admin', 'staff'),
  wrap(async (req, res) => {
    const result = await pool.query('SELECT id, name, email, role FROM users ORDER BY name');
    res.json(result.rows);
  })
);

/* ---------------- DDC (Dewey Decimal Classification) ---------------- */

app.get(
  '/api/ddc/classes',
  requireAuth,
  wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT d.code, d.name, d.name_en,
              count(b.id) FILTER (WHERE left(b.ddc, 1) = left(d.code, 1))::int AS titles
       FROM ddc_classes d LEFT JOIN books b ON true
       GROUP BY d.code, d.name, d.name_en
       ORDER BY d.code`
    );
    res.json(result.rows);
  })
);

/* ---------------- Books ---------------- */

const COVER_PALETTES = [
  ['#1f6f5c', '#f0c75e', '#0b3329'],
  ['#2563eb', '#fbbf24', '#10245e'],
  ['#b45309', '#fde68a', '#4a2404'],
  ['#7c3aed', '#f9a8d4', '#2e1065'],
  ['#be123c', '#fcd34d', '#4c0519'],
  ['#0f766e', '#a7f3d0', '#042f2e'],
  ['#4338ca', '#fda4af', '#1e1b4b'],
  ['#166534', '#bef264', '#052e16'],
];

function escXml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
}

function wrapCoverText(text, perLine = 12, maxLines = 3) {
  const s = Array.from(String(text || '').trim());
  const lines = [];
  for (let i = 0; i < s.length && lines.length < maxLines; i += perLine) {
    lines.push(s.slice(i, i + perLine).join(''));
  }
  if (s.length > perLine * maxLines) lines[maxLines - 1] = lines[maxLines - 1].slice(0, -1) + '…';
  return lines;
}

// สร้างรูปปก SVG อัตโนมัติและไม่ซ้ำกันตาม id หนังสือ (สำหรับหนังสือที่ไม่มีรูปปก)
function bookCoverSvg(id, book) {
  const n = Number(id) || 1;
  const [c1, c2, c3] = COVER_PALETTES[n % COVER_PALETTES.length];
  const variant = Math.floor(n / COVER_PALETTES.length) % 4;
  const titleLines = wrapCoverText(book.title || 'หนังสือ', 11, 3);
  const titleStart = 470 - (titleLines.length - 1) * 17;
  let shapes = '';
  if (variant === 0) {
    shapes = `<circle cx="300" cy="120" r="110" fill="${c2}" opacity=".35"/><circle cx="80" cy="330" r="90" fill="${c2}" opacity=".22"/><circle cx="240" cy="240" r="46" fill="${c2}" opacity=".5"/>`;
  } else if (variant === 1) {
    shapes = `<polygon points="0,0 400,0 0,300" fill="${c2}" opacity=".22"/><polygon points="400,600 0,600 400,330" fill="${c2}" opacity=".16"/><circle cx="200" cy="210" r="72" fill="none" stroke="${c2}" stroke-width="14" opacity=".55"/>`;
  } else if (variant === 2) {
    shapes = `<g fill="${c2}" opacity=".3"><rect x="40" y="60" width="150" height="150" rx="22" transform="rotate(14 115 135)"/><rect x="210" y="150" width="140" height="140" rx="22" transform="rotate(-12 280 220)"/></g><circle cx="150" cy="320" r="40" fill="${c2}" opacity=".55"/>`;
  } else {
    shapes = `<g stroke="${c2}" stroke-width="16" opacity=".35" fill="none"><path d="M0 140 Q100 80 200 140 T400 140"/><path d="M0 250 Q100 190 200 250 T400 250"/><path d="M0 360 Q100 300 200 360 T400 360"/></g><circle cx="290" cy="120" r="58" fill="${c2}" opacity=".5"/>`;
  }
  const titles = titleLines
    .map((line, i) => `<text x="200" y="${titleStart + i * 34}" text-anchor="middle" font-family="'Sarabun','Tahoma',sans-serif" font-size="27" font-weight="700" fill="#fff8ea">${escXml(line)}</text>`)
    .join('');
  const ddcLabel = book.ddc ? `<text x="200" y="592" text-anchor="middle" font-family="'Sarabun','Tahoma',sans-serif" font-size="15" fill="${c2}">DDC ${escXml(book.ddc)}</text>` : '';
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 600" width="400" height="600">
  <rect width="400" height="600" fill="${c1}"/>
  <rect width="400" height="600" fill="${c3}" opacity=".45"/>
  ${shapes}
  <rect x="0" y="400" width="400" height="200" fill="${c3}" opacity=".85"/>
  ${titles}
  <text x="200" y="${titleStart + titleLines.length * 34 - 2}" text-anchor="middle" font-family="'Sarabun','Tahoma',sans-serif" font-size="15" fill="${c2}">${escXml((book.author || '').slice(0, 26))}</text>
  ${ddcLabel}
</svg>`;
}

app.get(
  '/api/books/:id/cover.svg',
  requireAuth,
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const r = await pool.query('SELECT id, title, author, ddc FROM books WHERE id = $1', [id]);
    if (r.rowCount === 0) throw new HttpError(404, 'ไม่พบหนังสือ');
    res.set('Cache-Control', 'private, max-age=3600');
    res.type('image/svg+xml').send(bookCoverSvg(id, r.rows[0]));
  })
);

app.get(
  '/api/books',
  requireAuth,
  wrap(async (req, res) => {
    const q = cleanText(req.query.q, 100);
    const ddc = cleanText(req.query.ddc, 3);
    const params = [];
    const where = [];
    if (q) {
      params.push('%' + q + '%');
      where.push(`(b.title ILIKE $${params.length} OR b.author ILIKE $${params.length} OR COALESCE(b.isbn, '') ILIKE $${params.length} OR COALESCE(b.ddc, '') ILIKE $${params.length} OR COALESCE(c.name, '') ILIKE $${params.length})`);
    }
    if (/^[0-9]$/.test(ddc)) {
      params.push(ddc);
      where.push(`left(b.ddc, 1) = $${params.length}`);
    }
    const result = await pool.query(
      `SELECT b.id, b.title, b.author, b.isbn, b.ddc, b.cover_url, b.category_id, c.name AS category_name,
              b.total_copies, b.available_copies, b.created_at
       FROM books b LEFT JOIN categories c ON c.id = b.category_id
       ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
       ORDER BY (b.ddc IS NULL), b.ddc::numeric NULLS LAST, b.id DESC
       LIMIT 500`,
      params
    );
    res.json(result.rows.map(withDdcFields));
  })
);

app.post(
  '/api/books',
  requireRole('admin', 'staff'),
  wrap(async (req, res) => {
    const title = cleanText(req.body.title, 255);
    const author = cleanText(req.body.author, 255);
    const isbn = toNullableIsbn(req.body.isbn);
    const ddc = parseDdc(req.body.ddc);
    const categoryId = toNullableId(req.body.category_id);
    const total = Number(req.body.total_copies);
    if (!title) throw new HttpError(400, 'กรุณากรอกชื่อหนังสือ');
    if (!author) throw new HttpError(400, 'กรุณากรอกชื่อผู้แต่ง');
    if (!Number.isInteger(total) || total < 0 || total > 10000) throw new HttpError(400, 'จำนวนเล่มไม่ถูกต้อง');

    const result = await pool.query(
      `INSERT INTO books (title, author, isbn, ddc, category_id, total_copies, available_copies)
       VALUES ($1, $2, $3, $4, $5, $6, $6) RETURNING *`,
      [title, author, isbn, ddc, categoryId, total]
    );
    await logSecurity(req, 'admin_action', 'info', { action: 'create_book', targetId: result.rows[0].id, title });
    res.status(201).json(withDdcFields(result.rows[0]));
  })
);

app.put(
  '/api/books/:id',
  requireRole('admin', 'staff'),
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const title = cleanText(req.body.title, 255);
    const author = cleanText(req.body.author, 255);
    const isbn = toNullableIsbn(req.body.isbn);
    const ddc = parseDdc(req.body.ddc);
    const categoryId = toNullableId(req.body.category_id);
    const total = Number(req.body.total_copies);
    if (!title) throw new HttpError(400, 'กรุณากรอกชื่อหนังสือ');
    if (!author) throw new HttpError(400, 'กรุณากรอกชื่อผู้แต่ง');
    if (!Number.isInteger(total) || total < 0 || total > 10000) throw new HttpError(400, 'จำนวนเล่มไม่ถูกต้อง');

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const current = await client.query('SELECT * FROM books WHERE id = $1 FOR UPDATE', [id]);
      if (current.rowCount === 0) throw new HttpError(404, 'ไม่พบหนังสือ');
      const borrowed = current.rows[0].total_copies - current.rows[0].available_copies;
      if (total < borrowed) throw new HttpError(400, `จำนวนเล่มต้องไม่น้อยกว่าที่ถูกยืมอยู่ (${borrowed} เล่ม)`);

      const result = await client.query(
        `UPDATE books SET title = $1, author = $2, isbn = $3, ddc = $4, category_id = $5,
                total_copies = $6, available_copies = $7
         WHERE id = $8 RETURNING *`,
        [title, author, isbn, ddc, categoryId, total, total - borrowed, id]
      );
      await client.query('COMMIT');
      await logSecurity(req, 'admin_action', 'info', { action: 'update_book', targetId: id, title });
      res.json(withDdcFields(result.rows[0]));
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  })
);

app.delete(
  '/api/books/:id',
  requireRole('admin', 'staff'),
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const loans = await pool.query('SELECT count(*)::int AS c FROM loans WHERE book_id = $1', [id]);
    if (loans.rows[0].c > 0) throw new HttpError(409, 'ลบไม่ได้ เพราะหนังสือเล่มนี้มีประวัติการยืม');
    const result = await pool.query('DELETE FROM books WHERE id = $1 RETURNING id', [id]);
    if (result.rowCount === 0) throw new HttpError(404, 'ไม่พบหนังสือ');
    await logSecurity(req, 'admin_action', 'info', { action: 'delete_book', targetId: id });
    res.json({ ok: true });
  })
);

/* ---------------- Users ---------------- */

app.get(
  '/api/users',
  requireRole('admin'),
  wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT u.id, u.name, u.email, u.role, u.created_at, u.last_login_at,
              (SELECT count(*)::int FROM loans l WHERE l.user_id = u.id AND l.returned_at IS NULL) AS active_loans,
              COALESCE(ll.failed_count, 0) AS failed_attempts,
              ll.locked_until
       FROM users u
       LEFT JOIN login_locks ll ON ll.email = u.email
       ORDER BY u.id`
    );
    res.json(result.rows);
  })
);

app.post(
  '/api/users',
  requireRole('admin'),
  wrap(async (req, res) => {
    const name = cleanText(req.body.name, 100);
    const email = cleanText(req.body.email, 150).toLowerCase();
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const role = ['admin', 'staff', 'member'].includes(req.body.role) ? req.body.role : 'member';
    if (!name) throw new HttpError(400, 'กรุณากรอกชื่อ');
    if (!isValidEmail(email)) throw new HttpError(400, 'อีเมลไม่ถูกต้อง');
    const passError = validatePassword(password);
    if (passError) throw new HttpError(400, passError);

    const exists = await pool.query('SELECT 1 FROM users WHERE email = $1', [email]);
    if (exists.rowCount > 0) throw new HttpError(409, 'อีเมลนี้ถูกใช้แล้ว');

    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const result = await pool.query(
      'INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id, name, email, role',
      [name, email, hash, role]
    );
    await logSecurity(req, 'admin_action', 'info', { action: 'create_user', targetId: result.rows[0].id, email, role });
    res.status(201).json(result.rows[0]);
  })
);

app.put(
  '/api/users/:id',
  requireRole('admin'),
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const target = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
    if (target.rowCount === 0) throw new HttpError(404, 'ไม่พบผู้ใช้');

    const name = req.body.name !== undefined ? cleanText(req.body.name, 100) : target.rows[0].name;
    const role = req.body.role !== undefined ? req.body.role : target.rows[0].role;
    if (!name) throw new HttpError(400, 'กรุณากรอกชื่อ');
    if (!['admin', 'staff', 'member'].includes(role)) throw new HttpError(400, 'บทบาทไม่ถูกต้อง');
    if (id === req.session.user.id && role !== 'admin') throw new HttpError(400, 'ไม่สามารถลดสิทธิ์ตัวเองได้');

    let hash = target.rows[0].password_hash;
    let passwordChanged = false;
    if (req.body.password !== undefined && req.body.password !== '') {
      const passError = validatePassword(req.body.password);
      if (passError) throw new HttpError(400, passError);
      hash = await bcrypt.hash(req.body.password, BCRYPT_ROUNDS);
      passwordChanged = true;
    }

    const result = await pool.query(
      'UPDATE users SET name = $1, role = $2, password_hash = $3 WHERE id = $4 RETURNING id, name, email, role',
      [name, role, hash, id]
    );
    // เปลี่ยนบทบาทหรือรหัสผ่านแล้ว ต้องยกเลิกเซสชันเดิมของผู้ใช้นั้นทันที
    if (role !== target.rows[0].role || passwordChanged) {
      await revokeUserSessions(id, id === req.session.user.id ? req.sessionID : null);
      await logSecurity(req, 'admin_action', 'info', {
        action: 'update_user',
        targetId: id,
        roleChanged: role !== target.rows[0].role,
        passwordChanged,
      });
    }
    res.json(result.rows[0]);
  })
);

app.delete(
  '/api/users/:id',
  requireRole('admin'),
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    if (id === req.session.user.id) throw new HttpError(400, 'ไม่สามารถลบตัวเองได้');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const u = await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [id]);
      if (u.rowCount === 0) throw new HttpError(404, 'ไม่พบผู้ใช้');
      const active = await client.query('SELECT count(*)::int AS c FROM loans WHERE user_id = $1 AND returned_at IS NULL', [id]);
      if (active.rows[0].c > 0) throw new HttpError(409, 'ลบไม่ได้ เพราะผู้ใช้มีหนังสือยืมค้างอยู่');
      // กันข้อมูลประวัติการยืมสูญหายจากการลบผู้ใช้ (FK เป็น ON DELETE CASCADE)
      const history = await client.query('SELECT count(*)::int AS c FROM loans WHERE user_id = $1', [id]);
      if (history.rows[0].c > 0) throw new HttpError(409, 'ลบไม่ได้ เพราะผู้ใช้มีประวัติการยืม');
      await client.query('DELETE FROM users WHERE id = $1', [id]);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
    await revokeUserSessions(id);
    await logSecurity(req, 'admin_action', 'info', { action: 'delete_user', targetId: id });
    res.json({ ok: true });
  })
);

/* ---------------- Loans ---------------- */

app.get(
  '/api/loans',
  requireAuth,
  wrap(async (req, res) => {
    const params = [];
    const where = [];
    if (req.session.user.role === 'member') {
      params.push(req.session.user.id);
      where.push(`l.user_id = $${params.length}`);
    } else if (toNullableId(req.query.user_id)) {
      params.push(Number(req.query.user_id));
      where.push(`l.user_id = $${params.length}`);
    }
    const status = req.query.status;
    if (status === 'active') where.push('l.returned_at IS NULL');
    else if (status === 'overdue') where.push('l.returned_at IS NULL AND l.due_at < now()');
    else if (status === 'returned') where.push('l.returned_at IS NOT NULL');

    const q = cleanText(req.query.q, 100);
    if (q) {
      params.push('%' + q + '%');
      where.push(`(b.title ILIKE $${params.length} OR u.name ILIKE $${params.length} OR u.email ILIKE $${params.length})`);
    }

    const result = await pool.query(
      `SELECT l.id, l.book_id, l.user_id, l.borrowed_at, l.due_at, l.returned_at,
              b.title AS book_title, b.author AS book_author,
              u.name AS user_name, u.email AS user_email,
              GREATEST(0, CEIL(EXTRACT(EPOCH FROM (COALESCE(l.returned_at, now()) - l.due_at)) / 86400))::int AS overdue_days
       FROM loans l
       JOIN books b ON b.id = l.book_id
       JOIN users u ON u.id = l.user_id
       ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
       ORDER BY (l.returned_at IS NULL) DESC, l.id DESC
       LIMIT 300`,
      params
    );
    res.json(result.rows.map((r) => ({ ...r, fine: r.overdue_days * FINE_PER_DAY })));
  })
);

app.post(
  '/api/loans',
  requireAuth,
  wrap(async (req, res) => {
    const bookId = toNullableId(req.body.book_id);
    if (!bookId) throw new HttpError(400, 'กรุณาเลือกหนังสือ');

    const isStaff = ['admin', 'staff'].includes(req.session.user.role);
    // สมาชิกยืมได้เฉพาะบัญชีตัวเองเท่านั้น (กัน IDOR) และตรวจรหัสผู้ใช้ที่ส่งมาให้ถูกต้อง
    let userId = req.session.user.id;
    if (isStaff && req.body.user_id !== undefined && req.body.user_id !== null && req.body.user_id !== '') {
      userId = parseId(req.body.user_id);
    }

    let days = Number(req.body.days);
    if (!Number.isInteger(days) || days < 1) days = DEFAULT_LOAN_DAYS;
    days = Math.min(days, 60);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // ล็อกแถวผู้ใช้กันการยืมซ้อนกันจนเกินจำนวนสูงสุด และกันการลบผู้ใช้ระหว่างยืม
      const u = await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [userId]);
      if (u.rowCount === 0) throw new HttpError(404, 'ไม่พบผู้ใช้');
      const active = await client.query(
        'SELECT count(*)::int AS c FROM loans WHERE user_id = $1 AND returned_at IS NULL',
        [userId]
      );
      if (active.rows[0].c >= MAX_ACTIVE_LOANS) {
        throw new HttpError(400, `ผู้ใช้ยืมค้างได้สูงสุด ${MAX_ACTIVE_LOANS} เล่ม`);
      }
      const book = await client.query('SELECT * FROM books WHERE id = $1 FOR UPDATE', [bookId]);
      if (book.rowCount === 0) throw new HttpError(404, 'ไม่พบหนังสือ');
      if (book.rows[0].available_copies < 1) throw new HttpError(400, 'หนังสือไม่ว่างให้ยืม');

      await client.query('UPDATE books SET available_copies = available_copies - 1 WHERE id = $1', [bookId]);
      const loan = await client.query(
        `INSERT INTO loans (book_id, user_id, due_at)
         VALUES ($1, $2, now() + make_interval(days => $3))
         RETURNING *`,
        [bookId, userId, days]
      );
      await client.query('COMMIT');
      await logSecurity(req, 'admin_action', 'info', { action: 'create_loan', loanId: loan.rows[0].id, bookId, userId });
      res.status(201).json(loan.rows[0]);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  })
);

app.post(
  '/api/loans/:id/return',
  requireAuth,
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const loan = await client.query('SELECT * FROM loans WHERE id = $1 FOR UPDATE', [id]);
      if (loan.rowCount === 0) throw new HttpError(404, 'ไม่พบรายการยืม');
      if (loan.rows[0].returned_at) throw new HttpError(400, 'รายการนี้คืนแล้ว');
      if (req.session.user.role === 'member' && loan.rows[0].user_id !== req.session.user.id) {
        throw new HttpError(403, 'ไม่มีสิทธิ์ทำรายการนี้');
      }
      const updated = await client.query(
        'UPDATE loans SET returned_at = now() WHERE id = $1 RETURNING *, GREATEST(0, CEIL(EXTRACT(EPOCH FROM (now() - due_at)) / 86400))::int AS overdue_days',
        [id]
      );
      await client.query(
        'UPDATE books SET available_copies = LEAST(total_copies, available_copies + 1) WHERE id = $1',
        [loan.rows[0].book_id]
      );
      await client.query('COMMIT');
      const row = updated.rows[0];
      await logSecurity(req, 'admin_action', 'info', { action: 'return_loan', loanId: id, fine: row.overdue_days * FINE_PER_DAY });
      res.json({ ...row, fine: row.overdue_days * FINE_PER_DAY });
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  })
);

/* ---------------- Security monitoring (admin only) ---------------- */

app.get(
  '/api/security/summary',
  requireRole('admin'),
  wrap(async (req, res) => {
    const stats = await pool.query(
      `SELECT
         (SELECT count(*)::int FROM security_logs WHERE event_type = 'login_success' AND created_at > now() - interval '24 hours') AS logins_24h,
         (SELECT count(*)::int FROM security_logs WHERE event_type = 'login_failed' AND created_at > now() - interval '24 hours') AS failed_logins_24h,
         (SELECT count(*)::int FROM security_logs WHERE event_type IN ('attack_detected','ip_blocked','account_locked','suspicious_activity') AND created_at > now() - interval '24 hours') AS attacks_24h,
         (SELECT count(*)::int FROM security_logs WHERE event_type = 'rate_limited' AND created_at > now() - interval '24 hours') AS rate_limited_24h,
         (SELECT count(*)::int FROM security_logs WHERE level IN ('warning','critical') AND created_at > now() - interval '24 hours') AS alerts_24h,
         (SELECT count(*)::int FROM login_locks WHERE locked_until > now()) AS locked_accounts,
         (SELECT count(*)::int FROM "session" WHERE expire > now()) AS active_sessions`
    );
    const alerts = await pool.query(
      `SELECT id, created_at, level, event_type, email, ip, path, details
       FROM security_logs WHERE level IN ('warning','critical')
       ORDER BY id DESC LIMIT 15`
    );
    const ips = await pool.query(
      `SELECT ip,
              count(*) FILTER (WHERE event_type IN ('login_failed','captcha_failed','login_blocked_locked','login_blocked_ip'))::int AS failed_attempts,
              count(*) FILTER (WHERE level = 'critical')::int AS critical_events,
              max(created_at) AS last_seen
       FROM security_logs
       WHERE created_at > now() - interval '24 hours' AND ip IS NOT NULL AND ip <> ''
       GROUP BY ip
       HAVING count(*) FILTER (WHERE level IN ('warning','critical')) > 0
       ORDER BY critical_events DESC, failed_attempts DESC
       LIMIT 10`
    );
    res.json({ stats: stats.rows[0], alerts: alerts.rows, suspicious_ips: ips.rows });
  })
);

app.get(
  '/api/security/logs',
  requireRole('admin'),
  wrap(async (req, res) => {
    const level = ['info', 'warning', 'critical'].includes(req.query.level) ? req.query.level : '';
    const type = cleanText(req.query.type, 60);
    const q = cleanText(req.query.q, 100);
    let limit = Number(req.query.limit);
    if (!Number.isInteger(limit) || limit < 1) limit = 100;
    limit = Math.min(limit, 200);
    const params = [];
    const where = [];
    if (level) {
      params.push(level);
      where.push(`level = $${params.length}`);
    }
    if (type) {
      params.push(type);
      where.push(`event_type = $${params.length}`);
    }
    if (q) {
      params.push('%' + q + '%');
      where.push(`(COALESCE(email, '') ILIKE $${params.length} OR COALESCE(ip, '') ILIKE $${params.length} OR event_type ILIKE $${params.length} OR COALESCE(path, '') ILIKE $${params.length})`);
    }
    params.push(limit);
    const result = await pool.query(
      `SELECT id, created_at, level, event_type, user_id, email, ip, user_agent, path, method, details
       FROM security_logs
       ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
       ORDER BY id DESC LIMIT $${params.length}`,
      params
    );
    res.json(result.rows);
  })
);

// ผู้ดูแลระบบปลดล็อกบัญชีที่ถูกล็อกชั่วคราว
app.post(
  '/api/security/unlock',
  requireRole('admin'),
  wrap(async (req, res) => {
    const email = cleanText(req.body.email, 150).toLowerCase();
    if (!email) throw new HttpError(400, 'กรุณาระบุอีเมล');
    await pool.query('DELETE FROM login_locks WHERE email = $1', [email]);
    await logSecurity(req, 'admin_action', 'info', { action: 'unlock_account', targetEmail: email });
    res.json({ ok: true });
  })
);

/* ---------------- Stats ---------------- */

app.get(
  '/api/stats',
  requireAuth,
  wrap(async (req, res) => {
    if (req.session.user.role === 'member') {
      const r = await pool.query(
        `SELECT
           (SELECT count(*)::int FROM books) AS titles,
           (SELECT COALESCE(sum(available_copies), 0)::int FROM books) AS available,
           (SELECT count(*)::int FROM loans WHERE user_id = $1 AND returned_at IS NULL) AS active_loans,
           (SELECT count(*)::int FROM loans WHERE user_id = $1 AND returned_at IS NULL AND due_at < now()) AS overdue_loans,
           (SELECT count(*)::int FROM loans WHERE user_id = $1 AND returned_at IS NOT NULL) AS returned_loans`,
        [req.session.user.id]
      );
      return res.json(r.rows[0]);
    }
    const r = await pool.query(
      `SELECT
         (SELECT count(*)::int FROM books) AS titles,
         (SELECT COALESCE(sum(total_copies), 0)::int FROM books) AS copies,
         (SELECT COALESCE(sum(available_copies), 0)::int FROM books) AS available,
         (SELECT count(*)::int FROM loans WHERE returned_at IS NULL) AS active_loans,
         (SELECT count(*)::int FROM loans WHERE returned_at IS NULL AND due_at < now()) AS overdue_loans,
         (SELECT count(*)::int FROM loans WHERE returned_at IS NOT NULL) AS returned_loans,
         (SELECT count(*)::int FROM users) AS users`
    );
    res.json(r.rows[0]);
  })
);

/* ---------------- Pages ---------------- */

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
app.get('/login', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'login.html')));
app.get('/', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'app.html')));
app.use(express.static(PUBLIC_DIR, { dotfiles: 'deny', index: false, redirect: false }));

app.use('/api', (req, res) => res.status(404).json({ error: 'ไม่พบ API นี้' }));

app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message, ...(err.extra || {}) });
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'ข้อมูลไม่ถูกต้อง' });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'ข้อมูลมีขนาดใหญ่เกินกำหนด' });
  if (err && err.code === '23505') return res.status(409).json({ error: 'ข้อมูลซ้ำกับที่มีอยู่ในระบบ (เช่น ISBN หรือชื่อ)' });
  if (err && err.code === '23503') return res.status(409).json({ error: 'ข้อมูลอ้างอิงไม่ถูกต้องหรือถูกใช้งานอยู่' });
  if (err && err.code === '23514') return res.status(400).json({ error: 'ข้อมูลไม่เป็นไปตามเงื่อนไข' });
  if (err && err.code === '22P02') return res.status(400).json({ error: 'ข้อมูลไม่ถูกต้อง' });
  // บันทึกเฉพาะข้อความผิดพลาด ไม่ส่งรายละเอียดภายในระบบให้ผู้ใช้
  console.error('[error]', err && err.message ? err.message : 'unknown error');
  res.status(500).json({ error: 'เกิดข้อผิดพลาดในระบบ' });
});

/* ---------------- Startup ---------------- */

async function waitForDb(target = pool) {
  for (let i = 1; i <= 30; i++) {
    try {
      await target.query('SELECT 1');
      return;
    } catch (err) {
      console.log(`รอฐานข้อมูล... (${i}/30)`);
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error('เชื่อมต่อฐานข้อมูลไม่สำเร็จ กรุณาตรวจสอบว่า Docker รันอยู่');
}

async function ensureSchema() {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'db', 'init.sql'), 'utf8');
  await adminPool.query(sql);
}

// สร้าง/ปรับสิทธิ์ผู้ใช้ฐานข้อมูลสำหรับแอป: สิทธิ์เฉพาะ DML (SELECT/INSERT/UPDATE/DELETE) ไม่มีสิทธิ์แก้โครงสร้าง
async function ensureAppRole() {
  const role = process.env.DB_APP_USER || 'library_app';
  if (!/^[a-z_][a-z0-9_]{2,40}$/.test(role)) throw new Error('DB_APP_USER ไม่ถูกต้อง');
  const password = process.env.APP_DB_PASSWORD || '';
  if (password && !/^[A-Za-z0-9_-]{8,}$/.test(password)) {
    throw new Error('APP_DB_PASSWORD ต้องเป็นตัวอักษรหรือตัวเลขอย่างน้อย 8 ตัว');
  }
  const exists = await adminPool.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
  if (exists.rowCount === 0) {
    if (!password) throw new Error('ต้องกำหนด APP_DB_PASSWORD ใน .env ก่อนเริ่มระบบ');
    await adminPool.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  } else if (password) {
    await adminPool.query(`ALTER ROLE ${role} WITH LOGIN PASSWORD '${password}'`);
  }
  const dbRes = await adminPool.query('SELECT current_database() AS db');
  const db = dbRes.rows[0].db.replace(/"/g, '""');
  const statements = [
    `ALTER ROLE ${role} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`,
    `REVOKE ALL ON DATABASE "${db}" FROM PUBLIC`,
    `GRANT CONNECT ON DATABASE "${db}" TO ${role}`,
    'REVOKE CREATE ON SCHEMA public FROM PUBLIC',
    `GRANT USAGE ON SCHEMA public TO ${role}`,
    'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC',
    `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${role}`,
    `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`,
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${role}`,
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO ${role}`,
  ];
  for (const sql of statements) await adminPool.query(sql);
}

// สำรองข้อมูลอัตโนมัติเมื่อเริ่มระบบ และทุก ๆ BACKUP_INTERVAL_HOURS ชั่วโมง
function startBackupScheduler() {
  if (process.env.BACKUP_DISABLED === 'true') return;
  const hours = Math.max(1, Number(process.env.BACKUP_INTERVAL_HOURS) || 24);
  const doBackup = async () => {
    try {
      const file = await runBackup();
      console.log('สำรองข้อมูลฐานข้อมูลแล้ว:', path.basename(file));
    } catch (err) {
      console.error(err.message);
    }
  };
  setTimeout(doBackup, 8000).unref();
  const timer = setInterval(doBackup, hours * 60 * 60 * 1000);
  timer.unref();
}

// งานล้างข้อมูลเก่าอัตโนมัติ (ตอนเริ่มระบบและทุก 6 ชั่วโมง) กันตาราง log โตไม่มีที่สิ้นสุด
async function runMaintenance() {
  try {
    await pool.query("DELETE FROM login_logs WHERE created_at < now() - interval '1 day'");
    await pool.query("DELETE FROM security_logs WHERE created_at < now() - interval '90 days'");
    await pool.query("DELETE FROM login_locks WHERE updated_at < now() - interval '30 days' AND (locked_until IS NULL OR locked_until < now())");
    await pool.query('DELETE FROM "session" WHERE expire < now()');
  } catch (err) {
    console.error('[maintenance]', err.message);
  }
}

function startMaintenance() {
  setTimeout(runMaintenance, 3000).unref();
  const timer = setInterval(runMaintenance, 6 * 60 * 60 * 1000);
  timer.unref();
}

async function seed() {
  const users = await pool.query('SELECT count(*)::int AS c FROM users');
  if (users.rows[0].c === 0) {
    // ฐานข้อมูลใหม่ต้องกำหนดรหัสผ่าน admin เอง ไม่ใช้รหัสผ่านทดลองที่ฝังในโค้ด
    const seedAdminPassword = process.env.ADMIN_PASSWORD || '';
    if (!seedAdminPassword) throw new Error('ฐานข้อมูลยังไม่มีผู้ใช้: ต้องกำหนด ADMIN_PASSWORD ใน .env ก่อนเริ่มระบบ');
    const seedPassError = validatePassword(seedAdminPassword);
    if (seedPassError) throw new Error('ADMIN_PASSWORD ไม่ถูกต้อง: ' + seedPassError);
    // สร้างเฉพาะบัญชี admin เริ่มต้น ส่วน staff/member ให้ผู้ดูแลสร้างผ่านหน้าเว็บ
    const seeds = [['ผู้ดูแลระบบหลัก', 'admin@library.local', seedAdminPassword, 'admin']];
    for (const [name, email, password, role] of seeds) {
      const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
      await pool.query('INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, $4)', [
        name,
        email,
        hash,
        role,
      ]);
    }
    console.log('สร้างบัญชี admin เริ่มต้นแล้ว (ใช้รหัสผ่านจาก ADMIN_PASSWORD)');
  }

  const books = await pool.query('SELECT count(*)::int AS c FROM books');
  if (books.rows[0].c === 0) {
    const cats = await pool.query('SELECT id, name FROM categories');
    const catId = (name) => (cats.rows.find((c) => c.name === name) || {}).id || null;
    const samples = [
      ['แฮร์รี่ พอตเตอร์กับศิลาอาถรรพ์', 'J.K. Rowling', '9789748441012', '823.92', '/img/covers/hp1.jpg', 'fantasy', 5],
      ['แฮร์รี่ พอตเตอร์กับห้องแห่งความลับ', 'J.K. Rowling', '9789748441029', '823.92', '/img/covers/hp2.jpg', 'fantasy', 3],
      ['ต้นส้มแสนรัก', 'โฮเซ่ เมาโร่ เดอ วาสคอนเซลลอส', '9789748587796', '869.3', '/img/covers/orange-tree.svg', 'วรรณกรรม', 3],
      ['ฟิสิกส์ amusing', 'หลุยส์ บลูมฟิลด์', '9786161806459', '530', '/img/covers/physics.svg', 'วิทยาศาสตร์', 3],
      ['ประวัติศาสตร์ไทย', 'ชาญวิทย์ เกษตรศิริ', '9789742721171', '959.3', '/img/covers/thai-history.svg', 'ประวัติศาสตร์', 4],
      ['คิดเป็น ทำเป็น', 'ประสันต์ ใจยอดศิลป์', '9786161800012', '158.1', '/img/covers/mindset.svg', 'พัฒนาตนเอง', 2],
      ['คณิตศาสตร์ ม.ปลาย', 'ณัฐพงษ์ สุขประเสริฐ', '9786161802234', '510', '/img/covers/math.svg', 'คณิตศาสตร์', 2],
      ['วันพีซ เล่ม 1', 'เออิจิโร่ โอดะ', '9789744731497', '741.5', '/img/covers/one-piece.svg', 'การ์ตูน', 4],
    ];
    for (const [title, author, isbn, ddc, cover, cat, total] of samples) {
      await pool.query(
        'INSERT INTO books (title, author, isbn, ddc, cover_url, category_id, total_copies, available_copies) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)',
        [title, author, isbn, ddc, cover, catId(cat), total]
      );
    }
    console.log('เพิ่มหนังสือตัวอย่าง 8 เล่ม');
  }

  // เติมเลขดิวอี้และรูปปกให้หนังสือตัวอย่างเดิมที่ยังไม่มี
  const sampleDdc = [
    ['9789748441012', '823.92', '/img/covers/hp1.jpg'],
    ['9789748441029', '823.92', '/img/covers/hp2.jpg'],
    ['9789748587796', '869.3', '/img/covers/orange-tree.svg'],
    ['9786161806459', '530', '/img/covers/physics.svg'],
    ['9789742721171', '959.3', '/img/covers/thai-history.svg'],
    ['9786161800012', '158.1', '/img/covers/mindset.svg'],
    ['9786161802234', '510', '/img/covers/math.svg'],
    ['9789744731497', '741.5', '/img/covers/one-piece.svg'],
  ];
  for (const [isbn, ddc, cover] of sampleDdc) {
    await pool.query('UPDATE books SET ddc = COALESCE(ddc, $1), cover_url = COALESCE(cover_url, $2) WHERE isbn = $3', [ddc, cover, isbn]);
  }

  await ensureDdcBooks();
}

// เติมหนังสือให้ครบหมวดดิวอี้ละ 10 เล่ม (รูปปกสร้างอัตโนมัติจาก /api/books/:id/cover.svg)
async function ensureDdcBooks() {
  for (const catName of Object.values(DDC_CATEGORIES)) {
    await pool.query('INSERT INTO categories (name) VALUES ($1) ON CONFLICT (name) DO NOTHING', [catName]);
  }
  const cats = await pool.query('SELECT id, name FROM categories');
  const catId = (name) => (cats.rows.find((c) => c.name === name) || {}).id || null;

  let inserted = 0;
  for (let i = 0; i < DDC_BOOKS.length; i++) {
    const [cls, title, author, ddc, copies] = DDC_BOOKS[i];
    const exists = await pool.query('SELECT 1 FROM books WHERE title = $1', [title]);
    if (exists.rowCount > 0) continue;
    const isbn = '978999' + String(i + 1).padStart(7, '0');
    await pool.query(
      'INSERT INTO books (title, author, isbn, ddc, category_id, total_copies, available_copies) VALUES ($1, $2, $3, $4, $5, $6, $6)',
      [title, author, isbn, ddc, catId(DDC_CATEGORIES[cls]), copies]
    );
    inserted++;
  }
  if (inserted > 0) console.log(`เพิ่มหนังสือตามหมวดดิวอี้ ${inserted} เล่ม`);
}

async function start() {
  if (process.env.NODE_ENV === 'production' && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
    throw new Error('ต้องกำหนด SESSION_SECRET ที่มีความยาวอย่างน้อย 32 ตัวอักษรใน production');
  }
  await waitForDb(adminPool);
  await ensureSchema();
  await ensureAppRole();
  await waitForDb(pool);
  await seed();
  // สร้างเซิร์ฟเวอร์พร้อมกำหนดเวลา timeout กัน slowloris/การเชื่อมต่อค้าง
  const server = HTTPS_ENABLED
    ? https.createServer(
        {
          key: fs.readFileSync(HTTPS_KEY_PATH),
          cert: fs.readFileSync(HTTPS_CERT_PATH),
          minVersion: 'TLSv1.2',
          maxHeaderSize: 16384,
        },
        app
      )
    : http.createServer({ maxHeaderSize: 16384 }, app);
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 65000;
  server.maxHeadersCount = 100;
  server.on('error', (err) => {
    console.error('เริ่มเซิร์ฟเวอร์ไม่สำเร็จ:', err.message);
    process.exit(1);
  });
  server.listen(PORT, '127.0.0.1', () => {
    console.log(`ระบบยืม-คืนหนังสือ พร้อมใช้งานที่ ${HTTPS_ENABLED ? 'https' : 'http'}://127.0.0.1:${PORT}`);
    startBackupScheduler();
    startMaintenance();
  });
}

start().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
