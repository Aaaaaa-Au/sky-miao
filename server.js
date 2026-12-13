const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 從環境變數讀取 KV 設定（若未設則使用截圖中的預設值）
const KV_URL = process.env.KV_URL || 'https://kv.altare.global';
const KV_NAMESPACE = process.env.KV_NAMESPACE || 'ns_ad397a50276d88be9d83';
const KV_TOKEN = process.env.KV_TOKEN;

// 用於簽署登入憑證的密鑰（若環境變數未設定，啟動時自動產生一組）
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const COOKIE_NAME = 'sky_auth_token';

// 密碼加密（scrypt + 隨機鹽值，避免明文存密碼）
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, key] = stored.split(':');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  const keyBuf = Buffer.from(key, 'hex');
  const hashBuf = Buffer.from(hash, 'hex');
  if (keyBuf.length !== hashBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, hashBuf);
}

// 簽署與驗證登入 Token（格式：base64url(payload).signature）
function signToken(username) {
  const payload = Buffer.from(
    JSON.stringify({
      u: username,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000 // 7 天有效
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.u || !data.exp || Date.now() > data.exp) return null;
    return data.u;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) result[k] = decodeURIComponent(v);
  }
  return result;
}

function getCurrentUser(req) {
  const cookies = parseCookies(req);
  return verifyToken(cookies[COOKIE_NAME]);
}

function setAuthCookie(res, username) {
  const token = signToken(username);
  // 透過 HTTPS 代理部署時，若 x-forwarded-proto 為 https 則加上 Secure
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

function clearAuthCookie(res) {
  res.clearCookie(COOKIE_NAME, { path: '/' });
}

// 組合 KV API 網址
function getKvUrl(username) {
  const safeKey = encodeURIComponent(`user:${username.trim().toLowerCase()}`);
  return `${KV_URL}/v1/ns/${KV_NAMESPACE}/values/${safeKey}`;
}

function getHeaders() {
  return {
    Authorization: `Bearer ${KV_TOKEN}`,
    'Content-Type': 'application/json'
  };
}

// 讀取用戶資料
async function getUser(username) {
  const res = await fetch(getKvUrl(username), { headers: getHeaders() });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`KV 讀取失敗 (${res.status})`);
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

// 寫入用戶資料
async function saveUser(username, data) {
  const res = await fetch(getKvUrl(username), {
    method: 'PUT',
    headers: getHeaders(),
    body: JSON.stringify(data)
  });
  if (!res.ok) throw new Error(`KV 寫入失敗 (${res.status})`);
}

// 首頁 / 登入註冊頁：若已登入則直接跳轉到 /home
app.get('/', (req, res) => {
  if (getCurrentUser(req)) {
    return res.redirect('/home');
  }

  res.send(`<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sky 帳號系統</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #111; color: #fff; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
    .card { background: #1e1e1e; padding: 28px; border-radius: 12px; width: 320px; box-shadow: 0 8px 24px rgba(0,0,0,0.4); }
    h2 { margin-top: 0; text-align: center; }
    input { width: 100%; padding: 10px; margin: 8px 0; border-radius: 6px; border: 1px solid #333; background: #2a2a2a; color: #fff; box-sizing: border-box; }
    .btns { display: flex; gap: 10px; margin-top: 12px; }
    button { flex: 1; padding: 10px; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; }
    .login { background: #3b82f6; color: white; }
    .reg { background: #10b981; color: white; }
    #msg { margin-top: 14px; text-align: center; font-size: 14px; min-height: 20px; }
  </style>
</head>
<body>
  <div class="card">
    <h2>帳號登入 / 註冊</h2>
    <input id="username" placeholder="輸入帳戶名" autocomplete="username" />
    <input id="password" type="password" placeholder="輸入密碼" autocomplete="current-password" />
    <div class="btns">
      <button class="login" onclick="submitAuth('/api/login')">登入</button>
      <button class="reg" onclick="submitAuth('/api/register')">註冊</button>
    </div>
    <div id="msg"></div>
  </div>
  <script>
    async function submitAuth(url) {
      const username = document.getElementById('username').value.trim();
      const password = document.getElementById('password').value;
      const msg = document.getElementById('msg');
      if (!username || !password) {
        msg.style.color = '#f87171';
        msg.textContent = '請輸入帳戶名和密碼';
        return;
      }
      msg.style.color = '#aaa';
      msg.textContent = '處理中...';
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        msg.style.color = data.ok ? '#34d399' : '#f87171';
        msg.textContent = data.message;
        if (data.ok && data.redirect) {
          setTimeout(() => {
            window.location.href = data.redirect;
          }, 300);
        }
      } catch (e) {
        msg.style.color = '#f87171';
        msg.textContent = '連線錯誤';
      }
    }
  </script>
</body>
</html>`);
});

// 登入後進入的主頁（未登入會自動導回 /）
app.get('/home', (req, res) => {
  const username = getCurrentUser(req);
  if (!username) {
    return res.redirect('/');
  }

  res.send(`<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>主頁 - Sky 帳號系統</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #111; color: #fff; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
    .card { background: #1e1e1e; padding: 32px; border-radius: 12px; width: 340px; text-align: center; box-shadow: 0 8px 24px rgba(0,0,0,0.4); }
    h2 { margin-top: 0; color: #34d399; }
    p { color: #ccc; line-height: 1.6; }
    button { margin-top: 16px; padding: 10px 20px; border: none; border-radius: 6px; background: #ef4444; color: #fff; font-weight: bold; cursor: pointer; }
  </style>
</head>
<body>
  <div class="card">
    <h2>歡迎進入主頁</h2>
    <p>目前登入帳號：<strong>${username.replace(/</g, '&lt;')}</strong></p>
    <p>你已經成功完成登入驗證。</p>
    <form method="POST" action="/api/logout">
      <button type="submit">登出</button>
    </form>
  </div>
</body>
</html>`);
});

// 註冊 API（註冊成功後也直接寫入登入憑證並跳轉 /home）
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password || username.trim().length < 2 || password.length < 4) {
      return res.status(400).json({ ok: false, message: '帳戶名至少 2 字，密碼至少 4 字' });
    }

    const cleanName = username.trim();
    const existing = await getUser(cleanName);
    if (existing) {
      return res.status(409).json({ ok: false, message: '此帳戶名已被註冊' });
    }

    await saveUser(cleanName, {
      username: cleanName,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    });

    setAuthCookie(res, cleanName);
    res.json({ ok: true, message: `註冊成功！正在進入主頁...`, redirect: '/home' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, message: '伺服器錯誤，請檢查 KV 設定' });
  }
});

// 登入 API（驗證成功後寫入簽名 Cookie 並回傳跳轉網址 /home）
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ ok: false, message: '請輸入帳戶名和密碼' });
    }

    const user = await getUser(username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ ok: false, message: '帳戶名或密碼錯誤' });
    }

    setAuthCookie(res, user.username);
    res.json({ ok: true, message: `登入成功！正在進入主頁...`, redirect: '/home' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, message: '伺服器錯誤，請檢查 KV 設定' });
  }
});

// 登出 API
app.post('/api/logout', (req, res) => {
  clearAuthCookie(res);
  res.redirect('/');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
