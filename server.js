const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 從環境變數讀取 KV 設定（若未設則使用截圖中的預設值）
const KV_URL = process.env.KV_URL || 'https://kv.altare.global';
const KV_NAMESPACE = process.env.KV_NAMESPACE || 'ns_ad397a50276d88be9d83';
const KV_TOKEN = process.env.KV_TOKEN;

// 密碼加密（scrypt + 隨機鹽值，避免明文存密碼）
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return key === hash;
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

// 首頁：內建極簡註冊與登入畫面
app.get('/', (req, res) => {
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
      } catch (e) {
        msg.style.color = '#f87171';
        msg.textContent = '連線錯誤';
      }
    }
  </script>
</body>
</html>`);
});

// 註冊 API
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password || username.trim().length < 2 || password.length < 4) {
      return res.status(400).json({ ok: false, message: '帳戶名至少 2 字，密碼至少 4 字' });
    }

    const existing = await getUser(username);
    if (existing) {
      return res.status(409).json({ ok: false, message: '此帳戶名已被註冊' });
    }

    await saveUser(username, {
      username: username.trim(),
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    });

    res.json({ ok: true, message: `註冊成功！歡迎 ${username.trim()}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, message: '伺服器錯誤，請檢查 KV 設定' });
  }
});

// 登入 API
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

    res.json({ ok: true, message: `登入成功！歡迎回來，${user.username}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, message: '伺服器錯誤，請檢查 KV 設定' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
