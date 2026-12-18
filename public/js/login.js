const loginForm = document.getElementById('loginForm');
const registerForm = document.getElementById('registerForm');
const authError = document.getElementById('authError');
const toggleToRegister = document.getElementById('toggleToRegister');
const switchText = document.getElementById('switchText');
const formSubtitle = document.getElementById('formSubtitle');
let mode = 'login';
let csrfToken = '';

async function fetchCsrf() {
  const res = await fetch('/api/auth/csrf', { headers: { Accept: 'application/json' } });
  const data = await res.json().catch(() => ({}));
  if (data.csrfToken) csrfToken = data.csrfToken;
}

function loadCaptcha(imgId) {
  const img = document.getElementById(imgId);
  if (img) img.src = '/api/auth/captcha?t=' + Date.now();
}

function showLoginCaptcha() {
  const field = document.getElementById('loginCaptchaField');
  if (field) {
    field.style.display = '';
    loadCaptcha('loginCaptchaImg');
  }
}

function setMode(next) {
  mode = next;
  authError.textContent = '';
  if (mode === 'login') {
    loginForm.style.display = '';
    registerForm.style.display = 'none';
    formSubtitle.textContent = 'เข้าสู่ระบบเพื่อใช้งานห้องสมุด';
    switchText.innerHTML = 'ยังไม่มีบัญชี? <a id="toggleLink">สมัครสมาชิก</a>';
  } else {
    loginForm.style.display = 'none';
    registerForm.style.display = '';
    formSubtitle.textContent = 'สร้างบัญชีสมาชิกใหม่';
    switchText.innerHTML = 'มีบัญชีแล้ว? <a id="toggleLink">เข้าสู่ระบบ</a>';
    loadCaptcha('captchaImg');
  }
  document.getElementById('toggleLink').addEventListener('click', (e) => {
    e.preventDefault();
    setMode(mode === 'login' ? 'register' : 'login');
  });
}
toggleToRegister.addEventListener('click', (e) => {
  e.preventDefault();
  setMode('register');
});

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || 'ทำรายการไม่สำเร็จ');
    err.data = data;
    err.status = res.status;
    throw err;
  }
  return data;
}

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.textContent = '';
  try {
    const data = await post('/api/auth/login', {
      email: document.getElementById('loginEmail').value,
      password: document.getElementById('loginPassword').value,
      captcha: document.getElementById('loginCaptcha').value,
    });
    if (data.csrfToken) csrfToken = data.csrfToken;
    window.location.href = '/';
  } catch (err) {
    authError.textContent = err.message;
    if (err.data && err.data.captchaRequired) {
      showLoginCaptcha();
      document.getElementById('loginCaptcha').value = '';
    } else if (err.status === 403) {
      await fetchCsrf();
    }
  }
});

document.getElementById('loginCaptchaRefresh').addEventListener('click', () => {
  document.getElementById('loginCaptcha').value = '';
  loadCaptcha('loginCaptchaImg');
});

document.getElementById('captchaRefresh').addEventListener('click', () => {
  document.getElementById('regCaptcha').value = '';
  loadCaptcha('captchaImg');
});

registerForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.textContent = '';
  try {
    const data = await post('/api/auth/register', {
      name: document.getElementById('regName').value,
      email: document.getElementById('regEmail').value,
      password: document.getElementById('regPassword').value,
      captcha: document.getElementById('regCaptcha').value,
    });
    if (data.csrfToken) csrfToken = data.csrfToken;
    window.location.href = '/';
  } catch (err) {
    authError.textContent = err.message;
    document.getElementById('regCaptcha').value = '';
    loadCaptcha('captchaImg');
    if (err.status === 403) await fetchCsrf();
  }
});

fetchCsrf();
