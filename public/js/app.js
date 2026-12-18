/* global window, document, fetch */

const state = {
  user: null,
  view: 'dashboard',
  books: [],
  categories: [],
  ddcClasses: [],
  ddcFilter: '',
  loans: [],
  users: [],
  loanFilter: 'active',
  bookQuery: '',
  loanQuery: '',
  usersForBorrow: null,
  csrfToken: '',
  securityLevel: '',
};

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k === 'style') node.style.cssText = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== false && v !== null && v !== undefined) node.setAttribute(k, v === true ? '' : v);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function toast(message, type = '') {
  document.querySelectorAll('.toast').forEach((t) => t.remove());
  const node = el('div', { class: `toast ${type}` }, message);
  document.body.appendChild(node);
  setTimeout(() => node.remove(), 3200);
}

async function api(path, options = {}) {
  const opts = { headers: {}, ...options };
  opts.headers = { ...(options.headers || {}) };
  const method = (opts.method || 'GET').toUpperCase();
  if (method !== 'GET' && state.csrfToken) opts.headers['X-CSRF-Token'] = state.csrfToken;
  if (opts.body !== undefined && typeof opts.body !== 'string') {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, opts);
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'ทำรายการไม่สำเร็จ');
  return data;
}

function fmtDate(value) {
  if (!value) return '-';
  return new Date(value).toLocaleDateString('th-TH', { year: 'numeric', month: 'short', day: 'numeric' });
}

function fmtDateTime(value) {
  if (!value) return '-';
  return new Date(value).toLocaleString('th-TH', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function isStaff() {
  return state.user && ['admin', 'staff'].includes(state.user.role);
}

const ROLE_LABEL = { admin: 'ผู้ดูแลระบบ', staff: 'บรรณารักษ์', member: 'สมาชิก' };

/* ---------------- Modal ---------------- */

function openModal(title, bodyNode, onSubmit) {
  const root = $('#modalRoot');
  const error = el('p', { class: 'form-error' });
  const form = el('form', {}, bodyNode, error, el('div', { class: 'modal-actions' },
    el('button', { type: 'button', class: 'ghost', onclick: closeModal }, 'ยกเลิก'),
    el('button', { type: 'submit' }, 'บันทึก')
  ));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    error.textContent = '';
    const submitBtn = form.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
      await onSubmit();
      closeModal();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      submitBtn.disabled = false;
    }
  });
  root.innerHTML = '';
  root.appendChild(el('div', { class: 'modal-overlay', onclick: (e) => { if (e.target === e.currentTarget) closeModal(); } },
    el('div', { class: 'modal' }, el('h3', {}, title), form)
  ));
  const firstInput = form.querySelector('input, select');
  if (firstInput) firstInput.focus();
}

function closeModal() {
  $('#modalRoot').innerHTML = '';
}

/* ---------------- Views ---------------- */

const VIEW_TITLES = { dashboard: 'แดชบอร์ด', books: 'จัดการหนังสือ', ddc: 'หมวดหมู่ดิวอี้ (DDC)', loans: 'การยืม-คืน', users: 'จัดการผู้ใช้', security: 'ความปลอดภัย (Security Logs)' };

function setView(view) {
  state.view = view;
  document.querySelectorAll('.nav-btn[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  $('#pageTitle').textContent = VIEW_TITLES[view];
  render();
}

async function render() {
  const content = $('#content');
  content.innerHTML = '<div class="empty">กำลังโหลด...</div>';
  try {
    if (state.view === 'dashboard') await renderDashboard(content);
    else if (state.view === 'books') await renderBooks(content);
    else if (state.view === 'ddc') await renderDdc(content);
    else if (state.view === 'loans') await renderLoans(content);
    else if (state.view === 'users') await renderUsers(content);
    else if (state.view === 'security') await renderSecurity(content);
  } catch (err) {
    content.innerHTML = '';
    content.appendChild(el('div', { class: 'panel' }, el('div', { class: 'empty' }, 'โหลดข้อมูลไม่สำเร็จ: ' + err.message)));
  }
}

/* ---------------- Dashboard ---------------- */

async function renderDashboard(content) {
  const [stats, loans] = await Promise.all([
    api('/api/stats'),
    api('/api/loans?status=' + (isStaff() ? 'active' : 'active')),
  ]);
  const cards = [];
  const addCard = (label, value, cls = '', hint = '') =>
    cards.push(el('div', { class: `card ${cls}` },
      el('div', { class: 'label' }, label),
      el('div', { class: 'value' }, value),
      hint ? el('div', { class: 'hint' }, hint) : null
    ));

  addCard('หนังสือในระบบ', stats.titles, 'blue', 'รายการ');
  if (isStaff()) {
    addCard('เล่มทั้งหมด', stats.copies, 'green', `พร้อมให้ยืม ${stats.available} เล่ม`);
    addCard('กำลังถูกยืม', stats.active_loans, 'amber');
    addCard('เกินกำหนดคืน', stats.overdue_loans, stats.overdue_loans > 0 ? 'red' : 'green');
    addCard('ผู้ใช้ทั้งหมด', stats.users);
  } else {
    addCard('หนังสือพร้อมให้ยืม', stats.available, 'green', 'เล่ม');
    addCard('ที่ฉันกำลังยืม', stats.active_loans, 'amber');
    addCard('เกินกำหนดคืน', stats.overdue_loans, stats.overdue_loans > 0 ? 'red' : 'green');
    addCard('คืนแล้ว', stats.returned_loans);
  }

  const recent = loans.slice(0, 8);
  const panel = el('div', { class: 'panel' },
    el('div', { class: 'panel-head' },
      el('h3', {}, isStaff() ? 'รายการที่กำลังถูกยืม' : 'หนังสือที่ฉันกำลังยืม'),
      el('button', { class: 'ghost small', onclick: () => setView('loans') }, 'ดูทั้งหมด')
    ),
    recent.length === 0
      ? el('div', { class: 'empty' }, 'ไม่มีรายการยืมที่ค้างอยู่')
      : el('div', { class: 'table-wrap' }, el('table', {},
          el('thead', {}, el('tr', {}, ['หนังสือ', 'ผู้ยืม', 'กำหนดคืน', 'สถานะ'].map((h) => el('th', {}, h)))),
          el('tbody', {}, recent.map((l) => {
            const overdue = !l.returned_at && l.overdue_days > 0;
            return el('tr', {},
              el('td', {}, el('div', {}, esc(l.book_title)), el('div', { class: 'sub' }, esc(l.book_author))),
              el('td', {}, esc(l.user_name)),
              el('td', {}, fmtDate(l.due_at)),
              el('td', {}, overdue ? el('span', { class: 'badge bad' }, `เกิน ${l.overdue_days} วัน`) : el('span', { class: 'badge ok' }, 'อยู่ในกำหนด'))
            );
          }))
        ))
  );

  const hero = el('div', { class: 'hero-banner' },
    el('div', {},
      el('h1', {}, '📚 ระบบยืม-คืนหนังสือห้องสมุด'),
      el('p', {}, `ยินดีต้อนรับ ${state.user.name} — ค้นหาหนังสือ จัดหมวดหมู่ด้วยระบบดิวอี้ (DDC) และยืม-คืนได้ในที่เดียว`),
      el('div', { class: 'hero-tags' },
        el('span', {}, '🔢 หมวดหมู่ DDC'),
        el('span', {}, '📖 ค้นหาและยืมหนังสือ'),
        el('span', {}, '⏰ ตรวจสอบกำหนดคืน')
      )
    )
  );

  content.innerHTML = '';
  content.appendChild(hero);
  content.appendChild(el('div', { class: 'cards' }, cards));
  content.appendChild(panel);
}

/* ---------------- DDC ---------------- */

async function renderDdc(content) {
  state.ddcClasses = await api('/api/ddc/classes');
  const cards = state.ddcClasses.map((c) =>
    el('button', {
      class: 'ddc-card',
      onclick: () => { state.ddcFilter = c.code.slice(0, 1); state.view = 'books'; setView('books'); },
    },
      el('div', { class: 'ddc-code' }, c.code),
      el('div', { class: 'ddc-name' }, c.name),
      el('div', { class: 'ddc-en' }, c.name_en),
      el('div', { class: 'ddc-count' }, `${c.titles} รายการ`)
    )
  );

  content.innerHTML = '';
  content.appendChild(el('div', { class: 'panel', style: 'margin-bottom:18px;padding:18px' },
    el('h3', { style: 'margin:0 0 8px;font-size:16px' }, 'ระบบทศนิยมดิวอี้ (Dewey Decimal Classification: DDC)'),
    el('p', { class: 'sub', style: 'margin:0 0 8px;line-height:1.7' },
      'คิดค้นโดย เมลวิล ดิวอี้ (Melvil Dewey) ปี ค.ศ. 1876 ใช้เลข 3 หลักและจุดทศนิยมแบ่งความรู้เป็น 10 หมวดใหญ่ เลขหลักร้อยคือหมวดใหญ่ หลักสิบและหลักหน่วยคือหมวดย่อย และทศนิยมใช้ระบุเนื้อหาให้ละเอียดขึ้น'),
    el('p', { class: 'sub', style: 'margin:0 0 8px;line-height:1.7' },
      'เลขเรียกหนังสือ (Call Number) = เลขหมู่ดิวอี้ + รหัสผู้แต่ง 3 ตัวอักษร เช่น 823.92 ROW'),
    el('p', { class: 'sub', style: 'margin:0;line-height:1.7' },
      'การเรียงบนชั้น: เรียงจากเลขหมู่น้อยไปหามาก จากซ้ายไปขวา และจากชั้นบนลงล่าง (หน้ารายการหนังสือเรียงตามเลขดิวอี้ให้แล้ว)')
  ));
  content.appendChild(el('div', { class: 'ddc-grid' }, cards));
}

/* ---------------- Books ---------------- */

async function loadBookData() {
  const params = [];
  if (state.bookQuery) params.push('q=' + encodeURIComponent(state.bookQuery));
  if (state.ddcFilter) params.push('ddc=' + encodeURIComponent(state.ddcFilter));
  const [books, categories] = await Promise.all([
    api('/api/books' + (params.length ? '?' + params.join('&') : '')),
    api('/api/categories'),
  ]);
  state.books = books;
  state.categories = categories;
}

async function renderBooks(content) {
  await loadBookData();
  if (state.ddcClasses.length === 0) state.ddcClasses = await api('/api/ddc/classes').catch(() => []);
  const activeDdc = state.ddcFilter ? state.ddcClasses.find((c) => c.code.slice(0, 1) === state.ddcFilter) : null;
  const searchInput = el('input', {
    type: 'search',
    placeholder: 'ค้นหาชื่อ / ผู้แต่ง / ISBN / เลขดิวอี้',
    value: state.bookQuery,
    oninput: (e) => { state.bookQuery = e.target.value; },
    onkeydown: (e) => { if (e.key === 'Enter') render(); },
  });

  const toolbar = el('div', { class: 'toolbar' },
    activeDdc ? el('span', { class: 'badge info', style: 'display:inline-flex;gap:6px;align-items:center' },
      `${activeDdc.code} – ${activeDdc.name}`,
      el('button', { class: 'small ghost', style: 'padding:1px 6px;font-size:11px', onclick: () => { state.ddcFilter = ''; render(); } }, '✕')
    ) : null,
    searchInput,
    el('button', { class: 'ghost', onclick: () => render() }, 'ค้นหา'),
    isStaff() ? el('button', { class: 'ghost', onclick: addCategory }, '＋ หมวดหมู่') : null,
    isStaff() ? el('button', { onclick: () => openBookModal(null) }, '＋ เพิ่มหนังสือ') : null
  );

  const coverSrc = (b) => b.cover_url || `/api/books/${b.id}/cover.svg`;
  const rows = state.books.map((b) => {
    const actions = [el('button', {
      class: 'small success',
      disabled: b.available_copies < 1,
      onclick: () => startBorrow(b),
    }, b.available_copies < 1 ? 'ไม่ว่าง' : 'ยืมหนังสือ')];
    if (isStaff()) {
      actions.push(el('button', { class: 'small ghost', onclick: () => openBookModal(b) }, 'แก้ไข'));
      actions.push(el('button', { class: 'small danger', onclick: () => removeBook(b) }, 'ลบ'));
    }
    return el('div', { class: 'book-row' },
      el('div', { class: 'book-cover-wrap' },
        el('img', {
          class: 'book-cover',
          src: coverSrc(b),
          alt: 'ปกหนังสือ ' + b.title,
          loading: 'lazy',
          onerror: function () { this.onerror = null; this.src = `/api/books/${b.id}/cover.svg`; },
        })
      ),
      el('div', { class: 'book-main' },
        el('div', { class: 'book-title' }, esc(b.title)),
        el('div', { class: 'book-author' }, 'ผู้แต่ง: ' + esc(b.author)),
        el('div', { class: 'book-meta' },
          b.call_number ? el('span', { class: 'call-number' }, b.call_number) : null,
          b.category_name ? el('span', { class: 'badge info' }, esc(b.category_name)) : null,
          el('span', { class: 'sub' }, b.isbn ? 'ISBN ' + esc(b.isbn) : 'ไม่มี ISBN')
        )
      ),
      el('div', { class: 'book-side' },
        el('span', { class: `badge ${b.available_copies > 0 ? 'ok' : 'bad'}` }, `${b.available_copies} / ${b.total_copies} เล่ม`),
        el('div', { class: 'actions' }, actions)
      )
    );
  });

  const list = state.books.length === 0
    ? el('div', { class: 'empty' }, 'ไม่พบหนังสือ')
    : el('div', { class: 'book-list' }, rows);

  content.innerHTML = '';
  content.appendChild(el('div', { class: 'panel' }, el('div', { class: 'panel-head' }, el('h3', {}, `รายการหนังสือ (${state.books.length})`), toolbar), list));
}

async function addCategory() {
  const name = window.prompt('ชื่อหมวดหมู่ใหม่');
  if (!name || !name.trim()) return;
  try {
    await api('/api/categories', { method: 'POST', body: { name: name.trim() } });
    toast('เพิ่มหมวดหมู่แล้ว', 'success');
    render();
  } catch (err) {
    toast(err.message, 'error');
  }
}

function openBookModal(book) {
  const titleInput = el('input', { type: 'text', value: book ? book.title : '', required: true, placeholder: 'ชื่อหนังสือ' });
  const authorInput = el('input', { type: 'text', value: book ? book.author : '', required: true, placeholder: 'ผู้แต่ง' });
  const isbnInput = el('input', { type: 'text', value: book && book.isbn ? book.isbn : '', placeholder: 'ไม่บังคับ' });
  const ddcInput = el('input', {
    type: 'text',
    inputmode: 'decimal',
    value: book && book.ddc ? book.ddc : '',
    placeholder: 'เช่น 500 หรือ 823.92 (ไม่บังคับ)',
    oninput: (e) => {
      const code = /^[0-9]{3}/.test(e.target.value.trim()) ? e.target.value.trim().slice(0, 1) + '00' : '';
      const cls = state.ddcClasses.find((c) => c.code === code);
      ddcHint.textContent = cls ? `${cls.code} – ${cls.name}` : 'เลข 3 หลัก 000-900 เติมทศนิยมได้ เช่น 005.13';
    },
  });
  const currentCode = book && book.ddc ? book.ddc.slice(0, 1) + '00' : '';
  const currentCls = state.ddcClasses.find((c) => c.code === currentCode);
  const ddcHint = el('div', { class: 'sub', style: 'margin-top:5px' },
    currentCls ? `${currentCls.code} – ${currentCls.name}` : 'เลข 3 หลัก 000-900 เติมทศนิยมได้ เช่น 005.13');
  const catSelect = el('select', {},
    el('option', { value: '' }, '-- ไม่ระบุ --'),
    state.categories.map((c) => el('option', { value: c.id, selected: book && book.category_id === c.id }, c.name))
  );
  const totalInput = el('input', { type: 'number', min: '0', max: '10000', value: book ? book.total_copies : 1, required: true });

  const body = el('div', {},
    el('div', { class: 'field' }, el('label', {}, 'ชื่อหนังสือ'), titleInput),
    el('div', { class: 'field' }, el('label', {}, 'ผู้แต่ง'), authorInput),
    el('div', { class: 'field' }, el('label', {}, 'เลขดิวอี้ (DDC)'), ddcInput, ddcHint),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, 'ISBN'), isbnInput),
      el('div', { class: 'field' }, el('label', {}, 'จำนวนเล่ม'), totalInput)
    ),
    el('div', { class: 'field' }, el('label', {}, 'หมวดหมู่'), catSelect)
  );

  openModal(book ? 'แก้ไขหนังสือ' : 'เพิ่มหนังสือ', body, async () => {
    const payload = {
      title: titleInput.value,
      author: authorInput.value,
      isbn: isbnInput.value,
      ddc: ddcInput.value,
      category_id: catSelect.value || null,
      total_copies: Number(totalInput.value),
    };
    if (book) await api(`/api/books/${book.id}`, { method: 'PUT', body: payload });
    else await api('/api/books', { method: 'POST', body: payload });
    toast(book ? 'บันทึกการแก้ไขแล้ว' : 'เพิ่มหนังสือแล้ว', 'success');
    render();
  });
}

async function removeBook(book) {
  if (!window.confirm(`ลบหนังสือ "${book.title}" ใช่หรือไม่?`)) return;
  try {
    await api(`/api/books/${book.id}`, { method: 'DELETE' });
    toast('ลบหนังสือแล้ว', 'success');
    render();
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* ---------------- Borrow ---------------- */

async function startBorrow(book) {
  if (!isStaff()) {
    if (!window.confirm(`ยืมหนังสือ "${book.title}" เป็นเวลา 14 วัน ใช่หรือไม่?`)) return;
    try {
      await api('/api/loans', { method: 'POST', body: { book_id: book.id, days: 14 } });
      toast('ยืมหนังสือสำเร็จ กำหนดคืนใน 14 วัน', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
    return;
  }

  if (!state.usersForBorrow) {
    state.usersForBorrow = await api('/api/members').catch(() => []);
  }
  // staff cannot call /api/users (admin only) -> fallback to self
  const users = state.usersForBorrow || [];
  const userSelect = el('select', {},
    el('option', { value: state.user.id }, `${state.user.name} (ฉัน)`),
    users.filter((u) => u.id !== state.user.id).map((u) => el('option', { value: u.id }, `${u.name} — ${u.email}`))
  );
  const daysInput = el('input', { type: 'number', min: '1', max: '60', value: '14', required: true });
  const body = el('div', {},
    el('p', { style: 'margin:0 0 12px' }, `หนังสือ: `, el('b', {}, book.title)),
    el('div', { class: 'field' }, el('label', {}, 'ผู้ยืม'), userSelect),
    el('div', { class: 'field' }, el('label', {}, 'จำนวนวันยืม (1-60)'), daysInput)
  );
  openModal('ยืมหนังสือให้ผู้ใช้', body, async () => {
    await api('/api/loans', {
      method: 'POST',
      body: { book_id: book.id, user_id: Number(userSelect.value), days: Number(daysInput.value) },
    });
    toast('บันทึกการยืมแล้ว', 'success');
    render();
  });
}

/* ---------------- Loans ---------------- */

async function renderLoans(content) {
  state.loans = await api('/api/loans?status=' + state.loanFilter + (state.loanQuery ? '&q=' + encodeURIComponent(state.loanQuery) : ''));

  const tabs = el('div', { class: 'filter-tabs' },
    [['active', 'กำลังยืม'], ['overdue', 'เกินกำหนด'], ['returned', 'คืนแล้ว'], ['all', 'ทั้งหมด']].map(([key, label]) =>
      el('button', {
        class: state.loanFilter === key ? 'active' : '',
        onclick: () => { state.loanFilter = key; render(); },
      }, label)
    )
  );

  const searchInput = el('input', {
    type: 'search',
    placeholder: 'ค้นหาหนังสือ / ผู้ยืม',
    value: state.loanQuery,
    oninput: (e) => { state.loanQuery = e.target.value; },
    onkeydown: (e) => { if (e.key === 'Enter') render(); },
  });

  const toolbar = el('div', { class: 'toolbar' }, tabs, searchInput, el('button', { class: 'ghost', onclick: () => render() }, 'ค้นหา'));

  const rows = state.loans.map((l) => {
    let statusBadge;
    if (l.returned_at) {
      statusBadge = l.overdue_days > 0
        ? el('span', { class: 'badge warn' }, `คืนช้า ${l.overdue_days} วัน`)
        : el('span', { class: 'badge gray' }, 'คืนแล้ว');
    } else if (l.overdue_days > 0) {
      statusBadge = el('span', { class: 'badge bad' }, `เกินกำหนด ${l.overdue_days} วัน`);
    } else {
      statusBadge = el('span', { class: 'badge ok' }, 'กำลังยืม');
    }
    const actions = [];
    if (!l.returned_at) {
      actions.push(el('button', { class: 'small success', onclick: () => returnLoan(l) }, 'คืนหนังสือ'));
    }
    return el('tr', {},
      el('td', {}, el('div', {}, el('b', {}, esc(l.book_title))), el('div', { class: 'sub' }, esc(l.book_author))),
      el('td', {}, el('div', {}, esc(l.user_name)), el('div', { class: 'sub' }, esc(l.user_email))),
      el('td', {}, fmtDateTime(l.borrowed_at)),
      el('td', {}, fmtDate(l.due_at)),
      el('td', {}, l.returned_at ? fmtDateTime(l.returned_at) : '-'),
      el('td', {}, statusBadge, l.fine > 0 ? el('div', { class: 'sub' }, `ค่าปรับ ${l.fine} บาท`) : null),
      el('td', {}, el('div', { class: 'actions' }, actions))
    );
  });

  const table = state.loans.length === 0
    ? el('div', { class: 'empty' }, 'ไม่มีรายการ')
    : el('div', { class: 'table-wrap' }, el('table', {},
        el('thead', {}, el('tr', {}, ['หนังสือ', 'ผู้ยืม', 'วันที่ยืม', 'กำหนดคืน', 'วันที่คืน', 'สถานะ', 'จัดการ'].map((h) => el('th', {}, h)))),
        el('tbody', {}, rows)
      ));

  content.innerHTML = '';
  content.appendChild(el('div', { class: 'panel' }, el('div', { class: 'panel-head' }, el('h3', {}, `รายการยืม-คืน (${state.loans.length})`), toolbar), table));
}

async function returnLoan(loan) {
  const msg = loan.overdue_days > 0
    ? `คืนหนังสือ "${loan.book_title}" (เกินกำหนด ${loan.overdue_days} วัน ค่าปรับ ${loan.fine} บาท) ใช่หรือไม่?`
    : `คืนหนังสือ "${loan.book_title}" ใช่หรือไม่?`;
  if (!window.confirm(msg)) return;
  try {
    const result = await api(`/api/loans/${loan.id}/return`, { method: 'POST' });
    toast(result.fine > 0 ? `คืนหนังสือแล้ว ค่าปรับ ${result.fine} บาท` : 'คืนหนังสือเรียบร้อย', 'success');
    render();
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* ---------------- Security dashboard (admin) ---------------- */

const LEVEL_LABEL = { info: 'ข้อมูล', warning: 'เตือน', critical: 'วิกฤต' };
const LEVEL_CLASS = { info: 'info', warning: 'warn', critical: 'bad' };
const EVENT_LABEL = {
  login_success: 'เข้าสู่ระบบสำเร็จ',
  login_failed: 'เข้าสู่ระบบล้มเหลว',
  login_blocked_locked: 'พยายามเข้าสู่บัญชีที่ถูกล็อก',
  login_blocked_ip: 'ระงับการเข้าสู่ระบบจาก IP',
  captcha_failed: 'รหัสยืนยันผิด',
  account_locked: 'ล็อกบัญชีชั่วคราว',
  attack_detected: 'ตรวจพบการโจมตี',
  ip_blocked: 'ระงับ IP ที่โจมตีซ้ำ',
  suspicious_activity: 'พฤติกรรมน่าสงสัย',
  rate_limited: 'เรียก API เกินกำหนด',
  csrf_failed: 'โทเคน CSRF ผิด',
  unauthorized_access: 'เข้าถึงโดยไม่มีสิทธิ์',
  forbidden_access: 'ไม่มีสิทธิ์ตามบทบาท',
  register_success: 'สมัครสมาชิก',
  logout: 'ออกจากระบบ',
  admin_action: 'การจัดการโดยผู้ดูแล',
};

async function renderSecurity(content) {
  if (state.user.role !== 'admin') {
    content.innerHTML = '<div class="panel"><div class="empty">เฉพาะผู้ดูแลระบบ</div></div>';
    return;
  }
  const level = state.securityLevel || '';
  const [summary, logs] = await Promise.all([
    api('/api/security/summary'),
    api('/api/security/logs?limit=150' + (level ? '&level=' + level : '')),
  ]);
  const s = summary.stats;
  const cards = [];
  const addCard = (label, value, cls = '', hint = '') =>
    cards.push(el('div', { class: `card ${cls}` },
      el('div', { class: 'label' }, label),
      el('div', { class: 'value' }, value),
      hint ? el('div', { class: 'hint' }, hint) : null
    ));
  addCard('เข้าสู่ระบบสำเร็จ (24 ชม.)', s.logins_24h, 'green');
  addCard('เข้าสู่ระบบล้มเหลว (24 ชม.)', s.failed_logins_24h, s.failed_logins_24h > 0 ? 'red' : 'green');
  addCard('ตรวจพบการโจมตี (24 ชม.)', s.attacks_24h, s.attacks_24h > 0 ? 'red' : 'green');
  addCard('ถูกจำกัด Rate Limit (24 ชม.)', s.rate_limited_24h, s.rate_limited_24h > 0 ? 'amber' : 'green');
  addCard('บัญชีที่ถูกล็อกอยู่', s.locked_accounts, s.locked_accounts > 0 ? 'amber' : 'green');
  addCard('เซสชันที่ใช้งานอยู่', s.active_sessions, 'blue');

  const alertList = summary.alerts.length === 0
    ? el('div', { class: 'empty' }, 'ไม่พบการแจ้งเตือนในขณะนี้')
    : el('div', { class: 'alert-list' }, summary.alerts.map((a) =>
        el('div', { class: `alert-item ${a.level}` },
          el('div', { class: 'alert-head' },
            el('span', { class: `badge ${LEVEL_CLASS[a.level] || 'gray'}` }, LEVEL_LABEL[a.level] || a.level),
            el('b', {}, EVENT_LABEL[a.event_type] || a.event_type),
            el('span', { class: 'sub' }, fmtDateTime(a.created_at))
          ),
          el('div', { class: 'sub' },
            (a.email ? 'บัญชี: ' + a.email + ' · ' : '') + (a.ip ? 'IP: ' + a.ip + ' · ' : '') +
            (a.method && a.path ? a.method + ' ' + a.path + ' · ' : '') + JSON.stringify(a.details || {})
          )
        )
      ));

  const ipRows = summary.suspicious_ips.map((ip) =>
    el('tr', {},
      el('td', {}, el('b', {}, ip.ip || '-')),
      el('td', {}, el('span', { class: `badge ${ip.failed_attempts > 0 ? 'warn' : 'gray'}` }, ip.failed_attempts + ' ครั้ง')),
      el('td', {}, el('span', { class: `badge ${ip.critical_events > 0 ? 'bad' : 'gray'}` }, ip.critical_events + ' เหตุการณ์')),
      el('td', {}, fmtDateTime(ip.last_seen))
    )
  );
  const ipPanel = el('div', { class: 'panel', style: 'margin-bottom:18px' },
    el('div', { class: 'panel-head' }, el('h3', {}, 'IP ที่น่าสงสัย (24 ชม.)')),
    summary.suspicious_ips.length === 0
      ? el('div', { class: 'empty' }, 'ไม่พบ IP ที่น่าสงสัย')
      : el('div', { class: 'table-wrap' }, el('table', {},
          el('thead', {}, el('tr', {}, ['IP', 'เข้าสู่ระบบล้มเหลว', 'เหตุการณ์วิกฤต', 'ล่าสุด'].map((h) => el('th', {}, h)))),
          el('tbody', {}, ipRows)
        ))
  );

  const levelSelect = el('select', {
    style: 'width:auto',
    onchange: (e) => { state.securityLevel = e.target.value; render(); },
  },
    el('option', { value: '' }, 'ทุกระดับ'),
    ['info', 'warning', 'critical'].map((lv) => el('option', { value: lv, selected: level === lv }, LEVEL_LABEL[lv]))
  );

  const logRows = logs.map((l) =>
    el('tr', {},
      el('td', {}, fmtDateTime(l.created_at)),
      el('td', {}, el('span', { class: `badge ${LEVEL_CLASS[l.level] || 'gray'}` }, LEVEL_LABEL[l.level] || l.level)),
      el('td', {}, el('div', {}, el('b', {}, EVENT_LABEL[l.event_type] || l.event_type)), el('div', { class: 'sub' }, l.event_type)),
      el('td', {}, el('div', {}, esc(l.email || '-')), el('div', { class: 'sub' }, l.user_id ? 'user #' + l.user_id : '')),
      el('td', {}, esc(l.ip || '-')),
      el('td', {}, el('div', { class: 'sub' }, (l.method || '') + ' ' + (l.path || ''))),
      el('td', {}, el('div', { class: 'sub', style: 'max-width:260px;word-break:break-word' }, esc(JSON.stringify(l.details || {}))))
    )
  );
  const logPanel = el('div', { class: 'panel' },
    el('div', { class: 'panel-head' },
      el('h3', {}, `บันทึกเหตุการณ์ความปลอดภัย (${logs.length})`),
      el('div', { class: 'toolbar' }, levelSelect, el('button', { class: 'ghost', onclick: () => render() }, '↻ รีเฟรช'))
    ),
    logs.length === 0
      ? el('div', { class: 'empty' }, 'ยังไม่มีบันทึกเหตุการณ์')
      : el('div', { class: 'table-wrap' }, el('table', {},
          el('thead', {}, el('tr', {}, ['เวลา', 'ระดับ', 'เหตุการณ์', 'บัญชี', 'IP', 'เส้นทาง', 'รายละเอียด'].map((h) => el('th', {}, h)))),
          el('tbody', {}, logRows)
        ))
  );

  content.innerHTML = '';
  content.appendChild(el('div', { class: 'cards' }, cards));
  content.appendChild(el('div', { class: 'panel', style: 'margin-bottom:18px' },
    el('div', { class: 'panel-head' }, el('h3', {}, '🔔 การแจ้งเตือนความปลอดภัย')),
    alertList
  ));
  content.appendChild(ipPanel);
  content.appendChild(logPanel);
}

/* ---------------- Users (admin) ---------------- */

async function renderUsers(content) {
  if (state.user.role !== 'admin') {
    content.innerHTML = '<div class="panel"><div class="empty">เฉพาะผู้ดูแลระบบ</div></div>';
    return;
  }
  state.users = await api('/api/users');

  const rows = state.users.map((u) => {
    const roleSelect = el('select', {
      style: 'width:auto',
      onchange: async (e) => {
        try {
          await api(`/api/users/${u.id}`, { method: 'PUT', body: { role: e.target.value } });
          toast('เปลี่ยนบทบาทแล้ว', 'success');
          render();
        } catch (err) {
          toast(err.message, 'error');
          render();
        }
      },
    }, ['member', 'staff', 'admin'].map((r) => el('option', { value: r, selected: u.role === r, disabled: u.id === state.user.id && r !== 'admin' }, ROLE_LABEL[r])));

    const actions = [
      el('button', { class: 'small ghost', onclick: () => resetPassword(u) }, 'รีเซ็ตรหัสผ่าน'),
      u.id === state.user.id ? null : el('button', { class: 'small danger', onclick: () => removeUser(u) }, 'ลบ'),
    ];

    const locked = u.locked_until && new Date(u.locked_until).getTime() > Date.now();
    const securityCell = locked
      ? el('div', { class: 'actions' },
          el('span', { class: 'badge bad' }, '🔒 ถูกล็อก'),
          el('button', { class: 'small ghost', onclick: () => unlockAccount(u) }, 'ปลดล็อก')
        )
      : u.failed_attempts > 0
        ? el('span', { class: 'badge warn' }, `ผิดรหัส ${u.failed_attempts} ครั้ง`)
        : el('span', { class: 'badge ok' }, 'ปกติ');

    return el('tr', {},
      el('td', {}, el('b', {}, esc(u.name)), el('div', { class: 'sub' }, esc(u.email))),
      el('td', {}, roleSelect),
      el('td', {}, u.active_loans > 0 ? el('span', { class: 'badge warn' }, `ยืมค้าง ${u.active_loans} เล่ม`) : el('span', { class: 'badge gray' }, 'ไม่มีค้าง')),
      el('td', {}, securityCell),
      el('td', {}, el('div', {}, u.last_login_at ? 'ล่าสุด ' + fmtDateTime(u.last_login_at) : 'ยังไม่เคยเข้าสู่ระบบ'), el('div', { class: 'sub' }, 'สมัคร ' + fmtDate(u.created_at))),
      el('td', {}, el('div', { class: 'actions' }, actions))
    );
  });

  content.innerHTML = '';
  content.appendChild(el('div', { class: 'panel' },
    el('div', { class: 'panel-head' },
      el('h3', {}, `ผู้ใช้ทั้งหมด (${state.users.length})`),
      el('div', { class: 'toolbar' }, el('button', { onclick: openUserModal }, '＋ เพิ่มผู้ใช้'))
    ),
    el('div', { class: 'table-wrap' }, el('table', {},
      el('thead', {}, el('tr', {}, ['ชื่อ / อีเมล', 'บทบาท', 'การยืม', 'สถานะบัญชี', 'เข้าสู่ระบบล่าสุด', 'จัดการ'].map((h) => el('th', {}, h)))),
      el('tbody', {}, rows)
    ))
  ));
}

async function unlockAccount(user) {
  if (!window.confirm(`ปลดล็อกบัญชี "${user.name}" (${user.email}) ใช่หรือไม่?`)) return;
  try {
    await api('/api/security/unlock', { method: 'POST', body: { email: user.email } });
    toast('ปลดล็อกบัญชีแล้ว', 'success');
    render();
  } catch (err) {
    toast(err.message, 'error');
  }
}

function openUserModal() {
  const nameInput = el('input', { type: 'text', required: true, placeholder: 'ชื่อ-นามสกุล' });
  const emailInput = el('input', { type: 'email', required: true, placeholder: 'user@example.com' });
  const passInput = el('input', { type: 'password', required: true, placeholder: 'อย่างน้อย 8 ตัวอักษร มีตัวอักษรและตัวเลข' });
  const roleSelect = el('select', {},
    ['member', 'staff', 'admin'].map((r) => el('option', { value: r }, ROLE_LABEL[r]))
  );
  const body = el('div', {},
    el('div', { class: 'field' }, el('label', {}, 'ชื่อ'), nameInput),
    el('div', { class: 'field' }, el('label', {}, 'อีเมล'), emailInput),
    el('div', { class: 'field' }, el('label', {}, 'รหัสผ่าน'), passInput),
    el('div', { class: 'field' }, el('label', {}, 'บทบาท'), roleSelect)
  );
  openModal('เพิ่มผู้ใช้', body, async () => {
    await api('/api/users', {
      method: 'POST',
      body: { name: nameInput.value, email: emailInput.value, password: passInput.value, role: roleSelect.value },
    });
    toast('เพิ่มผู้ใช้แล้ว', 'success');
    render();
  });
}

async function resetPassword(user) {
  const password = window.prompt(`ตั้งรหัสผ่านใหม่สำหรับ ${user.name} (อย่างน้อย 8 ตัวอักษร มีตัวอักษรและตัวเลข)`);
  if (!password) return;
  try {
    await api(`/api/users/${user.id}`, { method: 'PUT', body: { password } });
    toast('รีเซ็ตรหัสผ่านแล้ว', 'success');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function removeUser(user) {
  if (!window.confirm(`ลบผู้ใช้ "${user.name}" ใช่หรือไม่?`)) return;
  try {
    await api(`/api/users/${user.id}`, { method: 'DELETE' });
    toast('ลบผู้ใช้แล้ว', 'success');
    render();
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* ---------------- Init ---------------- */

document.addEventListener('DOMContentLoaded', async () => {
  try {
    state.user = await api('/api/auth/me');
  } catch {
    return;
  }
  $('#userName').textContent = state.user.name;
  $('#userRole').textContent = ROLE_LABEL[state.user.role] || state.user.role;
  $('#userAvatar').textContent = (state.user.name || '?').trim().charAt(0).toUpperCase();
  if (state.user.role === 'admin') {
    $('#navUsers').style.display = '';
    $('#navSecurity').style.display = '';
  }
  try {
    state.csrfToken = (await api('/api/auth/csrf')).csrfToken || '';
  } catch {
    state.csrfToken = '';
  }

  document.querySelectorAll('.nav-btn[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => setView(btn.dataset.view));
  });
  $('#logoutBtn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      /* ignore */
    }
    window.location.href = '/login';
  });

  setView('dashboard');
});
