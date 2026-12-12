// SentinelAuth Static Frontend Client (Java HttpServer + MySQL 8 Backend)
// Bearer session token is kept strictly in memory (never stored in localStorage/sessionStorage).
let authToken = null;
let currentUser = null;
let pendingMfaMethods = [];
let selectedMfaMethod = 'totp';
let latestBackupCodes = [];
let currentTotpSecret = null;
let auditStatusFilter = 'ALL';
let emailOtpTimerId = null;
let sessionPollTimerId = null;
let revocationAlertShown = false;
let emailOtpAutoSent = false;
let adminRoleUnlocked = false;
let adminGrantToken = null;
let adminPasscodeConfigured = null;

const REVOKED_MESSAGE = 'You have been signed out by the user';
const $ = (id) => document.getElementById(id);

function clearBackgroundTimers() {
  if (sessionPollTimerId) {
    window.clearInterval(sessionPollTimerId);
    sessionPollTimerId = null;
  }
  if (emailOtpTimerId) {
    window.clearInterval(emailOtpTimerId);
    emailOtpTimerId = null;
  }
  if (typeof gameTimerId !== 'undefined' && gameTimerId) {
    window.clearInterval(gameTimerId);
    gameTimerId = null;
  }
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute('content', theme === 'cyber' ? '#090A0F' : '#FFFFFF');
  }
  $('themeToggleBtn').textContent = theme === 'cyber' ? 'Royal Gold' : 'Cyber Midnight';
  try {
    window.localStorage.setItem('sentinelauth_theme', theme);
  } catch {
    // Ignore storage quota errors
  }
}

function handleForcedSignOut(message) {
  if (revocationAlertShown) return;
  revocationAlertShown = true;
  clearBackgroundTimers();
  gameActive = false;
  authToken = null;
  currentUser = null;
  $('mfaChallengePanel').classList.add('hidden');
  $('primaryAuthPanel').classList.remove('hidden');
  $('consoleView').classList.add('hidden');
  $('logoutBtn').classList.add('hidden');
  $('authView').classList.remove('hidden');
  const displayMsg = message && message.includes('signed out by the user') ? REVOKED_MESSAGE : message || REVOKED_MESSAGE;
  showAlert('authAlert', displayMsg);
  window.setTimeout(() => {
    try {
      window.alert(REVOKED_MESSAGE);
    } catch {
      // Ignore if alert dialog is blocked
    }
  }, 50);
}

async function apiFetch(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }
  const res = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && currentUser) {
      handleForcedSignOut(data.error || REVOKED_MESSAGE);
    }
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function showAlert(id, message, isSuccess = false) {
  const el = $(id);
  el.textContent = message;
  el.classList.remove('hidden', 'success');
  if (isSuccess) el.classList.add('success');
}

function hideAlert(id) {
  $(id).classList.add('hidden');
}

function createOtpInputs(containerId) {
  const container = $(containerId);
  container.replaceChildren();
  const inputs = [];
  for (let i = 0; i < 6; i++) {
    const input = document.createElement('input');
    input.type = 'text';
    input.inputMode = 'numeric';
    input.maxLength = 1;
    input.className = 'otp-box';
    input.setAttribute('aria-label', `Digit ${i + 1}`);
    input.addEventListener('input', () => {
      input.value = input.value.replace(/\D/g, '').slice(-1);
      if (input.value && i < 5) inputs[i + 1].focus();
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !input.value && i > 0) {
        inputs[i - 1].focus();
      }
    });
    container.appendChild(input);
    inputs.push(input);
  }
  return {
    getValue: () => inputs.map((x) => x.value).join(''),
    setValue: (val) => {
      const clean = String(val || '').replace(/\D/g, '').slice(0, 6);
      inputs.forEach((inp, idx) => {
        inp.value = clean[idx] || '';
      });
    },
  };
}

const mfaTotpOtp = createOtpInputs('mfaOtpDigits');
const mfaEmailOtp = createOtpInputs('mfaEmailDigits');
const enrollTotpOtp = createOtpInputs('enrollOtpDigits');

function renderQrSvg(qrRows) {
  const wrap = $('qrSvgWrap');
  wrap.replaceChildren();
  if (!Array.isArray(qrRows) || qrRows.length === 0) return;

  const size = qrRows.length;
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('width', '176');
  svg.setAttribute('height', '176');
  svg.setAttribute('viewBox', `0 0 ${size + 4} ${size + 4}`);
  svg.setAttribute('shape-rendering', 'crispEdges');

  const bg = document.createElementNS(svgNS, 'rect');
  bg.setAttribute('width', String(size + 4));
  bg.setAttribute('height', String(size + 4));
  bg.setAttribute('fill', '#FFFFFF');
  svg.appendChild(bg);

  for (let y = 0; y < size; y++) {
    const row = qrRows[y];
    for (let x = 0; x < row.length; x++) {
      if (row[x] === '1') {
        const rect = document.createElementNS(svgNS, 'rect');
        rect.setAttribute('x', String(x + 2));
        rect.setAttribute('y', String(y + 2));
        rect.setAttribute('width', '1');
        rect.setAttribute('height', '1');
        rect.setAttribute('fill', '#0F172A');
        svg.appendChild(rect);
      }
    }
  }
  wrap.appendChild(svg);
}

async function computeWebCryptoTotp(base32Secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = base32Secret.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const step = Math.floor(Date.now() / 1000 / 30);
  const counter = new ArrayBuffer(8);
  const view = new DataView(counter);
  view.setUint32(0, Math.floor(step / 0x100000000), false);
  view.setUint32(4, step >>> 0, false);

  const key = await window.crypto.subtle.importKey(
    'raw',
    new Uint8Array(out),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await window.crypto.subtle.sign('HMAC', key, counter));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, '0');
}

function enterConsole(user) {
  currentUser = user;
  revocationAlertShown = false;
  if (emailOtpTimerId) {
    window.clearInterval(emailOtpTimerId);
    emailOtpTimerId = null;
  }
  if (sessionPollTimerId) {
    window.clearInterval(sessionPollTimerId);
  }
  sessionPollTimerId = window.setInterval(async () => {
    if (!authToken || !currentUser) return;
    try {
      await apiFetch('/api/me');
    } catch {
      // 401 handled inside apiFetch -> handleForcedSignOut
    }
  }, 3000);

  mfaTotpOtp.setValue('');
  mfaEmailOtp.setValue('');
  enrollTotpOtp.setValue('');
  $('authView').classList.add('hidden');
  $('consoleView').classList.remove('hidden');
  $('logoutBtn').classList.remove('hidden');

  $('sidebarUsername').textContent = user.username;
  $('sidebarEmail').textContent = user.email;
  renderMfaStatus(user);
  switchConsoleTab('vault');
}

function renderMfaStatus(user) {
  const mfa = user.mfa;
  const count = (mfa.totpEnabled ? 1 : 0) + (mfa.emailOtpEnabled ? 1 : 0);
  $('statProtection').textContent = mfa.mfaConfigured ? 'Protected' : 'Password Only';
  $('statFactors').textContent = `${count}/2`;
  $('statBackups').textContent = String(mfa.backupCodesRemaining);
  $('statRole').textContent = user.role;
  $('guidedStep1Status').textContent = mfa.mfaConfigured ? 'Step 1 Done' : 'Step 1 Pending';
  $('vaultLockState').textContent = mfa.mfaConfigured ? 'MFA Protected' : 'Password Only';

  $('setupTotpBtn').classList.toggle('hidden', mfa.totpEnabled);
  $('showDisableTotpBtn').classList.toggle('hidden', !mfa.totpEnabled);
  $('toggleEmailBtn').textContent = mfa.emailOtpEnabled ? 'Disable Email OTP' : 'Enable Email OTP';
  $('adminUsersCard').classList.toggle('hidden', user.role !== 'ADMIN');
}

function switchConsoleTab(tab) {
  const panels = {
    vault: 'tabVault',
    mfa: 'tabMfa',
    sessions: 'tabSessions',
    audit: 'tabAudit',
    policy: 'tabPolicy',
  };
  Object.entries(panels).forEach(([k, id]) => {
    $(id).classList.toggle('hidden', k !== tab);
  });
  document.querySelectorAll('.nav-item, .bottom-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-tab') === tab);
  });
  hideAlert('consoleAlert');

  if (tab === 'vault') void loadVault();
  if (tab === 'sessions') void loadSessions();
  if (tab === 'audit') void loadAuditLogs();
  if (tab === 'policy' && currentUser?.role === 'ADMIN') void loadAdminUsers();
}

async function loadVault() {
  try {
    const res = await apiFetch('/api/user/vault');
    const v = res.vault;
    $('vaultPoints').textContent = String(v.points ?? 100);
    $('vaultHighScore').textContent = String(v.highScore ?? 0);
    $('vaultGamesPlayed').textContent = String(v.gamesPlayed ?? 0);
    $('vaultDisplayName').value = v.displayName || currentUser?.username || '';
    $('vaultTitleInput').value = v.vaultTitle || 'Vault Member';
    $('vaultBioInput').value = v.bio || '';
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
}

async function loadSessions() {
  const list = $('sessionsList');
  list.replaceChildren();
  try {
    const res = await apiFetch('/api/user/sessions');
    res.sessions.forEach((s) => {
      const row = document.createElement('div');
      row.className = 'list-row';

      const info = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'label-strong';
      title.textContent = s.deviceLabel + (s.isCurrent ? ' (Current Device)' : '');

      const meta = document.createElement('div');
      meta.className = 'muted-xs mono';
      meta.textContent = `${s.ipAddress} · ${s.isMfaVerified ? 'MFA Verified' : 'Factor 1'} · ${new Date(s.createdAt).toLocaleString()}`;
      info.append(title, meta);
      row.appendChild(info);

      if (!s.isCurrent) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-danger';
        btn.textContent = 'Revoke Session';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch('/api/user/sessions/revoke', {
              method: 'POST',
              body: { sessionToken: s.sessionToken },
            });
            await loadSessions();
            showAlert('consoleAlert', 'Device session revoked.', true);
          } catch (err) {
            showAlert('consoleAlert', err.message);
          }
        });
        row.appendChild(btn);
      }
      list.appendChild(row);
    });
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
}

async function loadAuditLogs() {
  const list = $('auditLogsList');
  list.replaceChildren();
  try {
    const path = currentUser?.role === 'ADMIN' ? '/api/admin/logs' : '/api/user/logs';
    const res = await apiFetch(path);
    const q = $('auditSearchInput').value.trim().toLowerCase();

    res.logs
      .filter((l) => (auditStatusFilter === 'ALL' ? true : l.status === auditStatusFilter))
      .filter((l) =>
        !q
          ? true
          : l.action.toLowerCase().includes(q) ||
            l.email.toLowerCase().includes(q) ||
            l.details.toLowerCase().includes(q) ||
            l.ipAddress.toLowerCase().includes(q)
      )
      .forEach((l) => {
        const row = document.createElement('div');
        row.className = 'list-row';

        const left = document.createElement('div');
        const head = document.createElement('div');
        head.className = 'row-gap';

        const action = document.createElement('span');
        action.className = 'mono label-strong';
        action.textContent = l.action;

        const pill = document.createElement('span');
        pill.className = `status-pill status-${l.status}`;
        pill.textContent = l.status;

        head.append(action, pill);
        const detail = document.createElement('div');
        detail.className = 'muted-xs';
        detail.textContent = `${l.email} · ${l.ipAddress} · ${l.details}`;
        left.append(head, detail);

        const time = document.createElement('span');
        time.className = 'mono muted-xs';
        time.textContent = new Date(l.createdAt).toLocaleString();

        row.append(left, time);
        list.appendChild(row);
      });
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
}

async function loadAdminUsers() {
  const list = $('adminUsersList');
  list.replaceChildren();
  try {
    const res = await apiFetch('/api/admin/users');
    res.users.forEach((u) => {
      const row = document.createElement('div');
      row.className = 'list-row';

      const info = document.createElement('div');
      const name = document.createElement('div');
      name.className = 'label-strong';
      name.textContent = `${u.username} (${u.role})`;
      const meta = document.createElement('div');
      meta.className = 'muted-xs mono';
      meta.textContent = `${u.email} · ${u.failedAttempts} failed attempt(s) · ${u.lockedUntil ? 'LOCKED' : 'ACTIVE'}`;
      info.append(name, meta);
      row.appendChild(info);

      if (u.lockedUntil) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-primary-sm';
        btn.textContent = 'Unlock Account';
        btn.addEventListener('click', async () => {
          await apiFetch('/api/admin/unlock', { method: 'POST', body: { userId: u.id } });
          await loadAdminUsers();
          showAlert('consoleAlert', `Unlocked ${u.email}.`, true);
        });
        row.appendChild(btn);
      }
      list.appendChild(row);
    });
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
}

function renderMfaMethodTabs(methods) {
  const tabs = $('mfaMethodTabs');
  tabs.replaceChildren();
  const labels = { totp: 'Authenticator', email_otp: 'Email OTP', backup_code: 'Backup Code' };
  methods.forEach((m) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `seg-btn ${m === selectedMfaMethod ? 'active' : ''}`;
    btn.textContent = labels[m] || m;
    btn.addEventListener('click', () => {
      selectedMfaMethod = m;
      renderMfaMethodTabs(methods);
      if (m === 'email_otp' && !emailOtpAutoSent) {
        emailOtpAutoSent = true;
        void dispatchEmailOtp();
      }
    });
    tabs.appendChild(btn);
  });
  $('mfaTotpBox').classList.toggle('hidden', selectedMfaMethod !== 'totp');
  $('mfaEmailBox').classList.toggle('hidden', selectedMfaMethod !== 'email_otp');
  $('mfaBackupBox').classList.toggle('hidden', selectedMfaMethod !== 'backup_code');
}

// Event Listeners
$('themeToggleBtn').addEventListener('click', () => {
  const curr = document.documentElement.getAttribute('data-theme');
  applyTheme(curr === 'cyber' ? 'gold' : 'cyber');
});

function resetAdminSignupRole() {
  adminRoleUnlocked = false;
  adminGrantToken = null;
  $('regRole').value = 'USER';
  $('regRoleUserBtn').classList.add('active');
  $('regRoleAdminBtn').classList.remove('active', 'unlocked');
  $('regRoleAdminBtn').classList.add('locked');
  $('regRoleAdminBtn').textContent = 'Admin (Locked)';
  $('adminPasscodeBox').classList.add('hidden');
  $('adminUnlockNotice').classList.add('hidden');
  $('adminPasscodeInput').value = '';
  $('adminPasscodeConfirm').value = '';
  hideAlert('adminPasscodeAlert');
}

function activateLoginTab(prefillEmail) {
  $('tabLoginBtn').classList.add('active');
  $('tabRegisterBtn').classList.remove('active');
  $('loginForm').classList.remove('hidden');
  $('registerForm').classList.add('hidden');
  if (prefillEmail) {
    $('loginEmail').value = prefillEmail;
    $('loginPassword').value = '';
  } else if ($('regEmail').value.trim() && !$('loginEmail').value.trim()) {
    $('loginEmail').value = $('regEmail').value.trim();
  }
  hideAlert('authAlert');
  resetAdminSignupRole();
}

function activateRegisterTab() {
  $('tabRegisterBtn').classList.add('active');
  $('tabLoginBtn').classList.remove('active');
  $('registerForm').classList.remove('hidden');
  $('loginForm').classList.add('hidden');
  if ($('loginEmail').value.trim() && !$('regEmail').value.trim()) {
    $('regEmail').value = $('loginEmail').value.trim();
  }
  hideAlert('authAlert');
  resetAdminSignupRole();
}

$('tabLoginBtn').addEventListener('click', () => activateLoginTab());
$('tabRegisterBtn').addEventListener('click', () => activateRegisterTab());

['loginEmail', 'loginPassword', 'regUsername', 'regEmail', 'regPassword'].forEach((id) => {
  $(id).addEventListener('input', () => hideAlert('authAlert'));
});

$('regRoleUserBtn').addEventListener('click', () => {
  $('regRole').value = 'USER';
  $('regRoleUserBtn').classList.add('active');
  $('regRoleAdminBtn').classList.remove('active');
  $('adminPasscodeBox').classList.add('hidden');
  hideAlert('adminPasscodeAlert');
});

$('regRoleAdminBtn').addEventListener('click', async () => {
  if (adminRoleUnlocked && adminGrantToken) {
    $('regRole').value = 'ADMIN';
    $('regRoleUserBtn').classList.remove('active');
    $('regRoleAdminBtn').classList.add('active');
    $('adminPasscodeBox').classList.add('hidden');
    hideAlert('adminPasscodeAlert');
    return;
  }

  hideAlert('adminPasscodeAlert');
  $('adminUnlockNotice').classList.add('hidden');
  $('adminPasscodeBox').classList.remove('hidden');
  try {
    const status = await apiFetch('/api/admin-passcode/status');
    adminPasscodeConfigured = Boolean(status.configured);
  } catch {
    adminPasscodeConfigured = true;
  }
  if (!adminPasscodeConfigured) {
    $('adminPasscodeHeading').textContent = 'Set First-Run Admin Passcode';
    $('adminPasscodeHint').textContent = 'Choose any admin passcode (4+ characters) to protect and enable Admin registration.';
    $('adminPasscodeConfirm').classList.remove('hidden');
    $('verifyAdminPasscodeBtn').textContent = 'Save & Enable Admin';
  } else {
    $('adminPasscodeHeading').textContent = 'Enter Admin Passcode';
    $('adminPasscodeHint').textContent = 'Enter the admin passcode to enable the Admin role option.';
    $('adminPasscodeConfirm').classList.add('hidden');
    $('verifyAdminPasscodeBtn').textContent = 'Unlock Admin Option';
  }
});

$('cancelAdminPasscodeBtn').addEventListener('click', () => {
  $('adminPasscodeBox').classList.add('hidden');
  $('adminPasscodeInput').value = '';
  $('adminPasscodeConfirm').value = '';
  hideAlert('adminPasscodeAlert');
});

async function submitAdminPasscode() {
  hideAlert('adminPasscodeAlert');
  const passcode = $('adminPasscodeInput').value.trim();
  if (!passcode) {
    showAlert('adminPasscodeAlert', 'Please enter the admin passcode.');
    return;
  }
  if (adminPasscodeConfigured === false) {
    if (passcode.length < 4) {
      showAlert('adminPasscodeAlert', 'Admin passcode must be at least 4 characters.');
      return;
    }
    if (passcode !== $('adminPasscodeConfirm').value.trim()) {
      showAlert('adminPasscodeAlert', 'Admin passcodes do not match.');
      return;
    }
  }
  try {
    const endpoint = adminPasscodeConfigured === false ? '/api/admin-passcode/setup' : '/api/admin-passcode/verify';
    const res = await apiFetch(endpoint, { method: 'POST', body: { passcode } });
    adminGrantToken = res.adminGrantToken;
    adminRoleUnlocked = true;
    adminPasscodeConfigured = true;
    $('adminPasscodeBox').classList.add('hidden');
    $('adminPasscodeInput').value = '';
    $('adminPasscodeConfirm').value = '';
    $('regRoleAdminBtn').classList.remove('locked');
    $('regRoleAdminBtn').classList.add('unlocked');
    $('regRoleAdminBtn').textContent = 'Admin (Enabled)';
    $('adminUnlockNotice').classList.remove('hidden');
  } catch (err) {
    showAlert('adminPasscodeAlert', err.message);
  }
}

$('verifyAdminPasscodeBtn').addEventListener('click', () => void submitAdminPasscode());
$('adminPasscodeInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    void submitAdminPasscode();
  }
});

$('regPassword').addEventListener('input', (e) => {
  const pw = e.target.value;
  const checks = [
    pw.length >= 8,
    /[A-Z]/.test(pw),
    /[a-z]/.test(pw),
    /\d/.test(pw),
    /[^A-Za-z0-9]/.test(pw),
  ];
  const score = checks.filter(Boolean).length;
  $('strengthScore').textContent = `${score}/5 checks`;
  Array.from($('strengthBars').children).forEach((bar, idx) => {
    bar.classList.toggle('on', idx < score);
  });
});

$('registerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAlert('authAlert');
  const selectedRole = $('regRole').value;
  if (selectedRole === 'ADMIN' && (!adminRoleUnlocked || !adminGrantToken)) {
    showAlert('authAlert', 'Please unlock the Admin option with the admin passcode first.');
    return;
  }
  try {
    const res = await apiFetch('/api/register', {
      method: 'POST',
      body: {
        username: $('regUsername').value,
        email: $('regEmail').value,
        password: $('regPassword').value,
        role: selectedRole,
        adminGrantToken: selectedRole === 'ADMIN' ? adminGrantToken : undefined,
      },
    });
    authToken = res.token;
    resetAdminSignupRole();
    enterConsole(res.user);
    if (Array.isArray(res.backupCodes)) {
      latestBackupCodes = res.backupCodes;
      const grid = $('regCodesGrid');
      grid.replaceChildren();
      res.backupCodes.forEach((c) => {
        const chip = document.createElement('div');
        chip.className = 'code-chip';
        chip.textContent = c;
        grid.appendChild(chip);
      });
      $('regCodesModal').classList.remove('hidden');
    }
  } catch (err) {
    const alertEl = $('authAlert');
    alertEl.replaceChildren();
    const msgSpan = document.createElement('span');
    msgSpan.textContent = err.message;
    alertEl.appendChild(msgSpan);
    if (String(err.message || '').toLowerCase().includes('already exists')) {
      const switchBtn = document.createElement('button');
      switchBtn.type = 'button';
      switchBtn.className = 'btn-secondary';
      switchBtn.style.marginLeft = '10px';
      switchBtn.textContent = 'Switch to Sign In';
      switchBtn.addEventListener('click', () => activateLoginTab($('regEmail').value.trim()));
      alertEl.appendChild(switchBtn);
    }
    alertEl.classList.remove('hidden', 'success');
  }
});

$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAlert('authAlert');
  try {
    const res = await apiFetch('/api/login', {
      method: 'POST',
      body: { email: $('loginEmail').value, password: $('loginPassword').value },
    });
    authToken = res.token;
    if (res.mfaRequired) {
      pendingMfaMethods = res.availableMethods;
      selectedMfaMethod = pendingMfaMethods[0] || 'totp';
      emailOtpAutoSent = false;
      $('sandboxInboxBox').classList.add('hidden');
      $('emailOtpTimerText').textContent = 'Expires in 3 minutes';
      $('primaryAuthPanel').classList.add('hidden');
      $('mfaChallengePanel').classList.remove('hidden');
      $('mfaMaskedEmail').textContent = `Account: ${res.maskedEmail}`;
      renderMfaMethodTabs(pendingMfaMethods);
      if (selectedMfaMethod === 'email_otp') {
        emailOtpAutoSent = true;
        void dispatchEmailOtp();
      }
    } else {
      enterConsole(res.user);
    }
  } catch (err) {
    showAlert('authAlert', err.message);
  }
});

$('cancelMfaBtn').addEventListener('click', () => {
  clearBackgroundTimers();
  emailOtpAutoSent = false;
  authToken = null;
  $('sandboxInboxBox').classList.add('hidden');
  $('emailOtpTimerText').textContent = 'Expires in 3 minutes';
  $('mfaChallengePanel').classList.add('hidden');
  $('primaryAuthPanel').classList.remove('hidden');
  hideAlert('mfaAlert');
});

async function dispatchEmailOtp() {
  hideAlert('mfaAlert');
  try {
    const res = await apiFetch('/api/mfa/email-otp/send', { method: 'POST', body: {} });
    const ttlMs = res.serverNow && res.expiresAt
      ? Math.max(1000, res.expiresAt - res.serverNow)
      : (res.ttlSeconds || 180) * 1000;
    const localExpiresAt = Date.now() + ttlMs;
    if (emailOtpTimerId) window.clearInterval(emailOtpTimerId);
    const updateTimer = () => {
      const rem = Math.max(0, Math.ceil((localExpiresAt - Date.now()) / 1000));
      $('emailOtpTimerText').textContent = `Expires in ${Math.floor(rem / 60)}:${String(rem % 60).padStart(2, '0')}`;
      if (rem === 0 && emailOtpTimerId) window.clearInterval(emailOtpTimerId);
    };
    updateTimer();
    emailOtpTimerId = window.setInterval(updateTimer, 1000);
    if (res.message) {
      showAlert('mfaAlert', res.message, true);
    }

    const inbox = await apiFetch('/api/sandbox-inbox');
    if (inbox.messages && inbox.messages.length > 0) {
      const list = $('sandboxInboxList');
      list.replaceChildren();
      inbox.messages.forEach((msg) => {
        const row = document.createElement('div');
        row.className = 'row-between';
        const txt = document.createElement('span');
        txt.className = 'muted-xs';
        txt.textContent = `${msg.subject} (${msg.toEmail})`;
        const fill = document.createElement('button');
        fill.type = 'button';
        fill.className = 'btn-primary-sm mono';
        fill.textContent = `Fill ${msg.code}`;
        fill.addEventListener('click', () => mfaEmailOtp.setValue(msg.code));
        row.append(txt, fill);
        list.appendChild(row);
      });
      $('sandboxInboxBox').classList.remove('hidden');
    }
  } catch (err) {
    showAlert('mfaAlert', err.message);
  }
}

$('sendEmailOtpBtn').addEventListener('click', () => void dispatchEmailOtp());

$('mfaVerifyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAlert('mfaAlert');
  const code =
    selectedMfaMethod === 'totp'
      ? mfaTotpOtp.getValue()
      : selectedMfaMethod === 'email_otp'
        ? mfaEmailOtp.getValue()
        : $('mfaBackupInput').value;
  try {
    const res = await apiFetch('/api/verify-mfa', {
      method: 'POST',
      body: { method: selectedMfaMethod, code },
    });
    $('mfaChallengePanel').classList.add('hidden');
    $('primaryAuthPanel').classList.remove('hidden');
    enterConsole(res.user);
  } catch (err) {
    showAlert('mfaAlert', err.message);
  }
});

$('logoutBtn').addEventListener('click', async () => {
  clearBackgroundTimers();
  gameActive = false;
  try {
    await apiFetch('/api/logout', { method: 'POST', body: {} });
  } catch {
    // Clear memory token anyway
  }
  authToken = null;
  currentUser = null;
  $('consoleView').classList.add('hidden');
  $('logoutBtn').classList.add('hidden');
  $('authView').classList.remove('hidden');
});

document.querySelectorAll('.nav-item, .bottom-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchConsoleTab(btn.getAttribute('data-tab')));
});

$('setupTotpBtn').addEventListener('click', async () => {
  try {
    const res = await apiFetch('/api/mfa/totp/setup', { method: 'POST', body: {} });
    currentTotpSecret = res.secret;
    $('totpSecretText').textContent = res.secret;
    renderQrSvg(res.qrRows);
    $('totpWizard').classList.remove('hidden');
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('fillSimTotpBtn').addEventListener('click', async () => {
  if (!currentTotpSecret) return;
  const code = await computeWebCryptoTotp(currentTotpSecret);
  enrollTotpOtp.setValue(code);
});

$('enableTotpForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await apiFetch('/api/mfa/totp/enable', {
      method: 'POST',
      body: { code: enrollTotpOtp.getValue() },
    });
    currentUser = res.user;
    $('totpWizard').classList.add('hidden');
    renderMfaStatus(res.user);
    showAlert('consoleAlert', 'Authenticator App (TOTP) activated.', true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('showDisableTotpBtn').addEventListener('click', () => $('disableTotpForm').classList.toggle('hidden'));
$('disableTotpForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await apiFetch('/api/mfa/totp/disable', {
      method: 'POST',
      body: { password: $('disableTotpPass').value, code: $('disableTotpCode').value },
    });
    currentUser = res.user;
    $('disableTotpForm').classList.add('hidden');
    renderMfaStatus(res.user);
    showAlert('consoleAlert', 'TOTP disabled.', true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('toggleEmailBtn').addEventListener('click', () => $('emailToggleForm').classList.toggle('hidden'));
$('emailToggleForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await apiFetch('/api/mfa/email/toggle', {
      method: 'POST',
      body: { password: $('emailTogglePass').value, enabled: !currentUser.mfa.emailOtpEnabled },
    });
    currentUser = res.user;
    $('emailToggleForm').classList.add('hidden');
    $('emailTogglePass').value = '';
    renderMfaStatus(res.user);
    showAlert('consoleAlert', 'Updated Email OTP status.', true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('showRegenBtn').addEventListener('click', () => $('regenForm').classList.toggle('hidden'));
$('regenForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await apiFetch('/api/mfa/backup-codes/regenerate', {
      method: 'POST',
      body: { password: $('regenPass').value },
    });
    currentUser = res.user;
    latestBackupCodes = res.backupCodes;
    $('regenForm').classList.add('hidden');
    $('regenPass').value = '';
    const grid = $('revealedCodesGrid');
    grid.replaceChildren();
    res.backupCodes.forEach((c) => {
      const chip = document.createElement('div');
      chip.className = 'code-chip';
      chip.textContent = c;
      grid.appendChild(chip);
    });
    $('revealedCodesBox').classList.remove('hidden');
    renderMfaStatus(res.user);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('copyCodesBtn').addEventListener('click', () => navigator.clipboard.writeText(latestBackupCodes.join('\n')));
$('copyRegCodesBtn').addEventListener('click', () => navigator.clipboard.writeText(latestBackupCodes.join('\n')));
$('closeRegCodesBtn').addEventListener('click', () => $('regCodesModal').classList.add('hidden'));
$('downloadCodesBtn').addEventListener('click', () => {
  const blob = new Blob([latestBackupCodes.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'sentinel-auth-backup-codes.txt';
  a.click();
  URL.revokeObjectURL(url);
});

$('refreshSessionsBtn').addEventListener('click', () => void loadSessions());
$('revokeOthersBtn').addEventListener('click', async () => {
  try {
    const res = await apiFetch('/api/user/sessions/revoke', { method: 'POST', body: { revokeOthers: true } });
    await loadSessions();
    showAlert('consoleAlert', `Revoked ${res.revokedCount ?? 0} other session(s).`, true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('refreshAuditBtn').addEventListener('click', () => void loadAuditLogs());
$('auditSearchInput').addEventListener('input', () => void loadAuditLogs());
document.querySelectorAll('#auditFilterTabs .seg-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#auditFilterTabs .seg-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    auditStatusFilter = btn.getAttribute('data-status');
    void loadAuditLogs();
  });
});

$('changePasswordForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/api/user/password', {
      method: 'POST',
      body: {
        currentPassword: $('currPassInput').value,
        newPassword: $('newPassInput').value,
        revokeOthers: $('revokeOthersOnPass').checked,
      },
    });
    $('currPassInput').value = '';
    $('newPassInput').value = '';
    showAlert('consoleAlert', 'Password updated with BCrypt.', true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

$('refreshAdminUsersBtn').addEventListener('click', () => void loadAdminUsers());

// Vault Profile Save
$('vaultProfileForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/api/user/vault/profile', {
      method: 'POST',
      body: {
        displayName: $('vaultDisplayName').value,
        vaultTitle: $('vaultTitleInput').value,
        bio: $('vaultBioInput').value,
      },
    });
    await loadVault();
    showAlert('consoleAlert', 'Protected Vault profile saved.', true);
  } catch (err) {
    showAlert('consoleAlert', err.message);
  }
});

// Cyber Reflex Vault Mini-Game
let gameTimerId = null;
let gameScore = 0;
let gameCombo = 1;
let gameHits = 0;
let gameActive = false;
const vaultTiles = Array.from({ length: 12 }, () => ({ kind: 'idle', expiresAt: 0 }));

function renderVaultGameGrid() {
  const grid = $('vaultGameGrid');
  if (!grid) return;
  grid.replaceChildren();
  vaultTiles.forEach((tile, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `vault-node ${tile.kind === 'idle' ? '' : tile.kind}`;
    btn.disabled = !gameActive;
    btn.textContent =
      tile.kind === 'target'
        ? `+${15 * gameCombo}`
        : tile.kind === 'bonus'
          ? `+${35 * gameCombo}`
          : tile.kind === 'hazard'
            ? '-10'
            : `NODE ${idx + 1}`;
    btn.addEventListener('click', () => {
      if (!gameActive) return;
      const curr = vaultTiles[idx];
      vaultTiles[idx] = { kind: 'idle', expiresAt: 0 };
      if (curr.kind === 'hazard') {
        gameCombo = 1;
        gameScore = Math.max(0, gameScore - 10);
      } else if (curr.kind === 'target' || curr.kind === 'bonus') {
        gameScore += (curr.kind === 'bonus' ? 35 : 15) * gameCombo;
        gameHits += 1;
        gameCombo = Math.min(4, gameCombo + 1);
      } else {
        gameCombo = 1;
      }
      $('gameScoreText').textContent = String(gameScore);
      $('gameComboText').textContent = `x${gameCombo}`;
      $('gameHitsText').textContent = String(gameHits);
      renderVaultGameGrid();
    });
    grid.appendChild(btn);
  });
}

renderVaultGameGrid();

$('startVaultGameBtn').addEventListener('click', () => {
  if (gameTimerId) window.clearInterval(gameTimerId);
  gameScore = 0;
  gameCombo = 1;
  gameHits = 0;
  gameActive = true;
  vaultTiles.forEach((t) => {
    t.kind = 'idle';
    t.expiresAt = 0;
  });
  $('gameScoreText').textContent = '0';
  $('gameComboText').textContent = 'x1';
  $('gameHitsText').textContent = '0';
  const endAt = Date.now() + 20000;

  gameTimerId = window.setInterval(async () => {
    const now = Date.now();
    const rem = Math.max(0, Math.ceil((endAt - now) / 1000));
    $('gameTimerText').textContent = `${rem}s`;
    if (rem === 0) {
      window.clearInterval(gameTimerId);
      gameTimerId = null;
      gameActive = false;
      vaultTiles.forEach((t) => {
        t.kind = 'idle';
        t.expiresAt = 0;
      });
      renderVaultGameGrid();
      try {
        await apiFetch('/api/user/vault/score', { method: 'POST', body: { score: gameScore } });
        await loadVault();
        showAlert('consoleAlert', `Saved +${gameScore} points to your protected Vault!`, true);
      } catch (err) {
        showAlert('consoleAlert', err.message);
      }
      return;
    }

    vaultTiles.forEach((t) => {
      if (t.expiresAt <= now) {
        t.kind = 'idle';
        t.expiresAt = 0;
      }
    });
    const active = vaultTiles.filter((t) => t.kind === 'target' || t.kind === 'bonus').length;
    if (active < 3) {
      const idles = vaultTiles
        .map((t, i) => (t.kind === 'idle' ? i : -1))
        .filter((i) => i !== -1);
      if (idles.length > 0) {
        const pick = idles[Math.floor(Math.random() * idles.length)];
        const roll = Math.random();
        vaultTiles[pick] = {
          kind: roll < 0.18 ? 'bonus' : roll < 0.3 ? 'hazard' : 'target',
          expiresAt: now + 1400,
        };
      }
    }
    renderVaultGameGrid();
  }, 350);
});

// Live 30s TOTP helper refresh
window.setInterval(async () => {
  const secLeft = 30 - (Math.floor(Date.now() / 1000) % 30);
  $('challengeTotpTimer').textContent = `${secLeft}s`;
  if (currentTotpSecret && !$('totpWizard').classList.contains('hidden')) {
    const code = await computeWebCryptoTotp(currentTotpSecret);
    $('fillSimTotpBtn').textContent = `Fill ${code} (${secLeft}s)`;
  }
}, 1000);

// Init saved theme
try {
  const saved = window.localStorage.getItem('sentinelauth_theme');
  applyTheme(saved === 'gold' ? 'gold' : 'cyber');
} catch {
  applyTheme('cyber');
}
