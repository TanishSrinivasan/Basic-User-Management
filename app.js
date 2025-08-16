/*
  app.js - Frontend-only User Management using LocalStorage
  - Stores users as array under key 'users'
  - Stores current user session under 'currentUser'
  - Passwords are stored as SHA-256 hashes (using Web Crypto API)
  - Includes helper functions for robust validation and admin protection
*/

/* Utilities */
const STORAGE_USERS = 'users';
const STORAGE_CURRENT = 'currentUser';

function uid(prefix='u') {
  return prefix + Date.now().toString(36) + Math.random().toString(36).slice(2,8);
}

async function hashPassword(password) {
  const enc = new TextEncoder();
  const data = enc.encode(password);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2,'0')).join('');
}

function getUsers(){ try { return JSON.parse(localStorage.getItem(STORAGE_USERS)) || []; } catch(e){ return []; } }
function saveUsers(list){ localStorage.setItem(STORAGE_USERS, JSON.stringify(list)); }
function getCurrentUser(){ try { return JSON.parse(localStorage.getItem(STORAGE_CURRENT)); } catch(e){ return null; } }
function setCurrentUser(u){ localStorage.setItem(STORAGE_CURRENT, JSON.stringify(u)); }
function clearCurrentUser(){ localStorage.removeItem(STORAGE_CURRENT); }

/* Initialize - ensure an admin exists */
(async function ensureAdmin(){
  let users = getUsers();
  if (!users.find(u => u.role === 'admin')){
    const adminPassword = 'Admin@123'; // pre-seeded - advise to change
    const pwHash = await hashPassword(adminPassword);
    users.push({ id: uid('u'), username: 'admin', email: 'admin@example.com', passwordHash: pwHash, role: 'admin', createdAt: new Date().toISOString() });
    saveUsers(users);
    console.info('[app] Created default admin (email: admin@example.com, password: Admin@123)');
  }
})();

/* Validation helpers */
function validateEmail(email){ return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function passwordStrength(pw){
  let score = 0;
  if (pw.length >= 8) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[a-z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return score; // 0..5
}

/* --- Register flow ---
   Expects fields: username, email, password, confirmPassword
*/
async function registerHandler(form, feedbackEl){
  try {
    const username = form.username.value.trim();
    const email = form.email.value.trim().toLowerCase();
    const password = form.password.value;
    const confirm = form.confirm.value;

    // Basic validations
    if (!username || !email || !password){ showError(feedbackEl, 'Please complete all fields'); return; }
    if (!validateEmail(email)){ showError(feedbackEl, 'Invalid email address'); return; }
    if (password !== confirm){ showError(feedbackEl, 'Passwords do not match'); return; }
    const strength = passwordStrength(password);
    if (strength < 3){ showError(feedbackEl, 'Password is too weak — use longer password with numbers/symbols'); return; }

    let users = getUsers();
    if (users.some(u => u.email === email)){ showError(feedbackEl, 'Email already registered'); return; }
    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())){ showError(feedbackEl, 'Username already taken'); return; }

    const hash = await hashPassword(password);
    const newUser = { id: uid('u'), username, email, passwordHash: hash, role: 'user', createdAt: new Date().toISOString() };
    users.push(newUser);
    saveUsers(users);
    showSuccess(feedbackEl, 'Account created — you can now login');
    form.reset();
  } catch(err){
    console.error(err); showError(feedbackEl, 'Registration failed — try again');
  }
}

/* --- Login flow ---
   Expects: email, password
*/
async function loginHandler(form, feedbackEl){
  try {
    const email = form.email.value.trim().toLowerCase();
    const password = form.password.value;
    if (!email || !password){ showError(feedbackEl, 'Please enter email and password'); return; }
    const users = getUsers();
    const target = users.find(u => u.email === email);
    if (!target){ showError(feedbackEl, 'Invalid credentials'); return; }
    const hash = await hashPassword(password);
    if (hash !== target.passwordHash){ showError(feedbackEl, 'Invalid credentials'); return; }
    // create a session object without exposing passwordHash
    const session = { id: target.id, username: target.username, email: target.email, role: target.role };
    setCurrentUser(session);
    showSuccess(feedbackEl, 'Login successful — redirecting...');
    setTimeout(()=>{ window.location.href = 'profile.html'; }, 700);
  } catch(err){ console.error(err); showError(feedbackEl, 'Login failed — try again'); }
}

/* --- Profile update (username/email) --- */
async function profileSaveHandler(form, feedbackEl){
  try {
    const username = form.username.value.trim();
    const email = form.email.value.trim().toLowerCase();
    const user = getCurrentUser();
    if (!user){ showError(feedbackEl, 'Not logged in'); return; }
    if (!username || !email){ showError(feedbackEl, 'Complete all fields'); return; }
    if (!validateEmail(email)){ showError(feedbackEl, 'Invalid email'); return; }

    let users = getUsers();
    // check for conflicts with other users
    if (users.some(u => u.email === email && u.id !== user.id)){ showError(feedbackEl, 'Email in use by another account'); return; }
    if (users.some(u => u.username.toLowerCase() === username.toLowerCase() && u.id !== user.id)){ showError(feedbackEl, 'Username taken'); return; }

    users = users.map(u => {
      if (u.id === user.id){ u.username = username; u.email = email; }
      return u;
    });
    saveUsers(users);
    // update session
    const updated = { id: user.id, username, email, role: user.role };
    setCurrentUser(updated);
    showSuccess(feedbackEl, 'Profile updated');
  } catch(err){ console.error(err); showError(feedbackEl, 'Save failed'); }
}

/* --- Change password --- */
async function changePasswordHandler(form, feedbackEl){
  try {
    const oldp = form.oldPassword.value;
    const newp = form.newPassword.value;
    const confirm = form.confirmNew.value;
    const user = getCurrentUser();
    if (!user){ showError(feedbackEl, 'Not logged in'); return; }
    if (!oldp || !newp){ showError(feedbackEl, 'Complete all fields'); return; }
    if (newp !== confirm){ showError(feedbackEl, 'New passwords do not match'); return; }
    if (passwordStrength(newp) < 3){ showError(feedbackEl, 'New password too weak'); return; }

    const users = getUsers();
    const target = users.find(u => u.id === user.id);
    if (!target){ showError(feedbackEl, 'User not found'); return; }
    const oldHash = await hashPassword(oldp);
    if (oldHash !== target.passwordHash){ showError(feedbackEl, 'Old password is incorrect'); return; }
    target.passwordHash = await hashPassword(newp);
    saveUsers(users);
    showSuccess(feedbackEl, 'Password changed successfully');
    form.reset();
  } catch(err){ console.error(err); showError(feedbackEl, 'Change password failed'); }
}

/* --- Admin utilities --- */
function requireAdminOrRedirect() {
  const user = getCurrentUser();
  if (!user || user.role !== 'admin') {
    document.body.innerHTML = '<div class="container"><div class="card"><p class="notice error">Access denied — admin only. <a href="login.html">Login</a></p></div></div>';
    throw new Error('Admin required');
  }
}

function adminListUsers(tableBodyEl){
  const users = getUsers();
  tableBodyEl.innerHTML = '';
  users.forEach((u, i) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${i+1}</td><td>${escapeHtml(u.username)}</td><td>${escapeHtml(u.email)}</td><td>${escapeHtml(u.role)}</td><td>
      <div class="row">
        <button class="icon-btn" data-action="edit" data-id="${u.id}">Edit</button>
        <button class="icon-btn" data-action="role" data-id="${u.id}">${u.role==='admin'?'Demote':'Promote'}</button>
        <button class="icon-btn" data-action="delete" data-id="${u.id}">Delete</button>
      </div>
    </td>`;
    tableBodyEl.appendChild(tr);
  });
}

function escapeHtml(text){ return String(text).replace(/[&<>"']/g, function(m){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":"&#39;"})[m]; }); }

function adminHandleAction(action, id){
  let users = getUsers();
  const idx = users.findIndex(u => u.id === id);
  if (idx === -1) return;
  if (action === 'delete'){
    if (!confirm('Delete user? This action cannot be undone.')) return;
    users.splice(idx,1);
    saveUsers(users);
    location.reload();
  } else if (action === 'role'){
    const u = users[idx];
    u.role = u.role === 'admin' ? 'user' : 'admin';
    saveUsers(users);
    location.reload();
  } else if (action === 'edit'){
    const u = users[idx];
    const newUsername = prompt('New username', u.username);
    if (!newUsername) return;
    u.username = newUsername.trim();
    saveUsers(users);
    location.reload();
  }
}

/* --- UI helpers --- */
function showError(el, message){ el.className = 'notice error'; el.textContent = message; }
function showSuccess(el, message){ el.className = 'notice success'; el.textContent = message; }

/* Expose handlers for pages */
window.app = {
  registerHandler,
  loginHandler,
  profileSaveHandler,
  changePasswordHandler,
  requireAdminOrRedirect,
  adminListUsers,
  adminHandleAction,
  getCurrentUser
};