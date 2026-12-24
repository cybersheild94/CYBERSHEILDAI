CYBERSHIELD AI — Dual Login UI update

Included:
- templates/login.html: animated User Login / Admin Login portal selector.
- templates/index.html: separate User Login and Admin Login entry buttons.
- static/css/style.css: added responsive dual-login styling and motion.
- static/js/app.js: switches portal appearance and submits login_role=user|admin.
- Other supplied templates copied into templates/ for convenience.

IMPORTANT BACKEND SECURITY INTEGRATION
The supplied files did not include your Flask/Python backend (app.py or routes.py).
The UI sends a hidden POST field named `login_role` with value `user` or `admin`.
Your existing POST /login handler MUST validate the authenticated account's actual
database role against login_role before creating a session. Never trust the hidden
field to grant admin access. If the role does not match, reject login with a generic
error. After authentication, redirect admins to /admin and users to /dashboard.
The GET /login route may read ?role=admin or ?role=user to preselect the initial tab;
the page currently defaults to User Login, while the selector is interactive.

Expected layout:
templates/
  base.html, index.html, login.html, register.html, dashboard.html,
  history.html, result.html, admin.html
static/
  css/style.css
  js/app.js

This is a UI/template update, not a complete backend authentication rewrite.
