Professional Frontend-only User Management Demo
----------------------------------------------
Files included (open in your browser):
- index.html         Home / links
- register.html      Registration (client-side validation, password strength)
- login.html         Login (password checked against SHA-256 hash)
- profile.html       View/edit profile, change password, sign out
- admin-dashboard.html  Admin-only user listing (promote/demote/edit/delete)
- styles.css         Clean professional styles
- app.js             All JS logic (safe, well-commented)

Notes:
- This demo stores everything in your browser LocalStorage (key: 'users').
- On first run, a default admin will be created:
    email: admin@example.com
    password: Admin@123
  Please change this password after login (use Change Password form).
- For production use, migrate logic to a secure backend with proper authentication and server-side password hashing (bcrypt/argon2).