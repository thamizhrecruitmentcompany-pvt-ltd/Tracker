# Thamizh Recruitment Company — Application Tracker (Vercel edition)

A bilingual public application-status lookup and a separate staff/Super Admin dashboard. The public page only asks for Application ID + PIN. Germany is created automatically on the first database initialization.

## Hosting stack

- Vercel: website and serverless Express API
- Neon PostgreSQL: persistent shared application database
- PostgreSQL-backed sessions: staff logins remain usable across serverless function instances

SQLite/local file storage has been removed from this Vercel edition because Vercel function filesystems are not a reliable persistent database.

## Deploy to Vercel

### 1. Create a Neon database

1. Create a project at https://neon.tech/.
2. Copy the **pooled** PostgreSQL connection string (the hostname commonly contains `-pooler`). It should begin with `postgresql://`. The pooled connection is recommended for serverless deployments.
3. Keep the connection string private. Do not put it in frontend JavaScript or commit it to GitHub.

### 2. Push this project to GitHub

Upload the contents of this folder to a new private GitHub repository. Do not upload `.env` files or secrets.

### 3. Import into Vercel

1. In Vercel, choose **Add New → Project** and import the GitHub repository.
2. Vercel should detect the included `vercel.json` and Node.js API entry point.
3. Add these Environment Variables under **Project → Settings → Environment Variables**:

| Variable | Value |
|---|---|
| `DATABASE_URL` | Neon PostgreSQL connection string |
| `SESSION_SECRET` | A long random secret (at least 32 random bytes) |
| `SUPERADMIN_USERNAME` | Your chosen Super Admin username |
| `SUPERADMIN_PASSWORD` | A strong unique password (10+ characters) |
| `NODE_ENV` | `production` |

Generate a secret locally with Node.js: `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`.

4. Deploy. On first request, the app creates its database tables, session table, initial Germany folder and initial Super Admin account.
5. Open the deployed URL and test `/api/health`; it should return `{"ok":true}`.

### 4. Important first-login steps

- Sign in using the Super Admin username and password you configured in Vercel.
- Create staff accounts from the Staff Accounts tab (up to 10 initial staff accounts).
- Create a test client in Germany and test its Application ID + PIN in a private/incognito browser window.
- Do not use real client records until you have reviewed the deployment, access controls, privacy obligations and backup process.

## Local development

The Vercel edition uses PostgreSQL locally too. Set `DATABASE_URL`, `SESSION_SECRET`, `SUPERADMIN_USERNAME`, and `SUPERADMIN_PASSWORD` in your terminal environment, then run:

```bash
npm install
npm start
```

Open `http://localhost:3000`.

## Included features

- Client lookup by generated Application ID and six-digit PIN.
- PINs generated randomly and stored as bcrypt hashes; PIN is shown once to the staff member who creates the application for manual sharing.
- Separate staff and Super Admin roles.
- Germany country folder created automatically; Super Admin can add country folders.
- Staff can add unlimited chronological status updates. Each update records a server timestamp and staff identity internally; staff identity is not shown to clients.
- Super Admin can edit/delete updates, edit client details, reset PINs, delete applications, create/disable staff accounts.
- No passport, visa, or document upload/number fields.
- PostgreSQL-backed session storage and secure production cookies.

## Operational and security notes

This is a deployment-adapted starter, not a formal security audit. Before production use, arrange automated database backups, test restore procedures, review data-retention/privacy requirements, monitor logs, rotate secrets if exposed, and consider adding CSRF protection and stronger audit logging. Keep dependencies updated. SMS delivery is not included; PINs are shared manually, so there is no SMS charge in this version.
