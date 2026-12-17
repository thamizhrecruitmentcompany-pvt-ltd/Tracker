const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');

if (process.env.NODE_ENV === 'production' && (!process.env.DATABASE_URL || !process.env.SESSION_SECRET || !process.env.SUPERADMIN_PASSWORD)) {
  throw new Error('Set DATABASE_URL, SESSION_SECRET and SUPERADMIN_PASSWORD in Vercel Environment Variables.');
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : undefined, max: 5 });
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '100kb' }));
let ready;
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('staff','superadmin')), display_name TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS countries (id BIGSERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS clients (id BIGSERIAL PRIMARY KEY, tracking_id TEXT UNIQUE NOT NULL, pin_hash TEXT NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL, job_role TEXT DEFAULT '', country_id BIGINT NOT NULL REFERENCES countries(id), assigned_to BIGINT REFERENCES users(id), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, created_by BIGINT REFERENCES users(id));
    CREATE TABLE IF NOT EXISTS updates (id BIGSERIAL PRIMARY KEY, client_id BIGINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE, message TEXT NOT NULL, created_at TEXT NOT NULL, created_by BIGINT REFERENCES users(id), edited_at TEXT, edited_by BIGINT REFERENCES users(id));
    CREATE TABLE IF NOT EXISTS user_sessions (sid VARCHAR NOT NULL PRIMARY KEY, sess JSON NOT NULL, expire TIMESTAMP(6) NOT NULL);
    CREATE INDEX IF NOT EXISTS user_sessions_expire_idx ON user_sessions(expire);
  `);
  const now = new Date().toISOString();
  await pool.query('INSERT INTO countries(name,created_at) VALUES($1,$2) ON CONFLICT(name) DO NOTHING', ['Germany', now]);
  const existing = await pool.query("SELECT id FROM users WHERE role='superadmin' LIMIT 1");
  if (!existing.rowCount) {
    const username = process.env.SUPERADMIN_USERNAME || 'superadmin';
    const password = process.env.SUPERADMIN_PASSWORD || 'ChangeMe-123!';
    await pool.query('INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES($1,$2,$3,$4,$5)', [username, bcrypt.hashSync(password, 12), 'superadmin', 'Super Admin', now]);
    console.log('Initial Super Admin created:', username);
  }
}
const ensureDb = async (req,res,next) => { try { ready ||= initDb(); await ready; next(); } catch(e) { console.error('Database initialization failed',e); res.status(500).json({error:'Database is not ready. Check deployment configuration.'}); } };
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const pinLimiter = rateLimit({ windowMs: 15*60*1000, limit: 15, standardHeaders: true, legacyHeaders: false });
const now = () => new Date().toISOString();
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:'Please sign in.'});
const requireStaff = (req,res,next) => requireAuth(req,res,() => ['staff','superadmin'].includes(req.session.user.role) ? next() : res.status(403).json({error:'Not permitted.'}));
const requireSuper = (req,res,next) => requireAuth(req,res,() => req.session.user.role === 'superadmin' ? next() : res.status(403).json({error:'Super Admin access required.'}));
const makePin = () => String(crypto.randomInt(0,1000000)).padStart(6,'0');
const makeTrackingId = () => 'TRC-' + crypto.randomBytes(4).toString('hex').toUpperCase();

app.post('/api/auth/login', authLimiter, async (req,res) => {
  const {username,password} = req.body || {};
  const result = await pool.query('SELECT * FROM users WHERE username=$1 AND active=1', [String(username||'')]);
  const user = result.rows[0];
  if (!user || !bcrypt.compareSync(String(password||''), user.password_hash)) return res.status(401).json({error:'Invalid username or password.'});
  req.session.user = {id:user.id, username:user.username, role:user.role, displayName:user.display_name};
  res.json({user:req.session.user});
});
app.post('/api/auth/logout', (req,res) => req.session.destroy(() => { res.clearCookie('connect.sid'); res.json({ok:true}); }));
app.get('/api/auth/me', requireAuth, (req,res) => res.json({user:req.session.user}));
app.post('/api/track', pinLimiter, async (req,res) => {
  const trackingId=String(req.body?.trackingId||'').trim().toUpperCase(), pin=String(req.body?.pin||'').trim();
  const result=await pool.query(`SELECT c.id,c.tracking_id,c.name,c.job_role,c.created_at,co.name country,c.pin_hash FROM clients c JOIN countries co ON co.id=c.country_id WHERE c.tracking_id=$1`,[trackingId]);
  const c=result.rows[0];
  if(!c || !/^\d{6}$/.test(pin) || !bcrypt.compareSync(pin,c.pin_hash)) return res.status(404).json({error:'Application ID or PIN is incorrect.'});
  const updates=await pool.query('SELECT message,created_at FROM updates WHERE client_id=$1 ORDER BY created_at DESC,id DESC',[c.id]);
  res.json({application:{trackingId:c.tracking_id,name:c.name,jobRole:c.job_role,country:c.country,createdAt:c.created_at,updates:updates.rows}});
});
app.get('/api/dashboard', requireStaff, async (req,res) => {
  const [clients,countries,staff]=await Promise.all([
    pool.query(`SELECT c.id,c.tracking_id,c.name,c.phone,c.job_role,c.country_id,co.name country,c.created_at,c.updated_at,u.display_name assigned_staff,(SELECT message FROM updates WHERE client_id=c.id ORDER BY created_at DESC,id DESC LIMIT 1) latest_update FROM clients c JOIN countries co ON co.id=c.country_id LEFT JOIN users u ON u.id=c.assigned_to ORDER BY c.updated_at DESC`),
    pool.query('SELECT * FROM countries ORDER BY name'),
    pool.query("SELECT id,username,display_name,active FROM users WHERE role='staff' ORDER BY display_name")
  ]);
  res.json({clients:clients.rows,countries:countries.rows,staff:staff.rows,user:req.session.user});
});
app.get('/api/clients/:id', requireStaff, async (req,res) => {
  const [cr,ur]=await Promise.all([
    pool.query('SELECT c.id,c.tracking_id,c.name,c.phone,c.job_role,c.country_id,c.assigned_to,c.created_at,c.updated_at,co.name country FROM clients c JOIN countries co ON co.id=c.country_id WHERE c.id=$1',[req.params.id]),
    pool.query('SELECT x.id,x.message,x.created_at,x.edited_at,u.display_name author FROM updates x LEFT JOIN users u ON u.id=x.created_by WHERE x.client_id=$1 ORDER BY x.created_at DESC,x.id DESC',[req.params.id])
  ]);
  if(!cr.rowCount) return res.status(404).json({error:'Application not found.'});
  res.json({client:cr.rows[0],updates:ur.rows});
});
app.post('/api/clients', requireStaff, async (req,res) => {
  const {name,phone,jobRole,countryId,assignedTo}=req.body||{};
  if(!name?.trim()||!phone?.trim()||!Number(countryId)) return res.status(400).json({error:'Name, phone and country are required.'});
  const country=await pool.query('SELECT id FROM countries WHERE id=$1',[Number(countryId)]);
  if(!country.rowCount) return res.status(400).json({error:'Choose a valid country.'});
  const staffId=req.session.user.role==='staff'?req.session.user.id:(Number(assignedTo)||null);
  if(staffId){const valid=await pool.query("SELECT id FROM users WHERE id=$1 AND role='staff' AND active=1",[staffId]);if(!valid.rowCount)return res.status(400).json({error:'Invalid staff assignment.'});}
  const pin=makePin();let trackingId=makeTrackingId();
  while((await pool.query('SELECT id FROM clients WHERE tracking_id=$1',[trackingId])).rowCount) trackingId=makeTrackingId();
  const t=now();
  const r=await pool.query('INSERT INTO clients(tracking_id,pin_hash,name,phone,job_role,country_id,assigned_to,created_at,updated_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id',[trackingId,bcrypt.hashSync(pin,12),name.trim(),phone.trim(),String(jobRole||'').trim(),Number(countryId),staffId,t,t,req.session.user.id]);
  res.json({id:r.rows[0].id,trackingId,pin});
});
app.post('/api/clients/:id/updates', requireStaff, async (req,res) => {
  const message=String(req.body?.message||'').trim();if(!message)return res.status(400).json({error:'Enter an update before submitting.'});
  const client=await pool.query('SELECT id FROM clients WHERE id=$1',[req.params.id]);if(!client.rowCount)return res.status(404).json({error:'Application not found.'});
  const t=now();await pool.query('INSERT INTO updates(client_id,message,created_at,created_by) VALUES($1,$2,$3,$4)',[client.rows[0].id,message,t,req.session.user.id]);await pool.query('UPDATE clients SET updated_at=$1 WHERE id=$2',[t,req.params.id]);res.json({ok:true,createdAt:t});
});
app.put('/api/updates/:id',requireSuper,async(req,res)=>{const message=String(req.body?.message||'').trim();if(!message)return res.status(400).json({error:'Update cannot be empty.'});const t=now();const r=await pool.query('UPDATE updates SET message=$1,edited_at=$2,edited_by=$3 WHERE id=$4',[message,t,req.session.user.id,req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Update not found.'});res.json({ok:true});});
app.delete('/api/updates/:id',requireSuper,async(req,res)=>{const r=await pool.query('DELETE FROM updates WHERE id=$1',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Update not found.'});res.json({ok:true});});
app.put('/api/clients/:id',requireSuper,async(req,res)=>{const {name,phone,jobRole,countryId,assignedTo}=req.body||{};if(!name?.trim()||!phone?.trim()||!Number(countryId))return res.status(400).json({error:'Name, phone and country are required.'});const staffId=Number(assignedTo)||null;if(staffId){const v=await pool.query("SELECT id FROM users WHERE id=$1 AND role='staff'",[staffId]);if(!v.rowCount)return res.status(400).json({error:'Invalid staff assignment.'});}const r=await pool.query('UPDATE clients SET name=$1,phone=$2,job_role=$3,country_id=$4,assigned_to=$5,updated_at=$6 WHERE id=$7',[name.trim(),phone.trim(),String(jobRole||'').trim(),Number(countryId),staffId,now(),req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Application not found.'});res.json({ok:true});});
app.post('/api/clients/:id/reset-pin',requireSuper,async(req,res)=>{const pin=makePin();const r=await pool.query('UPDATE clients SET pin_hash=$1,updated_at=$2 WHERE id=$3',[bcrypt.hashSync(pin,12),now(),req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Application not found.'});res.json({pin});});
app.delete('/api/clients/:id',requireSuper,async(req,res)=>{const r=await pool.query('DELETE FROM clients WHERE id=$1',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Application not found.'});res.json({ok:true});});
app.post('/api/countries',requireSuper,async(req,res)=>{const name=String(req.body?.name||'').trim();if(!name)return res.status(400).json({error:'Enter a country name.'});try{const r=await pool.query('INSERT INTO countries(name,created_at) VALUES($1,$2) RETURNING id',[name,now()]);res.json({id:r.rows[0].id,name});}catch(e){if(e.code==='23505')return res.status(409).json({error:'That country folder already exists.'});throw e;}});
app.post('/api/staff',requireSuper,async(req,res)=>{const {username,password,displayName}=req.body||{};if(!username?.trim()||!password||String(password).length<10||!displayName?.trim())return res.status(400).json({error:'Name, username and a password of at least 10 characters are required.'});const count=await pool.query("SELECT COUNT(*)::int n FROM users WHERE role='staff'");if(count.rows[0].n>=10)return res.status(400).json({error:'Initial staff limit of 10 reached.'});try{const r=await pool.query('INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES($1,$2,$3,$4,$5) RETURNING id',[username.trim(),bcrypt.hashSync(String(password),12),'staff',displayName.trim(),now()]);res.json({id:r.rows[0].id});}catch(e){if(e.code==='23505')return res.status(409).json({error:'Username already exists.'});throw e;}});
app.patch('/api/staff/:id',requireSuper,async(req,res)=>{const active=req.body?.active?1:0;const r=await pool.query("UPDATE users SET active=$1 WHERE id=$2 AND role='staff'",[active,req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Staff account not found.'});res.json({ok:true});});
app.get('/api/health', async (req,res)=>{await pool.query('SELECT 1');res.json({ok:true});});
app.use('/api',(err,req,res,next)=>{console.error(err);res.status(500).json({error:'Something went wrong.'});});
if (require.main === module) { const port=process.env.PORT||3000; app.listen(port,()=>console.log(`Thamizh Tracker running at http://localhost:${port}`)); }
module.exports = app;
