const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const db = new Database("rahbar.db");
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || "change-this-secret-before-production";

db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'student',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS plans (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 title TEXT NOT NULL,
 description TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'pending',
 manager_note TEXT DEFAULT '',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS tasks (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 plan_id INTEGER NOT NULL,
 title TEXT NOT NULL,
 due_date TEXT,
 done INTEGER NOT NULL DEFAULT 0,
 FOREIGN KEY(plan_id) REFERENCES plans(id)
);
`);

const adminEmail = process.env.ADMIN_EMAIL || "manager@example.com";
const adminPassword = process.env.ADMIN_PASSWORD || "ChangeMe123!";
if (!db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail)) {
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'manager')")
    .run("مدیر سایت", adminEmail, bcrypt.hashSync(adminPassword, 12));
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*8 }
}));
app.use(express.static(path.join(__dirname, "public")));

const currentUser = (req, res, next) => {
  if (!req.session.user) return res.status(401).json({error:"ابتدا وارد حساب شوید."});
  next();
};
const managerOnly = (req,res,next) => {
  if (!req.session.user || req.session.user.role !== "manager") return res.status(403).json({error:"دسترسی مدیر لازم است."});
  next();
};

app.post("/api/register", (req,res) => {
  const {name,email,password} = req.body || {};
  if (!name?.trim() || !email?.trim() || !password || password.length < 8)
    return res.status(400).json({error:"نام، ایمیل و گذرواژه حداقل ۸ کاراکتری لازم است."});
  try {
    const info = db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)")
      .run(name.trim(), email.trim().toLowerCase(), bcrypt.hashSync(password,12));
    req.session.user = {id:Number(info.lastInsertRowid),name:name.trim(),email:email.trim().toLowerCase(),role:"student"};
    res.json({user:req.session.user});
  } catch { res.status(409).json({error:"این ایمیل قبلاً ثبت شده است."}); }
});
app.post("/api/login", (req,res) => {
  const {email,password} = req.body || {};
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").trim().toLowerCase());
  if (!user || !bcrypt.compareSync(password||"",user.password_hash)) return res.status(401).json({error:"ایمیل یا گذرواژه نادرست است."});
  req.session.user = {id:user.id,name:user.name,email:user.email,role:user.role};
  res.json({user:req.session.user});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));

app.get("/api/plans",currentUser,(req,res)=>{
  const plans = req.session.user.role === "manager"
    ? db.prepare(`SELECT p.*,u.name AS student_name,u.email AS student_email FROM plans p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC`).all()
    : db.prepare("SELECT * FROM plans WHERE user_id=? ORDER BY created_at DESC").all(req.session.user.id);
  const getTasks = db.prepare("SELECT * FROM tasks WHERE plan_id=? ORDER BY id");
  res.json(plans.map(p=>({...p,tasks:getTasks.all(p.id)})));
});
app.post("/api/plans",currentUser,(req,res)=>{
  if(req.session.user.role!=="student") return res.status(403).json({error:"مدیر نمی‌تواند برنامه دانشجویی ثبت کند."});
  const {title,description,tasks=[]}=req.body||{};
  if(!title?.trim()) return res.status(400).json({error:"عنوان برنامه را وارد کنید."});
  const create = db.transaction(()=>{
    const p=db.prepare("INSERT INTO plans(user_id,title,description) VALUES(?,?,?)").run(req.session.user.id,title.trim(),String(description||"").trim());
    const add=db.prepare("INSERT INTO tasks(plan_id,title,due_date) VALUES(?,?,?)");
    for(const t of tasks.slice(0,30)) if(t.title?.trim()) add.run(p.lastInsertRowid,t.title.trim(),t.dueDate||null);
    return p.lastInsertRowid;
  });
  res.json({id:create()});
});
app.patch("/api/tasks/:id",currentUser,(req,res)=>{
  const task=db.prepare("SELECT t.*,p.user_id FROM tasks t JOIN plans p ON p.id=t.plan_id WHERE t.id=?").get(Number(req.params.id));
  if(!task) return res.status(404).json({error:"وظیفه پیدا نشد."});
  if(req.session.user.role!=="manager" && task.user_id!==req.session.user.id) return res.status(403).json({error:"دسترسی ندارید."});
  db.prepare("UPDATE tasks SET done=? WHERE id=?").run(req.body.done?1:0,task.id);
  res.json({ok:true});
});
app.patch("/api/plans/:id/review",managerOnly,(req,res)=>{
  const {status,note=""}=req.body||{};
  if(!["approved","needs_edit"].includes(status)) return res.status(400).json({error:"وضعیت نامعتبر است."});
  const result=db.prepare("UPDATE plans SET status=?,manager_note=? WHERE id=?").run(status,String(note).slice(0,1000),Number(req.params.id));
  if(!result.changes) return res.status(404).json({error:"برنامه پیدا نشد."});
  res.json({ok:true});
});
app.get("/api/stats",managerOnly,(req,res)=>{
  res.json({
    students:db.prepare("SELECT COUNT(*) n FROM users WHERE role='student'").get().n,
    plans:db.prepare("SELECT COUNT(*) n FROM plans").get().n,
    pending:db.prepare("SELECT COUNT(*) n FROM plans WHERE status='pending'").get().n
  });
});
app.listen(PORT,()=>console.log(`Planora is running on http://localhost:${PORT}`));
