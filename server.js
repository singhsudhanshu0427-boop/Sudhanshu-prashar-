const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const multer = require("multer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "CHANGE_THIS_SECRET_IN_PRODUCTION";
const app = express();
const server = http.createServer(app);

const dataDir = path.join(__dirname, "data");
const uploadDir = path.join(__dirname, "uploads");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });

const db = new Database(path.join(dataDir, "privachat.db"));
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'USER',
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL,
  recipient_id INTEGER,
  group_id INTEGER,
  body TEXT NOT NULL DEFAULT '',
  file_name TEXT,
  file_path TEXT,
  one_view INTEGER NOT NULL DEFAULT 0,
  consumed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(sender_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  owner_id INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'MEMBER',
  PRIMARY KEY(group_id,user_id)
);
CREATE TABLE IF NOT EXISTS automation_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  keyword TEXT NOT NULL,
  reply TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
`);

app.use(helmet({
  crossOriginResourcePolicy: { policy: "same-origin" }
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 10 * 1024 * 1024 }
});

function tokenFor(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: "2h" });
}
function auth(req, res, next) {
  try {
    const raw = req.headers.authorization || "";
    if (!raw.startsWith("Bearer ")) return res.status(401).json({ error: "Login required" });
    const payload = jwt.verify(raw.slice(7), JWT_SECRET);
    const user = db.prepare("SELECT id, username, email, role, status FROM users WHERE id=?").get(payload.id);
    if (!user || user.status !== "ACTIVE") return res.status(403).json({ error: "Account is not active" });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired session" });
  }
}
function adminOnly(req, res, next) {
  if (!["OWNER", "ADMIN"].includes(req.user.role)) return res.status(403).json({ error: "Admin access required" });
  next();
}
function ownerOnly(req, res, next) {
  if (req.user.role !== "OWNER") return res.status(403).json({ error: "Owner access required" });
  next();
}
function safeUser(u) {
  return { id: u.id, username: u.username, email: u.email, role: u.role, status: u.status };
}

app.post("/api/auth/register", async (req, res) => {
  const { username, email, password } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username || "")) return res.status(400).json({ error: "Username: 3-24 letters, numbers or _" });
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email || "")) return res.status(400).json({ error: "Enter a valid email" });
  if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });

  const count = db.prepare("SELECT COUNT(*) c FROM users").get().c;
  const role = count === 0 ? "OWNER" : "USER";
  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)")
      .run(username, email, hash, role);
    const user = db.prepare("SELECT id,username,email,role,status FROM users WHERE id=?").get(info.lastInsertRowid);
    res.json({ token: tokenFor(user), user: safeUser(user), message: role === "OWNER" ? "First account created as OWNER." : "Account created." });
  } catch {
    res.status(409).json({ error: "Username or email already exists" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { login, password } = req.body || {};
  const user = db.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE").get(login || "", login || "");
  if (!user || !(await bcrypt.compare(password || "", user.password_hash))) return res.status(401).json({ error: "Invalid login" });
  if (user.status !== "ACTIVE") return res.status(403).json({ error: `Account status: ${user.status}` });
  res.json({ token: tokenFor(user), user: safeUser(user) });
});

app.get("/api/me", auth, (req, res) => res.json({ user: safeUser(req.user) }));

app.get("/api/users", auth, (req, res) => {
  const q = String(req.query.q || "").trim();
  const users = db.prepare(`
    SELECT id,username,role,status FROM users
    WHERE id != ? AND status != 'PERMANENT_BANNED'
      AND username LIKE ? COLLATE NOCASE
    ORDER BY username LIMIT 30
  `).all(req.user.id, `%${q}%`);
  res.json({ users });
});

app.get("/api/messages/:username", auth, (req, res) => {
  const other = db.prepare("SELECT id,username FROM users WHERE username=? COLLATE NOCASE").get(req.params.username);
  if (!other) return res.status(404).json({ error: "User not found" });

  const rows = db.prepare(`
    SELECT id,sender_id,recipient_id,body,file_name,one_view,created_at
    FROM messages
    WHERE ((sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?))
      AND group_id IS NULL
    ORDER BY id ASC LIMIT 200
  `).all(req.user.id, other.id, other.id, req.user.id);

  const visible = [];
  const consume = db.prepare("UPDATE messages SET consumed=1 WHERE id=?");
  for (const m of rows) {
    if (m.one_view && m.sender_id !== req.user.id && m.consumed) continue;
    visible.push(m);
    if (m.one_view && m.sender_id !== req.user.id && !m.consumed) consume.run(m.id);
  }
  res.json({ user: other, messages: visible });
});

app.post("/api/messages", auth, (req, res) => {
  const { recipientUsername, body, oneView = false } = req.body || {};
  const recipient = db.prepare("SELECT id,username,status FROM users WHERE username=? COLLATE NOCASE").get(recipientUsername || "");
  if (!recipient || recipient.status !== "ACTIVE") return res.status(404).json({ error: "Recipient unavailable" });
  const text = String(body || "").slice(0, 4000);
  if (!text.trim()) return res.status(400).json({ error: "Message is empty" });
  const info = db.prepare("INSERT INTO messages(sender_id,recipient_id,body,one_view) VALUES(?,?,?,?)")
    .run(req.user.id, recipient.id, text, oneView ? 1 : 0);
  const message = db.prepare("SELECT id,sender_id,recipient_id,body,file_name,one_view,created_at FROM messages WHERE id=?").get(info.lastInsertRowid);
  broadcast(recipient.id, { type: "message", message });
  res.json({ message });
});

app.post("/api/messages/file", auth, upload.single("file"), (req, res) => {
  const recipient = db.prepare("SELECT id,username,status FROM users WHERE username=? COLLATE NOCASE").get(req.body.recipientUsername || "");
  if (!recipient || recipient.status !== "ACTIVE") {
    if (req.file) fs.unlinkSync(req.file.path);
    return res.status(404).json({ error: "Recipient unavailable" });
  }
  if (!req.file) return res.status(400).json({ error: "No file" });
  const original = path.basename(req.file.originalname).slice(0, 160);
  const info = db.prepare(`
    INSERT INTO messages(sender_id,recipient_id,body,file_name,file_path,one_view)
    VALUES(?,?,?,?,?,?)
  `).run(req.user.id, recipient.id, "", original, req.file.filename, req.body.oneView === "true" ? 1 : 0);
  const message = db.prepare("SELECT id,sender_id,recipient_id,body,file_name,one_view,created_at FROM messages WHERE id=?").get(info.lastInsertRowid);
  broadcast(recipient.id, { type: "message", message });
  res.json({ message });
});

app.get("/api/files/:messageId", auth, (req, res) => {
  const m = db.prepare("SELECT * FROM messages WHERE id=?").get(req.params.messageId);
  if (!m || !m.file_path) return res.status(404).end();
  if (m.sender_id !== req.user.id && m.recipient_id !== req.user.id) return res.status(403).end();
  if (m.one_view && m.sender_id !== req.user.id && m.consumed) return res.status(410).end();
  if (m.one_view && m.sender_id !== req.user.id) db.prepare("UPDATE messages SET consumed=1 WHERE id=?").run(m.id);
  res.download(path.join(uploadDir, m.file_path), m.file_name || "file");
});

app.post("/api/messages/:id/delete", auth, (req, res) => {
  const m = db.prepare("SELECT * FROM messages WHERE id=?").get(req.params.id);
  if (!m || (m.sender_id !== req.user.id && m.recipient_id !== req.user.id)) return res.status(404).json({ error: "Message not found" });
  db.prepare("DELETE FROM messages WHERE id=?").run(m.id);
  if (m.file_path) try { fs.unlinkSync(path.join(uploadDir, m.file_path)); } catch {}
  res.json({ ok: true });
});

app.post("/api/groups", auth, (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 80);
  if (!name) return res.status(400).json({ error: "Group name required" });
  const info = db.prepare("INSERT INTO groups(name,owner_id) VALUES(?,?)").run(name, req.user.id);
  db.prepare("INSERT INTO group_members(group_id,user_id,role) VALUES(?,?,?)").run(info.lastInsertRowid, req.user.id, "OWNER");
  res.json({ id: info.lastInsertRowid, name });
});

app.post("/api/groups/:id/members", auth, (req, res) => {
  const group = db.prepare("SELECT * FROM groups WHERE id=?").get(req.params.id);
  const member = db.prepare("SELECT id,status FROM users WHERE username=? COLLATE NOCASE").get(req.body.username || "");
  const mine = db.prepare("SELECT * FROM group_members WHERE group_id=? AND user_id=?").get(group?.id, req.user.id);
  if (!group || !mine || !["OWNER","ADMIN"].includes(mine.role)) return res.status(403).json({ error: "Not allowed" });
  if (!member || member.status !== "ACTIVE") return res.status(404).json({ error: "User unavailable" });
  db.prepare("INSERT OR IGNORE INTO group_members(group_id,user_id,role) VALUES(?,?,?)").run(group.id, member.id, "MEMBER");
  res.json({ ok: true });
});

app.get("/api/groups", auth, (req, res) => {
  const groups = db.prepare(`
    SELECT g.id,g.name,g.owner_id FROM groups g
    JOIN group_members gm ON gm.group_id=g.id
    WHERE gm.user_id=? ORDER BY g.id DESC
  `).all(req.user.id);
  res.json({ groups });
});

app.post("/api/automation", auth, (req, res) => {
  const keyword = String(req.body.keyword || "").trim().slice(0, 80);
  const reply = String(req.body.reply || "").trim().slice(0, 1000);
  if (!keyword || !reply) return res.status(400).json({ error: "Keyword and reply required" });
  const info = db.prepare("INSERT INTO automation_rules(owner_id,keyword,reply) VALUES(?,?,?)").run(req.user.id, keyword, reply);
  res.json({ id: info.lastInsertRowid, keyword, reply, enabled: 1 });
});

app.get("/api/automation", auth, (req, res) => {
  res.json({ rules: db.prepare("SELECT * FROM automation_rules WHERE owner_id=? ORDER BY id DESC").all(req.user.id) });
});

// Owner/admin moderation
app.get("/api/admin/users", auth, adminOnly, (req, res) => {
  res.json({ users: db.prepare("SELECT id,username,email,role,status,created_at FROM users ORDER BY id DESC").all() });
});

app.post("/api/admin/users/:id/status", auth, adminOnly, (req, res) => {
  const target = db.prepare("SELECT id,role,status FROM users WHERE id=?").get(req.params.id);
  const status = req.body.status;
  if (!target) return res.status(404).json({ error: "User not found" });
  if (!["ACTIVE","REVIEW","SUSPENDED","PERMANENT_BANNED"].includes(status)) return res.status(400).json({ error: "Invalid status" });
  if (target.role === "OWNER") return res.status(403).json({ error: "Owner cannot be moderated this way" });
  db.prepare("UPDATE users SET status=? WHERE id=?").run(status, target.id);
  res.json({ ok: true });
});

app.post("/api/owner/admin", auth, ownerOnly, (req, res) => {
  const target = db.prepare("SELECT id,role FROM users WHERE username=? COLLATE NOCASE").get(req.body.username || "");
  if (!target) return res.status(404).json({ error: "User not found" });
  db.prepare("UPDATE users SET role='ADMIN' WHERE id=?").run(target.id);
  res.json({ ok: true });
});

app.delete("/api/owner/admin/:id", auth, ownerOnly, (req, res) => {
  const target = db.prepare("SELECT id,role FROM users WHERE id=?").get(req.params.id);
  if (!target || target.role !== "ADMIN") return res.status(404).json({ error: "Admin not found" });
  db.prepare("UPDATE users SET role='USER' WHERE id=?").run(target.id);
  res.json({ ok: true });
});

// WebSocket realtime layer. Server never sends client IPs.
const wss = new WebSocketServer({ server });
const sockets = new Map(); // userId -> Set<WebSocket>

function broadcast(userId, payload) {
  const set = sockets.get(userId);
  if (!set) return;
  const data = JSON.stringify(payload);
  for (const ws of set) if (ws.readyState === 1) ws.send(data);
}

wss.on("connection", (ws, req) => {
  try {
    const u = new URL(req.url, "http://localhost");
    const token = u.searchParams.get("token");
    const payload = jwt.verify(token || "", JWT_SECRET);
    const user = db.prepare("SELECT id,status FROM users WHERE id=?").get(payload.id);
    if (!user || user.status !== "ACTIVE") return ws.close();
    if (!sockets.has(user.id)) sockets.set(user.id, new Set());
    sockets.get(user.id).add(ws);
    ws.send(JSON.stringify({ type: "ready" }));
    ws.on("close", () => sockets.get(user.id)?.delete(ws));
  } catch {
    ws.close();
  }
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

server.listen(PORT, () => {
  console.log(`PrivaChat running at http://localhost:${PORT}`);
});
