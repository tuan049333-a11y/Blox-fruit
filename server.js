const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const session = require("express-session");
const { rateLimit } = require("express-rate-limit");
const { Server } = require("socket.io");

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to a random string of at least 32 characters.");
  process.exit(1);
}

const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data", "game.db");
require("fs").mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    faction TEXT,
    level INTEGER NOT NULL DEFAULT 1,
    xp INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    expires INTEGER NOT NULL,
    data TEXT NOT NULL
  );
`);

class SQLiteSessionStore extends session.Store {
  get(sid, callback) {
    try {
      const row = db.prepare("SELECT data, expires FROM sessions WHERE sid = ?").get(sid);
      if (!row || row.expires <= Date.now()) {
        if (row) db.prepare("DELETE FROM sessions WHERE sid = ?").run(sid);
        return callback(null, null);
      }
      callback(null, JSON.parse(row.data));
    } catch (err) { callback(err); }
  }
  set(sid, sess, callback = () => {}) {
    try {
      const expires = sess.cookie && sess.cookie.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 7 * 24 * 60 * 60 * 1000;
      db.prepare(`INSERT INTO sessions(sid, expires, data) VALUES(?, ?, ?)
        ON CONFLICT(sid) DO UPDATE SET expires=excluded.expires, data=excluded.data`)
        .run(sid, expires, JSON.stringify(sess));
      callback(null);
    } catch (err) { callback(err); }
  }
  destroy(sid, callback = () => {}) {
    try { db.prepare("DELETE FROM sessions WHERE sid = ?").run(sid); callback(null); }
    catch (err) { callback(err); }
  }
  touch(sid, sess, callback = () => {}) { this.set(sid, sess, callback); }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: false } });
const sessionMiddleware = session({
  name: "blox.sid",
  secret: SESSION_SECRET,
  store: new SQLiteSessionStore(),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
});

app.use(express.json({ limit: "20kb" }));
app.use(sessionMiddleware);
app.use(express.static(__dirname));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });

function publicUser(row) {
  return { id: row.id, username: row.username, faction: row.faction, level: row.level, xp: row.xp };
}
function requireLogin(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Bạn cần đăng nhập." });
  next();
}

app.post("/api/register", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_]{3,18}$/.test(username))
    return res.status(400).json({ error: "Tên tài khoản phải dài 3–18 ký tự, chỉ gồm chữ, số và _." });
  if (password.length < 8 || password.length > 72)
    return res.status(400).json({ error: "Mật khẩu phải dài từ 8 đến 72 ký tự." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users(username, password_hash) VALUES(?, ?)").run(username, hash);
    req.session.userId = Number(result.lastInsertRowid);
    req.session.save(err => {
      if (err) return res.status(500).json({ error: "Không lưu được phiên đăng nhập." });
      const row = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
      res.json({ user: publicUser(row) });
    });
  } catch (err) {
    if (String(err.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({ error: "Tên tài khoản đã được sử dụng." });
    res.status(500).json({ error: "Không thể tạo tài khoản." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const row = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username);
  if (!row || !(await bcrypt.compare(password, row.password_hash)))
    return res.status(401).json({ error: "Tên tài khoản hoặc mật khẩu không đúng." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Không tạo được phiên đăng nhập." });
    req.session.userId = row.id;
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: "Không lưu được phiên đăng nhập." });
      res.json({ user: publicUser(row) });
    });
  });
});

app.post("/api/logout", requireLogin, (req, res) => {
  const sid = req.sessionID;
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Đăng xuất không thành công." });
    res.clearCookie("blox.sid", { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" });
    res.json({ ok: true });
  });
});
app.get("/api/me", requireLogin, (req, res) => {
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
  if (!row) return res.status(401).json({ error: "Tài khoản không tồn tại." });
  res.json({ user: publicUser(row) });
});

const MAX_SERVERS = 30;
const MAX_PLAYERS = 12;
const rooms = new Map();
const socketsByUser = new Map();
const now = () => Date.now();

function makeRoom(serverId) {
  const room = { players: new Map(), enemies: [] };
  for (let i = 0; i < 7; i++) room.enemies.push({
    id: `${serverId}-slime-${i}`, x: (i % 4) * 5 - 8, z: Math.floor(i / 4) * 7 - 3,
    hp: 60, maxHp: 60, alive: true, respawnAt: 0
  });
  return room;
}
for (let i = 1; i <= MAX_SERVERS; i++) rooms.set(i, makeRoom(i));
function roomCounts() {
  return Array.from({ length: MAX_SERVERS }, (_, i) => ({
    id: i + 1, count: rooms.get(i + 1).players.size, capacity: MAX_PLAYERS
  }));
}
function emitRoomState(serverId) {
  const room = rooms.get(serverId);
  io.to(`server-${serverId}`).emit("worldState", {
    players: [...room.players.values()],
    enemies: room.enemies.map(e => ({ id: e.id, x: e.x, z: e.z, hp: e.hp, maxHp: e.maxHp, alive: e.alive }))
  });
  io.emit("serverCounts", roomCounts());
}
function expNeeded(level) { return 100 + level * 35; }
function saveProgress(player) {
  db.prepare("UPDATE users SET level = ?, xp = ? WHERE id = ?").run(player.level, player.xp, player.userId);
}
function addXp(player, amount) {
  player.xp += amount;
  while (player.xp >= expNeeded(player.level)) {
    player.xp -= expNeeded(player.level);
    player.level++;
  }
  saveProgress(player);
  return { level: player.level, xp: player.xp, xpNeeded: expNeeded(player.level) };
}

io.engine.use(sessionMiddleware);
io.use((socket, next) => {
  const userId = socket.request.session?.userId;
  if (!userId) return next(new Error("NOT_AUTHENTICATED"));
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(userId);
  if (!row) return next(new Error("NOT_AUTHENTICATED"));
  socket.data.user = row;
  next();
});

io.on("connection", socket => {
  socket.emit("serverCounts", roomCounts());

  socket.on("joinGame", ({ serverId, faction } = {}, ack = () => {}) => {
    serverId = Number(serverId);
    if (!Number.isInteger(serverId) || serverId < 1 || serverId > MAX_SERVERS)
      return ack({ error: "Server không hợp lệ." });
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(socket.data.user.id);
    if (!user) return ack({ error: "Tài khoản không tồn tại." });
    if (!user.faction && !["pirate", "marine"].includes(faction))
      return ack({ error: "Hãy chọn Hải tặc hoặc Hải quân." });
    if (user.faction && faction && faction !== user.faction)
      return ack({ error: "Phe đã chọn không thể đổi trong phiên bản này." });
    const chosenFaction = user.faction || faction;
    const room = rooms.get(serverId);
    if (room.players.size >= MAX_PLAYERS && !room.players.has(socket.id))
      return ack({ error: "Server đã đủ 12 người." });

    if (socket.data.serverId) {
      const old = rooms.get(socket.data.serverId);
      old.players.delete(socket.id);
      socket.leave(`server-${socket.data.serverId}`);
      emitRoomState(socket.data.serverId);
    }
    if (!user.faction) db.prepare("UPDATE users SET faction = ? WHERE id = ?").run(chosenFaction, user.id);
    const player = {
      id: socket.id, userId: user.id, name: user.username, faction: chosenFaction,
      x: 0, z: 0, rot: 0, level: user.level, xp: user.xp,
      hp: 100, maxHp: 100, lastMove: now(), lastAttack: 0
    };
    room.players.set(socket.id, player);
    socket.data.serverId = serverId;
    socket.join(`server-${serverId}`);
    ack({ ok: true, player: { ...player, xpNeeded: expNeeded(player.level) }, serverId });
    emitRoomState(serverId);
  });

  socket.on("move", data => {
    const serverId = socket.data.serverId;
    if (!serverId) return;
    const p = rooms.get(serverId).players.get(socket.id);
    if (!p || !data) return;
    const t = now(), dt = Math.min((t - p.lastMove) / 1000, 0.25);
    const nx = Math.max(-24, Math.min(24, Number(data.x) || 0));
    const nz = Math.max(-24, Math.min(24, Number(data.z) || 0));
    const distance = Math.hypot(nx - p.x, nz - p.z);
    if (distance > 9 * dt + 0.8) return;
    p.x = nx; p.z = nz; p.rot = Number(data.rot) || 0; p.lastMove = t;
    socket.to(`server-${serverId}`).emit("playerMoved", { id: p.id, x: p.x, z: p.z, rot: p.rot });
  });

  socket.on("attack", () => {
    const serverId = socket.data.serverId;
    if (!serverId) return;
    const room = rooms.get(serverId);
    const p = room.players.get(socket.id);
    if (!p || now() - p.lastAttack < 650) return;
    p.lastAttack = now();
    const enemy = room.enemies.find(e => e.alive && Math.hypot(e.x - p.x, e.z - p.z) < 4.2);
    if (!enemy) return socket.emit("notice", "Không có quái trong tầm đánh!");
    enemy.hp = Math.max(0, enemy.hp - 25);
    if (enemy.hp <= 0) {
      enemy.alive = false;
      enemy.respawnAt = now() + 5000;
      const progress = addXp(p, 45);
      p.level = progress.level; p.xp = progress.xp;
      socket.emit("progress", { ...progress, hp: p.hp, message: "+45 EXP! Hạ quái thành công." });
    }
    io.to(`server-${serverId}`).emit("enemyHit", { id: enemy.id, hp: enemy.hp, alive: enemy.alive });
  });

  socket.on("chat", raw => {
    const serverId = socket.data.serverId;
    if (!serverId) return;
    const text = String(raw || "").trim().slice(0, 160);
    if (!text) return;
    const p = rooms.get(serverId).players.get(socket.id);
    if (!p) return;
    io.to(`server-${serverId}`).emit("chat", { name: p.name, faction: p.faction, text });
  });

  socket.on("disconnect", () => {
    const serverId = socket.data.serverId;
    if (!serverId) return;
    rooms.get(serverId).players.delete(socket.id);
    emitRoomState(serverId);
  });
});

setInterval(() => {
  for (const [serverId, room] of rooms) {
    let changed = false;
    for (const e of room.enemies) {
      if (!e.alive && e.respawnAt <= now()) {
        e.alive = true; e.hp = e.maxHp; changed = true;
      }
    }
    if (changed) emitRoomState(serverId);
  }
}, 1000).unref();

server.listen(PORT, () => console.log(`Blox Fruit Browser running on port ${PORT}`));
