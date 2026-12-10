const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const session = require("express-session");
const { rateLimit } = require("express-rate-limit");
const { Server } = require("socket.io");

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Render Environment cần SESSION_SECRET dài ít nhất 32 ký tự.");
  process.exit(1);
}

const DB_PATH = process.env.DB_PATH || (process.env.RENDER ? "/var/data/game.db" : path.join(__dirname, "data", "game.db"));
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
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
  get(sid, cb) {
    try {
      const row = db.prepare("SELECT data, expires FROM sessions WHERE sid=?").get(sid);
      if (!row || row.expires <= Date.now()) {
        if (row) db.prepare("DELETE FROM sessions WHERE sid=?").run(sid);
        return cb(null, null);
      }
      cb(null, JSON.parse(row.data));
    } catch (e) { cb(e); }
  }
  set(sid, sess, cb = () => {}) {
    try {
      const expires = sess.cookie?.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 7 * 86400000;
      db.prepare(`INSERT INTO sessions(sid,expires,data) VALUES(?,?,?)
      ON CONFLICT(sid) DO UPDATE SET expires=excluded.expires,data=excluded.data`)
        .run(sid, expires, JSON.stringify(sess));
      cb(null);
    } catch (e) { cb(e); }
  }
  destroy(sid, cb = () => {}) {
    try { db.prepare("DELETE FROM sessions WHERE sid=?").run(sid); cb(null); }
    catch (e) { cb(e); }
  }
  touch(sid, sess, cb = () => {}) { this.set(sid, sess, cb); }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.set("trust proxy", 1); // Render đứng sau reverse proxy HTTPS
app.use(express.json({ limit: "20kb" }));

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
    maxAge: 7 * 86400000
  }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
app.use(express.static(__dirname));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 20,
  standardHeaders: true, legacyHeaders: false
});
const publicUser = u => ({
  id: u.id, username: u.username, faction: u.faction, level: u.level, xp: u.xp
});
function requireLogin(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Bạn cần đăng nhập." });
  next();
}

app.get("/health", (_req, res) => res.json({ ok: true }));
app.post("/api/register", authLimiter, async (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  if (!/^[a-zA-Z0-9_]{3,18}$/.test(username))
    return res.status(400).json({ error: "Tên tài khoản phải dài 3–18 ký tự, chỉ gồm chữ, số và _." });
  if (password.length < 8 || password.length > 72)
    return res.status(400).json({ error: "Mật khẩu phải dài từ 8 đến 72 ký tự." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username, hash);
    req.session.userId = Number(result.lastInsertRowid);
    req.session.save(err => {
      if (err) return res.status(500).json({ error: "Không lưu được phiên đăng nhập." });
      const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
      res.json({ user: publicUser(user) });
    });
  } catch (e) {
    if (String(e.code || "").includes("SQLITE_CONSTRAINT"))
      return res.status(409).json({ error: "Tên tài khoản đã được sử dụng." });
    console.error(e);
    res.status(500).json({ error: "Không thể tạo tài khoản." });
  }
});
app.post("/api/login", authLimiter, async (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  const user = db.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE").get(username);
  if (!user || !(await bcrypt.compare(password, user.password_hash)))
    return res.status(401).json({ error: "Tên tài khoản hoặc mật khẩu không đúng." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Không tạo được phiên đăng nhập." });
    req.session.userId = user.id;
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: "Không lưu được phiên đăng nhập." });
      res.json({ user: publicUser(user) });
    });
  });
});
app.post("/api/logout", requireLogin, (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Đăng xuất không thành công." });
    res.clearCookie("blox.sid", {
      httpOnly: true, sameSite: "lax",
      secure: process.env.NODE_ENV === "production"
    });
    res.json({ ok: true });
  });
});
app.get("/api/me", requireLogin, (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  if (!user) return res.status(401).json({ error: "Tài khoản không tồn tại." });
  res.json({ user: publicUser(user) });
});

const MAX_SERVERS = 30, MAX_PLAYERS = 12;
const QUEST_NPC={x:-8,z:-5},QUEST_TARGET=5,QUEST_REWARD_XP=150;
const rooms = new Map();
const now = () => Date.now();
function makeRoom(id) {
  const enemies = [];
  // Place NPCs directly ahead of the default third-person camera.
  const spawn=[[-4,4],[-2,6],[0,5],[2,6],[4,4]];
  for (let i=0;i<spawn.length;i++) {
    const [x,z]=spawn[i];
    enemies.push({
      id: `${id}-slime-${i}`, x, z, homeX:x, homeZ:z,
      roamX:x, roamZ:z, nextRoamAt:0, rot:0, moving:false,
      hp:100, maxHp:100, alive:true, respawnAt:0, lastAttack:0
    });
  }
  return { players: new Map(), enemies };
}
for (let i = 1; i <= MAX_SERVERS; i++) rooms.set(i, makeRoom(i));
function counts() {
  return [...rooms].map(([id, room]) => ({
    id, count: room.players.size, capacity: MAX_PLAYERS
  }));
}
function broadcastCounts() { io.emit("serverCounts", counts()); }
function emitWorld(id) {
  const room = rooms.get(id);
  io.to(`server-${id}`).emit("worldState", {
    players: [...room.players.values()].map(p => ({
      id:p.id, name:p.name, faction:p.faction, x:p.x, z:p.z, rot:p.rot
    })),
    enemies: room.enemies.map(e => ({
      id:e.id, x:e.x, z:e.z, rot:e.rot, moving:e.moving,
      hp:e.hp, maxHp:e.maxHp, alive:e.alive
    }))
  });
  broadcastCounts();
}
const needXp = level => 100 + level * 35;
function saveProgress(p) {
  if (p.userId) db.prepare("UPDATE users SET level=?,xp=? WHERE id=?").run(p.level,p.xp,p.userId);
}
function addXp(p, amount) {
  p.xp += amount;
  while (p.xp >= needXp(p.level)) {
    p.xp -= needXp(p.level);
    p.level++;
  }
  saveProgress(p);
  return { level:p.level, xp:p.xp, xpNeeded:needXp(p.level) };
}

io.use((socket, next) => {
  const userId = socket.request.session?.userId;
  if (userId) {
    const user = db.prepare("SELECT * FROM users WHERE id=?").get(userId);
    if (!user) return next(new Error("NOT_AUTHENTICATED"));
    socket.data.user = user;
    socket.data.isGuest = false;
    return next();
  }
  // Guest mode is intentionally account-free; progress is temporary and not persisted.
  if (socket.handshake.auth?.guest === true) {
    const raw = String(socket.handshake.auth?.guestName || "Guest");
    const guestName = raw.replace(/[^a-zA-Z0-9_]/g,"").slice(0,18) || "Guest";
    socket.data.user = {
      id: "guest-" + socket.id, username: guestName, faction: null,
      level: 1, xp: 0, isGuest: true
    };
    socket.data.isGuest = true;
    return next();
  }
  next(new Error("NOT_AUTHENTICATED"));
});

function leaveRoom(socket) {
  const id = socket.data.serverId;
  if (!id) return;
  const room = rooms.get(id);
  if (room) room.players.delete(socket.id);
  socket.leave(`server-${id}`);
  socket.data.serverId = null;
  emitWorld(id);
}

io.on("connection", socket => {
  socket.emit("serverCounts", counts());

  socket.on("joinGame", (payload = {}, ack = () => {}) => {
    try {
      const serverId = Number(payload.serverId);
      const faction = payload.faction;
      if (!Number.isInteger(serverId) || serverId < 1 || serverId > MAX_SERVERS)
        return ack({ error: "Server không hợp lệ." });

      const user = socket.data.user;
      if (!user) return ack({ error: "Phiên chơi không hợp lệ." });
      if (!["pirate","marine"].includes(faction))
        return ack({ error: "Hãy chọn Hải tặc hoặc Hải quân." });
      if (!socket.data.isGuest && user.faction && faction !== user.faction)
        return ack({ error: "Phe đã chọn không thể đổi." });

      const room = rooms.get(serverId);
      const existing = room.players.has(socket.id);
      if (!existing && room.players.size >= MAX_PLAYERS)
        return ack({ error: "Server đã đủ 12 người." });

      if (socket.data.serverId && socket.data.serverId !== serverId) leaveRoom(socket);
      const chosen = socket.data.isGuest ? faction : (user.faction || faction);
      if (!socket.data.isGuest && !user.faction)
        db.prepare("UPDATE users SET faction=? WHERE id=?").run(chosen,user.id);

      const player = {
        id:socket.id, userId:socket.data.isGuest ? null : user.id,
        isGuest:!!socket.data.isGuest, name:user.username, faction:chosen,
        x:0, z:0, rot:0, level:user.level||1, xp:user.xp||0,
        hp:100, lastMove:now(), lastAttack:0, quest:{active:false,count:0,done:false}
      };
      room.players.set(socket.id, player);
      socket.data.serverId = serverId;
      socket.join(`server-${serverId}`);
      ack({ ok:true, player:{ ...player, xpNeeded:needXp(player.level) }, serverId });
      emitWorld(serverId);
    } catch (e) {
      console.error("joinGame:", e);
      ack({ error: "Lỗi máy chủ khi vào chiến trường." });
    }
  });

  socket.on("questStart",()=>{
    const id=socket.data.serverId;if(!id)return;
    const p=rooms.get(id).players.get(socket.id);if(!p)return;
    if(p.quest?.done)return socket.emit("notice","Bạn đã hoàn thành nhiệm vụ này rồi!");
    if(p.quest?.active)return socket.emit("notice","Bạn đang thực hiện nhiệm vụ.");
    if(Math.hypot(p.x-QUEST_NPC.x,p.z-QUEST_NPC.z)>5)
      return socket.emit("notice","Hãy đến gần NPC giao nhiệm vụ để nhận quest!");
    p.quest={active:true,count:0,done:false};
    socket.emit("questState",{...p.quest,target:QUEST_TARGET,message:"Nhiệm vụ nhận được: hạ 5 quái!"});
  });

  socket.on("requestWorld", () => {
    const serverId=socket.data.serverId;
    if(serverId && rooms.has(serverId)) emitWorld(serverId);
  });

  socket.on("leaveGame", () => leaveRoom(socket));

  socket.on("move", data => {
    const id = socket.data.serverId;
    if (!id || !data) return;
    const p = rooms.get(id).players.get(socket.id);
    if (!p) return;
    const t = now(), dt = Math.min((t-p.lastMove)/1000, .25);
    const x = Math.max(-24,Math.min(24,Number(data.x)||0));
    const z = Math.max(-24,Math.min(24,Number(data.z)||0));
    if (Math.hypot(x-p.x,z-p.z) > 9*dt + .8) return;
    p.x=x; p.z=z; p.rot=Number(data.rot)||0; p.lastMove=t;
    socket.to(`server-${id}`).emit("playerMoved",{id:p.id,x:p.x,z:p.z,rot:p.rot});
  });

  socket.on("attack", () => {
    const id = socket.data.serverId;
    if (!id) return;
    const room = rooms.get(id), p = room.players.get(socket.id);
    if (!p || now()-p.lastAttack < 650) return;
    p.lastAttack=now();
    const enemy=room.enemies.filter(e=>e.alive).sort((a,b)=>Math.hypot(a.x-p.x,a.z-p.z)-Math.hypot(b.x-p.x,b.z-p.z))[0];
    if (!enemy || Math.hypot(enemy.x-p.x,enemy.z-p.z)>7.5) return socket.emit("notice","Hãy tiến gần quái hơn để đánh!");
    if (!enemy) return socket.emit("notice","Không có quái trong tầm đánh!");
    enemy.hp=Math.max(0,enemy.hp-5);
    if(enemy.hp===0&&p.quest?.active&&!p.quest.done){
      p.quest.count=Math.min(QUEST_TARGET,(p.quest.count||0)+1);
      if(p.quest.count>=QUEST_TARGET){
        p.quest.active=false;p.quest.done=true;
        const reward=addXp(p,QUEST_REWARD_XP);p.level=reward.level;p.xp=reward.xp;
        socket.emit("progress",{...reward,message:"Quest hoàn thành! +150 EXP thưởng."});
      }
      socket.emit("questProgress",{...p.quest,target:QUEST_TARGET,message:p.quest.done?"🎉 Quest hoàn thành! Nhận +150 EXP.":"Tiến độ quest: "+p.quest.count+"/5 quái"});
    }
    if (enemy.hp===0) {
      enemy.alive=false; enemy.respawnAt=now()+5000;
      const progress=addXp(p,45);
      p.level=progress.level; p.xp=progress.xp;
      socket.emit("progress",{...progress,message:"+45 EXP! Hạ quái thành công."});
    }
    io.to(`server-${id}`).emit("enemyHit",{id:enemy.id,hp:enemy.hp,maxHp:enemy.maxHp,alive:enemy.alive});
  });

  socket.on("chat", raw => {
    const id=socket.data.serverId;
    if (!id) return;
    const p=rooms.get(id).players.get(socket.id);
    const message=String(raw||"").trim().slice(0,160);
    if (!p || !message) return;
    io.to(`server-${id}`).emit("chat",{
      name:p.name,faction:p.faction,text:message
    });
  });

  socket.on("disconnect", () => leaveRoom(socket));
});

// Enemy NPC AI: R6 enemies patrol their spawn area and chase nearby players.
setInterval(() => {
  const t=now();
  for (const [id,room] of rooms) {
    if (!room.players.size) {
      let respawned=false;
      for (const e of room.enemies) if(!e.alive && e.respawnAt<=t) {
        e.alive=true;e.hp=e.maxHp;e.x=e.homeX;e.z=e.homeZ;
        e.roamX=e.homeX;e.roamZ=e.homeZ;e.moving=false;respawned=true;
      }
      if(respawned)emitWorld(id);
      continue;
    }
    for (const e of room.enemies) {
      if (!e.alive) {
        if(e.respawnAt<=t) {
          e.alive=true;e.hp=e.maxHp;e.x=e.homeX;e.z=e.homeZ;
          e.roamX=e.homeX;e.roamZ=e.homeZ;e.moving=false;
          io.to(`server-${id}`).emit("enemyRespawn",{
            id:e.id,x:e.x,z:e.z,rot:e.rot,hp:e.hp,maxHp:e.maxHp,alive:true,moving:false
          });
        }
        continue;
      }
      let target=null,targetDist=12;
      for(const p of room.players.values()) {
        const d=Math.hypot(p.x-e.x,p.z-e.z);
        if(d<targetDist){target=p;targetDist=d}
      }
      let tx=e.roamX,tz=e.roamZ;
      if(target){tx=target.x;tz=target.z}
      else if(t>=e.nextRoamAt || Math.hypot(e.roamX-e.x,e.roamZ-e.z)<.35) {
        e.roamX=Math.max(-23,Math.min(23,e.homeX+(Math.random()*8-4)));
        e.roamZ=Math.max(-23,Math.min(23,e.homeZ+(Math.random()*8-4)));
        e.nextRoamAt=t+1200+Math.random()*2200;
        tx=e.roamX;tz=e.roamZ;
      }
      const dx=tx-e.x,dz=tz-e.z,d=Math.hypot(dx,dz);
      e.moving=d>(target ? 1.45 : 0.22);
      if(e.moving) {
        const step=Math.min(d,target ? 0.19 : 0.075);
        e.x=Math.max(-24,Math.min(24,e.x+dx/d*step));
        e.z=Math.max(-24,Math.min(24,e.z+dz/d*step));
        e.rot=Math.atan2(dx,dz);
      }
      io.to(`server-${id}`).emit("enemyMoved",{
        id:e.id,x:e.x,z:e.z,rot:e.rot,moving:e.moving
      });
    }
  }
},100).unref();

server.listen(PORT, () => console.log(`Blox Fruit Browser running on port ${PORT}`));
