const express=require("express");
const http=require("http");
const bcrypt=require("bcryptjs");
const {Pool}=require("pg");
const session=require("express-session");
const PgSession=require("connect-pg-simple")(session);
const {rateLimit}=require("express-rate-limit");
const {Server}=require("socket.io");

const PORT=Number(process.env.PORT||3000);
const SESSION_SECRET=process.env.SESSION_SECRET;
const DATABASE_URL=process.env.DATABASE_URL;
if(!SESSION_SECRET||SESSION_SECRET.length<32){console.error("Thiếu SESSION_SECRET dài ít nhất 32 ký tự.");process.exit(1);}
if(!DATABASE_URL){console.error("Thiếu DATABASE_URL. Hãy thêm Neon PostgreSQL vào Render Environment.");process.exit(1);}
const pool=new Pool({connectionString:DATABASE_URL,ssl:DATABASE_URL.includes("localhost")?false:{rejectUnauthorized:false},max:5,idleTimeoutMillis:30000,connectionTimeoutMillis:10000});

async function initDatabase(){
 await pool.query("CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL, faction TEXT, level INTEGER NOT NULL DEFAULT 1, xp INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");
 await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users(LOWER(username))");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS beli BIGINT NOT NULL DEFAULT 0");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS fruit TEXT");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS inventory JSONB NOT NULL DEFAULT '[]'::jsonb");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS quest JSONB NOT NULL DEFAULT '{}'::jsonb");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()");
 await pool.query("CREATE TABLE IF NOT EXISTS user_sessions (sid VARCHAR NOT NULL PRIMARY KEY, sess JSON NOT NULL, expire TIMESTAMP(6) NOT NULL)");
 await pool.query("CREATE INDEX IF NOT EXISTS user_sessions_expire_idx ON user_sessions(expire)");
 await pool.query("CREATE TABLE IF NOT EXISTS friendships (user_low BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, user_high BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, requested_by BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','declined')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(user_low,user_high), CHECK(user_low < user_high))");
 await pool.query("CREATE INDEX IF NOT EXISTS friendships_low_status_idx ON friendships(user_low,status)");
 await pool.query("CREATE INDEX IF NOT EXISTS friendships_high_status_idx ON friendships(user_high,status)");
}
const app=express(),server=http.createServer(app),io=new Server(server);
app.set("trust proxy",1);app.use(express.json({limit:"20kb"}));
const sessionStore=new PgSession({pool,tableName:"user_sessions",createTableIfMissing:true,pruneSessionInterval:15*60});
const sessionMiddleware=session({name:"blox.sid",secret:SESSION_SECRET,store:sessionStore,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*86400000}});
app.use(sessionMiddleware);io.engine.use(sessionMiddleware);app.use(express.static(__dirname));
const authLimiter=rateLimit({windowMs:15*60*1000,limit:20,standardHeaders:true,legacyHeaders:false});
const publicUser=u=>({id:u.id,username:u.username,faction:u.faction,level:u.level,xp:u.xp,beli:Number(u.beli||0),fruit:u.fruit||null,inventory:u.inventory||[],quest:u.quest||{}});
const saveSession=req=>new Promise((ok,no)=>req.session.save(e=>e?no(e):ok()));
const regenerateSession=req=>new Promise((ok,no)=>req.session.regenerate(e=>e?no(e):ok()));
const destroySession=req=>new Promise((ok,no)=>req.session.destroy(e=>e?no(e):ok()));
function requireLogin(req,res,next){if(!req.session.userId)return res.status(401).json({error:"Bạn cần đăng nhập."});next();}
app.get("/health",async(_req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,database:"postgresql"});}catch(e){console.error(e);res.status(503).json({ok:false});}});
app.post("/api/register",authLimiter,async(req,res)=>{
 const username=String(req.body?.username||"").trim(),password=String(req.body?.password||"");
 if(!/^[a-zA-Z0-9_]{3,18}$/.test(username))return res.status(400).json({error:"Tên tài khoản phải dài 3–18 ký tự, chỉ gồm chữ, số và _."});
 if(password.length<8||password.length>72)return res.status(400).json({error:"Mật khẩu phải dài từ 8 đến 72 ký tự."});
 try{const hash=await bcrypt.hash(password,12);const q=await pool.query("INSERT INTO users(username,password_hash) VALUES($1,$2) RETURNING id,username,faction,level,xp,beli,fruit,inventory,quest",[username,hash]);req.session.userId=q.rows[0].id;await saveSession(req);res.json({user:publicUser(q.rows[0])});}
 catch(e){if(e.code==="23505")return res.status(409).json({error:"Tên tài khoản đã được sử dụng."});console.error(e);res.status(500).json({error:"Không thể tạo tài khoản."});}
});
app.post("/api/login",authLimiter,async(req,res)=>{
 const username=String(req.body?.username||"").trim(),password=String(req.body?.password||"");
 try{const q=await pool.query("SELECT id,username,password_hash,faction,level,xp,beli,fruit,inventory,quest FROM users WHERE LOWER(username)=LOWER($1)",[username]);const u=q.rows[0];
 if(!u||!(await bcrypt.compare(password,u.password_hash)))return res.status(401).json({error:"Tên tài khoản hoặc mật khẩu không đúng."});
 await regenerateSession(req);req.session.userId=u.id;await saveSession(req);res.json({user:publicUser(u)});
 }catch(e){console.error(e);res.status(500).json({error:"Không thể đăng nhập lúc này."});}
});
app.post("/api/logout",requireLogin,async(req,res)=>{try{await destroySession(req);res.clearCookie("blox.sid",{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production"});res.json({ok:true});}catch(e){console.error(e);res.status(500).json({error:"Đăng xuất không thành công."});}});
app.get("/api/me",requireLogin,async(req,res)=>{try{const q=await pool.query("SELECT id,username,faction,level,xp,beli,fruit,inventory,quest FROM users WHERE id=$1",[req.session.userId]);if(!q.rows[0])return res.status(401).json({error:"Tài khoản không tồn tại."});res.json({user:publicUser(q.rows[0])});}catch(e){console.error(e);res.status(500).json({error:"Không đọc được tài khoản."});}});
app.get("/api/users/search",requireLogin,async(req,res)=>{
 try{
  const term=String(req.query.q||"").trim();
  if(term.length<2)return res.json({users:[]});
  const q=await pool.query("SELECT id,username,level FROM users WHERE id<>$1 AND username ILIKE $2 ORDER BY username LIMIT 10",[req.session.userId,"%"+term.replace(/[\\%_]/g,"\\\\app.put("/api/progress",requireLogin,async(req,res)=>{")+"%"]);
  res.json({users:q.rows});
 }catch(e){console.error("Friend search",e);res.status(500).json({error:"Không tìm được người chơi."});}
});
app.get("/api/friends",requireLogin,async(req,res)=>{
 try{
  const id=req.session.userId;
  const q=await pool.query(`SELECT u.id,u.username,u.level,f.status,
   CASE WHEN f.status='accepted' THEN 'friend' WHEN f.requested_by=$1 THEN 'sent' ELSE 'received' END AS direction
   FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_low=$1 THEN f.user_high ELSE f.user_low END
   WHERE (f.user_low=$1 OR f.user_high=$1) AND f.status IN ('pending','accepted')
   ORDER BY CASE WHEN f.status='pending' THEN 0 ELSE 1 END,u.username`,[id]);
  res.json({friends:q.rows});
 }catch(e){console.error("Friend list",e);res.status(500).json({error:"Không tải được danh sách bạn bè."});}
});
app.post("/api/friends/request",requireLogin,async(req,res)=>{
 try{
  const username=String(req.body?.username||"").trim();
  const target=await pool.query("SELECT id,username FROM users WHERE LOWER(username)=LOWER($1)",[username]);
  if(!target.rows[0])return res.status(404).json({error:"Không tìm thấy tài khoản này."});
  const a=BigInt(req.session.userId),b=BigInt(target.rows[0].id);
  if(a===b)return res.status(400).json({error:"Bạn không thể tự kết bạn với mình."});
  const low=a<b?a:b,high=a<b?b:a;
  const q=await pool.query("INSERT INTO friendships(user_low,user_high,requested_by,status) VALUES($1,$2,$3,'pending') ON CONFLICT(user_low,user_high) DO UPDATE SET requested_by=EXCLUDED.requested_by,status='pending',updated_at=NOW() WHERE friendships.status='declined' RETURNING user_low",[low.toString(),high.toString(),a.toString()]);
  if(!q.rows.length)return res.status(409).json({error:"Đã có lời mời hoặc hai người đã là bạn."});
  res.json({ok:true,message:"Đã gửi lời mời kết bạn tới "+target.rows[0].username+"."});
 }catch(e){console.error("Friend request",e);res.status(500).json({error:"Không gửi được lời mời."});}
});
app.post("/api/friends/respond",requireLogin,async(req,res)=>{
 try{
  const other=String(req.body?.userId||"");
  const action=req.body?.action;
  if(!/^\\d+$/.test(other)||!["accept","decline"].includes(action))return res.status(400).json({error:"Yêu cầu không hợp lệ."});
  const q=await pool.query(`UPDATE friendships SET status=$1,updated_at=NOW()
   WHERE user_low=LEAST($2::bigint,$3::bigint) AND user_high=GREATEST($2::bigint,$3::bigint)
   AND status='pending' AND (CASE WHEN requested_by=user_low THEN user_high ELSE user_low END)=$2::bigint
   RETURNING status`,[action==="accept"?"accepted":"declined",req.session.userId,other]);
  if(!q.rows.length)return res.status(404).json({error:"Lời mời không còn tồn tại."});
  res.json({ok:true,message:action==="accept"?"Đã chấp nhận lời mời kết bạn.":"Đã từ chối lời mời."});
 }catch(e){console.error("Friend response",e);res.status(500).json({error:"Không xử lý được lời mời."});}
});
app.put("/api/progress",requireLogin,async(req,res)=>{
 try{
  const beli=Number(req.body?.beli);
  const fruit=req.body?.fruit==null?null:String(req.body.fruit).slice(0,40);
  const inventory=Array.isArray(req.body?.inventory)?req.body.inventory.slice(0,100):null;
  const quest=req.body?.quest&&typeof req.body.quest==="object"&&!Array.isArray(req.body.quest)?req.body.quest:null;
  if(!Number.isSafeInteger(beli)||beli<0||beli>9000000000000)return res.status(400).json({error:"Số Beli không hợp lệ."});
  if(inventory===null||inventory.some(x=>typeof x!=="string"||x.length>60))return res.status(400).json({error:"Kho đồ không hợp lệ."});
  const q=await pool.query("UPDATE users SET beli=$1,fruit=$2,inventory=$3::jsonb,quest=$4::jsonb,updated_at=NOW() WHERE id=$5 RETURNING id,username,faction,level,xp,beli,fruit,inventory,quest",[beli,fruit,JSON.stringify(inventory),JSON.stringify(quest||{}),req.session.userId]);
  if(!q.rows[0])return res.status(404).json({error:"Không tìm thấy tài khoản."});
  res.json({user:publicUser(q.rows[0])});
 }catch(e){console.error("Save player data",e);res.status(500).json({error:"Không lưu được dữ liệu nhân vật."});}
});

const MAX_SERVERS=30,MAX_PLAYERS=12,QUEST_NPC={x:-8,z:-5},QUEST_TARGET=5,QUEST_REWARD_XP=150;
const rooms=new Map(),now=()=>Date.now();
function makeRoom(id){const spawn=[[-4,4],[-2,6],[0,5],[2,6],[4,4]];return{players:new Map(),enemies:spawn.map(([x,z],i)=>({id:id+"-slime-"+i,x,z,homeX:x,homeZ:z,roamX:x,roamZ:z,nextRoamAt:0,rot:0,moving:false,hp:100,maxHp:100,alive:true,respawnAt:0,lastAttack:0}))};}
for(let i=1;i<=MAX_SERVERS;i++)rooms.set(i,makeRoom(i));
function counts(){return[...rooms].map(([id,r])=>({id,count:r.players.size,capacity:MAX_PLAYERS}));}
function broadcastCounts(){io.emit("serverCounts",counts());}
function emitWorld(id){const r=rooms.get(id);io.to("server-"+id).emit("worldState",{players:[...r.players.values()].map(p=>({id:p.id,name:p.name,faction:p.faction,x:p.x,z:p.z,rot:p.rot})),enemies:r.enemies.map(e=>({id:e.id,x:e.x,z:e.z,rot:e.rot,moving:e.moving,hp:e.hp,maxHp:e.maxHp,alive:e.alive}))});broadcastCounts();}
const needXp=l=>100+l*35;
async function saveProgress(p){if(p.userId)await pool.query("UPDATE users SET level=$1,xp=$2 WHERE id=$3",[p.level,p.xp,p.userId]);}
async function addXp(p,n){p.xp+=n;while(p.xp>=needXp(p.level)){p.xp-=needXp(p.level);p.level++;}await saveProgress(p);return{level:p.level,xp:p.xp,xpNeeded:needXp(p.level)};}
io.use(async(socket,next)=>{try{const id=socket.request.session?.userId;if(id){const q=await pool.query("SELECT id,username,faction,level,xp,beli,fruit,inventory,quest FROM users WHERE id=$1",[id]);if(!q.rows[0])return next(new Error("NOT_AUTHENTICATED"));socket.data.user=q.rows[0];socket.data.isGuest=false;return next();}
 if(socket.handshake.auth?.guest===true){const raw=String(socket.handshake.auth?.guestName||"Guest"),name=raw.replace(/[^a-zA-Z0-9_]/g,"").slice(0,18)||"Guest";socket.data.user={id:"guest-"+socket.id,username:name,faction:null,level:1,xp:0};socket.data.isGuest=true;return next();}next(new Error("NOT_AUTHENTICATED"));
 }catch(e){console.error(e);next(new Error("AUTH_FAILED"));}});
function leaveRoom(s){const id=s.data.serverId;if(!id)return;const r=rooms.get(id);if(r)r.players.delete(s.id);s.leave("server-"+id);s.data.serverId=null;emitWorld(id);}
io.on("connection",s=>{
 s.emit("serverCounts",counts());
 s.on("joinGame",async(payload={},ack=()=>{})=>{try{const id=Number(payload.serverId),f=payload.faction;if(!Number.isInteger(id)||id<1||id>MAX_SERVERS)return ack({error:"Server không hợp lệ."});const u=s.data.user;if(!u)return ack({error:"Phiên chơi không hợp lệ."});if(!["pirate","marine"].includes(f))return ack({error:"Hãy chọn Hải tặc hoặc Hải quân."});if(!s.data.isGuest&&u.faction&&f!==u.faction)return ack({error:"Phe đã chọn không thể đổi."});const r=rooms.get(id);if(!r.players.has(s.id)&&r.players.size>=MAX_PLAYERS)return ack({error:"Server đã đủ 12 người."});if(s.data.serverId&&s.data.serverId!==id)leaveRoom(s);const chosen=s.data.isGuest?f:(u.faction||f);if(!s.data.isGuest&&!u.faction){await pool.query("UPDATE users SET faction=$1 WHERE id=$2",[chosen,u.id]);u.faction=chosen;}const p={id:s.id,userId:s.data.isGuest?null:u.id,isGuest:!!s.data.isGuest,name:u.username,faction:chosen,x:0,z:0,rot:0,level:u.level||1,xp:u.xp||0,beli:Number(u.beli||0),fruit:u.fruit||null,inventory:u.inventory||[],hp:100,lastMove:now(),lastAttack:0,quest:{active:!!u.quest?.active,count:Number(u.quest?.count)||0,done:!!u.quest?.done}};r.players.set(s.id,p);s.data.serverId=id;s.join("server-"+id);ack({ok:true,player:{...p,xpNeeded:needXp(p.level)},serverId:id});emitWorld(id);}catch(e){console.error("joinGame",e);ack({error:"Lỗi máy chủ khi vào chiến trường."});}});
 s.on("questStart",async()=>{const id=s.data.serverId;if(!id)return;const p=rooms.get(id).players.get(s.id);if(!p)return;if(p.quest.done)return s.emit("notice","Bạn đã hoàn thành nhiệm vụ này rồi!");if(p.quest.active)return s.emit("notice","Bạn đang thực hiện nhiệm vụ.");if(Math.hypot(p.x-QUEST_NPC.x,p.z-QUEST_NPC.z)>5)return s.emit("notice","Hãy đến gần NPC giao nhiệm vụ để nhận quest!");p.quest={active:true,count:0,done:false};if(p.userId)await pool.query("UPDATE users SET quest=$1::jsonb,updated_at=NOW() WHERE id=$2",[JSON.stringify(p.quest),p.userId]);s.emit("questState",{...p.quest,target:QUEST_TARGET,message:"Nhiệm vụ nhận được: hạ 5 quái!"});});
 s.on("requestWorld",()=>{const id=s.data.serverId;if(id&&rooms.has(id))emitWorld(id);});s.on("leaveGame",()=>leaveRoom(s));
 s.on("move",d=>{const id=s.data.serverId;if(!id||!d)return;const p=rooms.get(id).players.get(s.id);if(!p)return;const t=now(),dt=Math.min((t-p.lastMove)/1000,.25),x=Math.max(-24,Math.min(24,Number(d.x)||0)),z=Math.max(-24,Math.min(24,Number(d.z)||0));if(Math.hypot(x-p.x,z-p.z)>9*dt+.8)return;p.x=x;p.z=z;p.rot=Number(d.rot)||0;p.lastMove=t;s.to("server-"+id).emit("playerMoved",{id:p.id,x:p.x,z:p.z,rot:p.rot});});
 s.on("attack",async()=>{try{const id=s.data.serverId;if(!id)return;const r=rooms.get(id),p=r.players.get(s.id);if(!p||now()-p.lastAttack<650)return;p.lastAttack=now();const e=r.enemies.filter(x=>x.alive).sort((a,b)=>Math.hypot(a.x-p.x,a.z-p.z)-Math.hypot(b.x-p.x,b.z-p.z))[0];if(!e||Math.hypot(e.x-p.x,e.z-p.z)>7.5)return s.emit("notice","Hãy tiến gần quái hơn để đánh!");e.hp=Math.max(0,e.hp-5);if(e.hp===0&&p.quest.active&&!p.quest.done){p.quest.count=Math.min(QUEST_TARGET,p.quest.count+1);if(p.quest.count>=QUEST_TARGET){p.quest.active=false;p.quest.done=true;const reward=await addXp(p,QUEST_REWARD_XP);s.emit("progress",{...reward,message:"Quest hoàn thành! +150 EXP thưởng."});}if(p.userId)await pool.query("UPDATE users SET quest=$1::jsonb,updated_at=NOW() WHERE id=$2",[JSON.stringify(p.quest),p.userId]);s.emit("questProgress",{...p.quest,target:QUEST_TARGET,message:p.quest.done?"🎉 Quest hoàn thành! Nhận +150 EXP.":"Tiến độ quest: "+p.quest.count+"/5 quái"});}if(e.hp===0){e.alive=false;e.respawnAt=now()+5000;const progress=await addXp(p,45);s.emit("progress",{...progress,message:"+45 EXP! Hạ quái thành công."});}io.to("server-"+id).emit("enemyHit",{id:e.id,hp:e.hp,maxHp:e.maxHp,alive:e.alive});}catch(e){console.error("Save progress",e);s.emit("notice","Không lưu được tiến trình. Vui lòng thử lại.");}});
 s.on("chat",raw=>{const id=s.data.serverId;if(!id)return;const p=rooms.get(id).players.get(s.id),message=String(raw||"").trim().slice(0,160);if(p&&message)io.to("server-"+id).emit("chat",{name:p.name,faction:p.faction,text:message});});
 s.on("disconnect",()=>leaveRoom(s));
});
setInterval(()=>{const t=now();for(const[id,r]of rooms){if(!r.players.size){let changed=false;for(const e of r.enemies)if(!e.alive&&e.respawnAt<=t){e.alive=true;e.hp=e.maxHp;e.x=e.homeX;e.z=e.homeZ;e.roamX=e.homeX;e.roamZ=e.homeZ;e.moving=false;changed=true;}if(changed)emitWorld(id);continue;}for(const e of r.enemies){if(!e.alive){if(e.respawnAt<=t){e.alive=true;e.hp=e.maxHp;e.x=e.homeX;e.z=e.homeZ;e.roamX=e.homeX;e.roamZ=e.homeZ;e.moving=false;io.to("server-"+id).emit("enemyRespawn",{id:e.id,x:e.x,z:e.z,rot:e.rot,hp:e.hp,maxHp:e.maxHp,alive:true,moving:false});}continue;}let target=null,dist=12;for(const p of r.players.values()){const d=Math.hypot(p.x-e.x,p.z-e.z);if(d<dist){target=p;dist=d;}}let tx=e.roamX,tz=e.roamZ;if(target){tx=target.x;tz=target.z;}else if(t>=e.nextRoamAt||Math.hypot(e.roamX-e.x,e.roamZ-e.z)<.35){e.roamX=Math.max(-23,Math.min(23,e.homeX+(Math.random()*8-4)));e.roamZ=Math.max(-23,Math.min(23,e.homeZ+(Math.random()*8-4)));e.nextRoamAt=t+1200+Math.random()*2200;tx=e.roamX;tz=e.roamZ;}const dx=tx-e.x,dz=tz-e.z,d=Math.hypot(dx,dz);e.moving=d>(target?1.45:.22);if(e.moving){const step=Math.min(d,target?.19:.075);e.x=Math.max(-24,Math.min(24,e.x+dx/d*step));e.z=Math.max(-24,Math.min(24,e.z+dz/d*step));e.rot=Math.atan2(dx,dz);}io.to("server-"+id).emit("enemyMoved",{id:e.id,x:e.x,z:e.z,rot:e.rot,moving:e.moving});}}},100).unref();
async function start(){try{await initDatabase();server.listen(PORT,()=>console.log("Blox Fruit Browser running on port "+PORT));}catch(e){console.error("PostgreSQL startup failed:",e);process.exit(1);}}
start();
