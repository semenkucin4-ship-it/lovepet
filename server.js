const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 180 }));
app.use(express.static("public"));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : false
});
const SECRET = process.env.JWT_SECRET;
if (!SECRET) throw new Error("JWT_SECRET is required");

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS families (
      id SERIAL PRIMARY KEY, invite_code TEXT UNIQUE NOT NULL,
      pet_name TEXT NOT NULL DEFAULT 'Бублик', food INTEGER NOT NULL DEFAULT 80,
      energy INTEGER NOT NULL DEFAULT 80, happiness INTEGER NOT NULL DEFAULT 80,
      coins INTEGER NOT NULL DEFAULT 30, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS family_members (
      family_id INTEGER REFERENCES families(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      nickname TEXT NOT NULL DEFAULT 'Друг',
      PRIMARY KEY (family_id, user_id), UNIQUE(user_id)
    );
    CREATE TABLE IF NOT EXISTS activity (
      id SERIAL PRIMARY KEY, family_id INTEGER REFERENCES families(id) ON DELETE CASCADE,
      message TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS quest_completions (
      family_id INTEGER REFERENCES families(id) ON DELETE CASCADE,
      quest_key TEXT NOT NULL, day DATE NOT NULL DEFAULT CURRENT_DATE,
      PRIMARY KEY (family_id, quest_key, day)
    );
  `);
}
const auth = (req, res, next) => {
  try {
    const token = (req.headers.authorization || "").replace(/^Bearer /, "");
    req.user = jwt.verify(token, SECRET);
    next();
  } catch { res.status(401).json({ error: "Войдите в аккаунт заново." }); }
};
const makeCode = () => Math.random().toString(36).slice(2, 8).toUpperCase();
async function familyFor(userId) {
  const r = await pool.query(
    `SELECT f.*, fm.nickname FROM families f
     JOIN family_members fm ON fm.family_id=f.id WHERE fm.user_id=$1`, [userId]);
  return r.rows[0];
}
async function log(familyId, message) {
  await pool.query("INSERT INTO activity(family_id,message) VALUES($1,$2)", [familyId, message]);
}
app.get("/api/health", (_req,res)=>res.json({ok:true}));
app.post("/api/register", async (req,res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8)
      return res.status(400).json({error:"Укажите корректную почту и пароль минимум из 8 символов."});
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query("INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email", [email,hash]);
    res.json({token: jwt.sign({id:r.rows[0].id},SECRET,{expiresIn:"30d"}), user:r.rows[0]});
  } catch(e) { res.status(400).json({error: e.code==="23505" ? "Такая почта уже зарегистрирована." : "Не удалось создать аккаунт."}); }
});
app.post("/api/login", async (req,res) => {
  const email=String(req.body.email||"").trim().toLowerCase();
  const r=await pool.query("SELECT * FROM users WHERE email=$1",[email]);
  if(!r.rows[0] || !(await bcrypt.compare(String(req.body.password||""),r.rows[0].password_hash)))
    return res.status(401).json({error:"Неверная почта или пароль."});
  res.json({token:jwt.sign({id:r.rows[0].id},SECRET,{expiresIn:"30d"})});
});
app.post("/api/family/create",auth,async(req,res)=>{
  if(await familyFor(req.user.id)) return res.status(400).json({error:"Вы уже состоите в семье."});
  const name=String(req.body.nickname||"Друг").slice(0,24);
  let code=makeCode();
  for(let i=0;i<5;i++){const x=await pool.query("SELECT 1 FROM families WHERE invite_code=$1",[code]);if(!x.rowCount)break;code=makeCode();}
  const c=await pool.query("INSERT INTO families(invite_code) VALUES($1) RETURNING id,invite_code",[code]);
  await pool.query("INSERT INTO family_members(family_id,user_id,nickname) VALUES($1,$2,$3)",[c.rows[0].id,req.user.id,name]);
  await log(c.rows[0].id,`${name} создал(а) вашу семью.`);
  res.json({ok:true,inviteCode:code});
});
app.post("/api/family/join",auth,async(req,res)=>{
  if(await familyFor(req.user.id)) return res.status(400).json({error:"Вы уже состоите в семье."});
  const code=String(req.body.code||"").trim().toUpperCase();
  const f=await pool.query("SELECT id FROM families WHERE invite_code=$1",[code]);
  if(!f.rowCount)return res.status(404).json({error:"Код приглашения не найден."});
  const count=await pool.query("SELECT count(*)::int n FROM family_members WHERE family_id=$1",[f.rows[0].id]);
  if(count.rows[0].n>=2)return res.status(400).json({error:"В семье уже два участника."});
  await pool.query("INSERT INTO family_members(family_id,user_id,nickname) VALUES($1,$2,$3)",[f.rows[0].id,req.user.id,String(req.body.nickname||"Друг").slice(0,24)]);
  await log(f.rows[0].id,"К семье присоединился второй человек!");
  res.json({ok:true});
});
app.get("/api/family",auth,async(req,res)=>{
  const f=await familyFor(req.user.id); if(!f)return res.json({family:null});
  const members=await pool.query("SELECT nickname FROM family_members WHERE family_id=$1 ORDER BY user_id",[f.id]);
  const activity=await pool.query("SELECT message,created_at FROM activity WHERE family_id=$1 ORDER BY id DESC LIMIT 12",[f.id]);
  const quests=await pool.query("SELECT quest_key FROM quest_completions WHERE family_id=$1 AND day=CURRENT_DATE",[f.id]);
  res.json({family:{id:f.id,inviteCode:f.invite_code,petName:f.pet_name,food:f.food,energy:f.energy,happiness:f.happiness,coins:f.coins,members:members.rows.map(x=>x.nickname),activity:activity.rows,completed:quests.rows.map(x=>x.quest_key)}});
});
app.post("/api/pet/name",auth,async(req,res)=>{
  const f=await familyFor(req.user.id);if(!f)return res.status(400).json({error:"Сначала создайте семью."});
  const name=String(req.body.name||"").trim().slice(0,20);if(!name)return res.status(400).json({error:"Введите имя."});
  await pool.query("UPDATE families SET pet_name=$1 WHERE id=$2",[name,f.id]);await log(f.id,`${f.nickname} переименовал(а) питомца в «${name}».`);res.json({ok:true});
});
app.post("/api/pet/care",auth,async(req,res)=>{
  const f=await familyFor(req.user.id);if(!f)return res.status(400).json({error:"Нет семьи."});
  const actions={feed:{field:"food",amount:20,cost:5,label:"покормил(а) Бублика"},play:{field:"happiness",amount:20,cost:5,label:"поиграл(а) с Бубликом"},rest:{field:"energy",amount:20,cost:0,label:"уложил(а) Бублика отдыхать"}};
  const a=actions[req.body.action];if(!a)return res.status(400).json({error:"Неизвестное действие."});
  if(f.coins<a.cost)return res.status(400).json({error:"Не хватает монет."});
  await pool.query(`UPDATE families SET ${a.field}=LEAST(100,${a.field}+$1), coins=coins-$2 WHERE id=$3`,[a.amount,a.cost,f.id]);
  await log(f.id,`${f.nickname} ${a.label}.`);res.json({ok:true});
});
app.post("/api/quest/:key",auth,async(req,res)=>{
  const f=await familyFor(req.user.id);if(!f)return res.status(400).json({error:"Нет семьи."});
  const allowed=["feed","play","rest","visit"];if(!allowed.includes(req.params.key))return res.status(400).json({error:"Нет такого задания."});
  try { await pool.query("INSERT INTO quest_completions(family_id,quest_key) VALUES($1,$2)",[f.id,req.params.key]);await pool.query("UPDATE families SET coins=coins+10 WHERE id=$1",[f.id]);await log(f.id,"Выполнено общее задание! +10 монет.");res.json({ok:true});}
  catch(e){if(e.code==="23505")return res.status(400).json({error:"Задание уже выполнено сегодня."});throw e;}
});
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Ошибка сервера. Попробуйте позже."});});
const port=process.env.PORT||3000;
init().then(()=>app.listen(port,()=>console.log(`LovePet listening on ${port}`))).catch(e=>{console.error(e);process.exit(1);});