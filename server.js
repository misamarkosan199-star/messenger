const fs = require("fs");
const path = require("path");
const express = require("express");
const http = require("http");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { Server } = require("socket.io");

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev_secret_change_me";
const DB_PATH = path.join(__dirname, "db.json");

function loadDB() {
  if (!fs.existsSync(DB_PATH)) return { users: [], messages: [] };
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
  } catch (e) {
    console.error("DB parse error:", e);
    return { users: [], messages: [] };
  }
}

function saveDB(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), "utf8");
}

function newId(prefix = "") {
  return prefix + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    nickname: u.nickname,
    avatar: u.avatar || null,
    createdAt: u.createdAt,
  };
}

const app = express();
app.use(express.json({ limit: "2mb" })); // для base64 аватарки
app.use(express.static(path.join(__dirname, "public")));

function authMiddleware(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return res.status(401).json({ error: "No token" });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: "Bad token" });
  }
}

// --- API: регистрация ---
app.post("/api/register", async (req, res) => {
  const { username, password, nickname } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username and password required" });

  const db = loadDB();
  const uname = String(username).trim();
  if (uname.length < 3 || uname.length > 32) return res.status(400).json({ error: "username 3..32 chars" });

  if (db.users.some((u) => u.username.toLowerCase() === uname.toLowerCase())) {
    return res.status(409).json({ error: "username already exists" });
  }

  const passHash = await bcrypt.hash(String(password), 10);
  const user = {
    id: newId("u_"),
    username: uname,
    passHash,
    nickname: nickname ? String(nickname).trim().slice(0, 32) : uname,
    avatar: null,
    createdAt: new Date().toISOString(),
  };

  db.users.push(user);
  saveDB(db);

  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: "30d" });
  res.json({ token, user: publicUser(user) });
});

// --- API: логин ---
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body || {};
  const db = loadDB();

  const user = db.users.find((u) => u.username.toLowerCase() === String(username || "").trim().toLowerCase());
  if (!user) return res.status(401).json({ error: "wrong credentials" });

  const ok = await bcrypt.compare(String(password || ""), user.passHash);
  if (!ok) return res.status(401).json({ error: "wrong credentials" });

  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: "30d" });
  res.json({ token, user: publicUser(user) });
});

// --- API: кто я ---
app.get("/api/me", authMiddleware, (req, res) => {
  const db = loadDB();
  const user = db.users.find((u) => u.id === req.userId);
  if (!user) return res.status(401).json({ error: "user not found" });
  res.json({ user: publicUser(user) });
});

// --- API: список пользователей ---
app.get("/api/users", authMiddleware, (req, res) => {
  const db = loadDB();
  res.json({ users: db.users.map(publicUser) });
});

// --- API: история сообщений с конкретным пользователем ---
app.get("/api/messages/:peerId", authMiddleware, (req, res) => {
  const peerId = req.params.peerId;
  const db = loadDB();
  const msgs = db.messages
    .filter(
      (m) =>
        (m.fromId === req.userId && m.toId === peerId) ||
        (m.fromId === peerId && m.toId === req.userId)
    )
    .sort((a, b) => a.ts - b.ts);

  res.json({ messages: msgs });
});

// --- API: обновить профиль (ник/аватар) ---
app.post("/api/profile", authMiddleware, (req, res) => {
  const { nickname, avatar } = req.body || {};
  const db = loadDB();
  const user = db.users.find((u) => u.id === req.userId);
  if (!user) return res.status(401).json({ error: "user not found" });

  if (nickname !== undefined) {
    const n = String(nickname).trim();
    if (n.length < 2 || n.length > 32) return res.status(400).json({ error: "nickname 2..32 chars" });
    user.nickname = n;
  }

  if (avatar !== undefined) {
    if (avatar === null) {
      user.avatar = null;
    } else {
      const a = String(avatar);
      if (!a.startsWith("data:image/")) return res.status(400).json({ error: "avatar must be data:image/... base64" });
      if (a.length > 1_500_000) return res.status(400).json({ error: "avatar too big (max ~1.5MB dataURL)" });
      user.avatar = a;
    }
  }

  saveDB(db);
  res.json({ user: publicUser(user) });
});

// --- Socket.IO + WebRTC signaling ---
const server = http.createServer(app);
const io = new Server(server);

const online = new Map(); // userId -> socketId

function broadcastPresence() {
  io.emit("presence", Array.from(online.keys()));
}

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  if (!token) return next(new Error("no token"));
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    socket.userId = payload.userId;
    next();
  } catch {
    next(new Error("bad token"));
  }
});

io.on("connection", (socket) => {
  const userId = socket.userId;

  online.set(userId, socket.id);
  socket.join(`user:${userId}`);
  broadcastPresence();

  // сообщения
  socket.on("message", (data) => {
    const to = data?.to;
    const text = String(data?.text || "").trim();
    if (!to || !text) return;
    if (text.length > 2000) return;

    const db = loadDB();
    const fromUser = db.users.find((u) => u.id === userId);
    const toUser = db.users.find((u) => u.id === to);
    if (!fromUser || !toUser) return;

    const msg = {
      id: newId("m_"),
      fromId: userId,
      toId: to,
      text,
      ts: Date.now(),
    };

    db.messages.push(msg);
    if (db.messages.length > 5000) db.messages.splice(0, db.messages.length - 5000);
    saveDB(db);

    io.to(`user:${userId}`).to(`user:${to}`).emit("message", msg);
  });

  // WebRTC signaling
  socket.on("call:offer", (data) => {
    const to = data?.to;
    const offer = data?.offer;
    const media = data?.media || "video";
    if (!to || !offer) return;
    io.to(`user:${to}`).emit("call:offer", { from: userId, offer, media });
  });

  socket.on("call:answer", (data) => {
    const to = data?.to;
    const answer = data?.answer;
    if (!to || !answer) return;
    io.to(`user:${to}`).emit("call:answer", { from: userId, answer });
  });

  socket.on("call:ice", (data) => {
    const to = data?.to;
    const candidate = data?.candidate;
    if (!to || !candidate) return;
    io.to(`user:${to}`).emit("call:ice", { from: userId, candidate });
  });

  socket.on("call:end", (data) => {
    const to = data?.to;
    if (!to) return;
    io.to(`user:${to}`).emit("call:end", { from: userId });
  });

  socket.on("call:reject", (data) => {
    const to = data?.to;
    if (!to) return;
    io.to(`user:${to}`).emit("call:reject", { from: userId });
  });

  socket.on("disconnect", () => {
    if (online.get(userId) === socket.id) {
      online.delete(userId);
      broadcastPresence();
    }
  });
});

server.listen(PORT, () => {
  console.log(`Messenger running: http://localhost:${PORT}`);
});
