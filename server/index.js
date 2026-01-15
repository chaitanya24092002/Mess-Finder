const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "messify",
  password: "Sahish@1528", // <-- Replace with your actual password
  port: 5432,
});

const SECRET = "SECRET_KEY";

// Middleware
function verifyToken(req, res, next) {
  const bearer = req.headers["authorization"];
  if (!bearer) return res.sendStatus(401);
  const token = bearer.split(" ")[1];
  jwt.verify(token, SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}

function isOwner(req, res, next) {
  if (req.user.role !== "owner") return res.sendStatus(403);
  next();
}

// Auth Routes
app.post("/auth/signup", async (req, res) => {
  const { name, email, password, role } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  await pool.query("INSERT INTO users (name, email, password, role) VALUES ($1, $2, $3, $4)", [name, email, hashed, role]);
  res.json({ message: "Signup successful" });
});

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
  if (!user.rows.length) return res.status(401).json({ error: "Invalid credentials" });
  const valid = await bcrypt.compare(password, user.rows[0].password);
  if (!valid) return res.status(401).json({ error: "Invalid credentials" });
  const token = jwt.sign({ id: user.rows[0].id, role: user.rows[0].role }, SECRET);
  res.json({ token, role: user.rows[0].role });
});

// Mess Routes
app.post("/messes", verifyToken, isOwner, async (req, res) => {
  try {
    const { name, location, details, price, contact } = req.body;
    await pool.query(
      "INSERT INTO messes (owner_id, name, location, details, price, contact) VALUES ($1, $2, $3, $4, $5, $6)",
      [req.user.id, name, location, details, parseInt(price), contact]
    );
    res.json({ message: "Mess added" });
  } catch (err) {
    console.error("❌ Error in POST /messes:", err);
    res.status(500).json({ error: "Internal Server Error" });
  }
});

app.get("/messes", async (req, res) => {
  const result = await pool.query("SELECT * FROM messes");
  res.json(result.rows);
});

app.get("/messes/:id", async (req, res) => {
  const result = await pool.query("SELECT * FROM messes WHERE id = $1", [req.params.id]);
  res.json(result.rows[0]);
});

app.get("/owner/messes", verifyToken, isOwner, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM messes WHERE owner_id = $1", [req.user.id]);
    res.json(result.rows);
  } catch (err) {
    console.error("❌ Error in GET /owner/messes:", err);
    res.status(500).json({ error: "Internal Server Error" });
  }
});

app.put("/messes/:id", verifyToken, isOwner, async (req, res) => {
  const { name, location, details, price, contact } = req.body;
  await pool.query(
    "UPDATE messes SET name=$1, location=$2, details=$3, price=$4, contact=$5 WHERE id=$6 AND owner_id=$7",
    [name, location, details, price, contact, req.params.id, req.user.id]
  );
  res.json({ message: "Mess updated" });
});

app.delete("/messes/:id", verifyToken, isOwner, async (req, res) => {
  await pool.query("DELETE FROM messes WHERE id=$1 AND owner_id=$2", [req.params.id, req.user.id]);
  res.json({ message: "Mess deleted" });
});

app.listen(5000, () => console.log("Server running on port 5000"));

