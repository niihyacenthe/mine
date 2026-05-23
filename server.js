const express = require("express");
const mysql = require("mysql2");
const cors = require("cors");
const bcrypt = require("bcrypt");

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

/* =========================
   DATABASE
========================= */
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "",
  database: "ayinkamiye",
});

db.connect((err) => {
  if (err) {
    console.log("❌ DB Error");
    console.log(err);
  } else {
    console.log("✅ MySQL Connected");
  }
});

/* =========================
   REGISTER
========================= */
app.post("/register", (req, res) => {
  const { full_name, location, email, password } = req.body;

  if (!full_name || !email || !password) {
    return res.status(400).json({ message: "Missing fields" });
  }

  const checkSql = "SELECT * FROM users WHERE email = ?";

  db.query(checkSql, [email], async (err, result) => {
    if (err) return res.status(500).json({ message: err.message });

    if (result.length > 0) {
      return res.status(409).json({ message: "User exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const sql =
      "INSERT INTO users(full_name, location, email, password) VALUES (?,?,?,?)";

    db.query(
      sql,
      [full_name, location || "", email, hashedPassword],
      (err) => {
        if (err) return res.status(500).json({ message: err.message });

        res.json({ message: "Register Success" });
      }
    );
  });
});

/* =========================
   LOGIN
========================= */
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  const sql = "SELECT * FROM users WHERE email = ?";

  db.query(sql, [email], async (err, result) => {
    if (err) return res.status(500).json({ message: err.message });

    if (result.length === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    const user = result[0];

    const match = await bcrypt.compare(password, user.password);

    if (!match) {
      return res.status(401).json({ message: "Wrong password" });
    }

    res.json({
      message: "Login Success",
      user,
    });
  });
});

/* =========================
   GET USERS
========================= */
app.get("/users", (req, res) => {
  const sql = "SELECT id, full_name, location, email FROM users";

  db.query(sql, (err, result) => {
    if (err) return res.status(500).json({ message: err.message });

    res.json(result);
  });
});

/* =========================
   DELETE USER
========================= */
app.delete("/users/:id", (req, res) => {
  const { id } = req.params;

  const sql = "DELETE FROM users WHERE id = ?";

  db.query(sql, [id], (err) => {
    if (err) return res.status(500).json({ message: err.message });

    res.json({ message: "User deleted successfully" });
  });
});

/* =========================
   SERVER START
========================= */
app.listen(PORT, () => {
  console.log(`Server running on: http://localhost:${PORT}`);
});