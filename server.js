const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();

app.use(cors());
app.use(express.json());

const JWT_SECRET = 'my-secret-key';

const pool = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '9009',
  database: 'login_demo'
});


// =========================
// JWT MIDDLEWARE
// =========================
function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;

  console.log("AUTH HEADER:", authHeader);

  if (!authHeader) {
    return res.status(401).json({ message: "Token missing" });
  }

  const token = authHeader.split(" ")[1];

  console.log("TOKEN RECEIVED:", token);

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    console.log("DECODED:", decoded);

    req.user = decoded;
    next();
  } catch (err) {
    console.log("JWT ERROR:", err.message);

    return res.status(401).json({
      message: err.message
    });
  }
}


// =========================
// REGISTER API
// =========================
app.post('/register', async (req, res) => {
  try {
    console.log(req.body); // 👈 DEBUG LINE

    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        message: "Username or password missing"
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    await pool.execute(
      'INSERT INTO users (username, password) VALUES (?, ?)',
      [username, hashedPassword]
    );

    res.json({ message: "User registered successfully" });

  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "Registration failed",
      error: err.message
    });
  }
});


// =========================
// LOGIN API
// =========================
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    const [rows] = await pool.execute(
      'SELECT * FROM users WHERE username = ?',
      [username]
    );

    if (rows.length === 0) {
      return res.status(401).json({
        message: 'Invalid username or password'
      });
    }

    const user = rows[0];

    const match = await bcrypt.compare(
      password,
      user.password
    );

    if (!match) {
      return res.status(401).json({
        message: 'Invalid username or password'
      });
    }

    const token = jwt.sign(
      {
        id: user.id,
        username: user.username
      },
      JWT_SECRET,
      {
      expiresIn: "10m"
      }
    );

    res.json({
      message: 'Login successful',
      token
    });

  } catch (err) {
    console.log(err);

    res.status(500).json({
      message: 'Login failed',
      error: err.message
    });
  }
});


// =========================
// PROTECTED API
// =========================
app.get('/dashboard', verifyToken, (req, res) => {
  res.json({
    message: 'Welcome to dashboard',
    user: req.user
  });
});


app.listen(3000, () => {
  console.log('Server running on port 3000');
});