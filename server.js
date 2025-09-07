const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Create uploads directory if it doesn't exist
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// File upload configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5MB limit
  },
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif|webp/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    
    if (mimetype && extname) {
      return cb(null, true);
    } else {
      cb(new Error('Only image files are allowed!'));
    }
  }
});

// Database connection
const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'finance_tracker',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

const pool = mysql.createPool(dbConfig);

// Database initialization
async function initDatabase() {
  try {
    const connection = await pool.getConnection();
    
    // Create database if it doesn't exist
    await connection.execute(`CREATE DATABASE IF NOT EXISTS \`${dbConfig.database}\``);
    await connection.execute(`USE \`${dbConfig.database}\``);
    
    // Create users table
    await connection.execute(`
      CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(36) PRIMARY KEY DEFAULT (UUID()),
        email VARCHAR(255) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        name VARCHAR(255) NOT NULL,
        profile_url VARCHAR(500),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      )
    `);

    // Create user_settings table
    await connection.execute(`
      CREATE TABLE IF NOT EXISTS user_settings (
        id VARCHAR(36) PRIMARY KEY DEFAULT (UUID()),
        user_id VARCHAR(36) NOT NULL,
        monthly_salary DECIMAL(15,2) DEFAULT 0,
        rollover_amount DECIMAL(15,2) DEFAULT 0,
        current_month INT DEFAULT 1,
        current_year INT DEFAULT YEAR(CURDATE()),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE KEY unique_user_settings (user_id)
      )
    `);

    // Create expense_categories table
    await connection.execute(`
      CREATE TABLE IF NOT EXISTS expense_categories (
        id VARCHAR(36) PRIMARY KEY DEFAULT (UUID()),
        user_id VARCHAR(36) NOT NULL,
        category VARCHAR(255) NOT NULL,
        color VARCHAR(7) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE KEY unique_user_category (user_id, category)
      )
    `);

    // Create monthly_expenses table
    await connection.execute(`
      CREATE TABLE IF NOT EXISTS monthly_expenses (
        id VARCHAR(36) PRIMARY KEY DEFAULT (UUID()),
        user_id VARCHAR(36) NOT NULL,
        category VARCHAR(255) NOT NULL,
        amount DECIMAL(15,2) NOT NULL DEFAULT 0,
        month INT NOT NULL,
        year INT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE KEY unique_user_category_month (user_id, category, month, year)
      )
    `);

    // Create scheduled_expenses table
    await connection.execute(`
      CREATE TABLE IF NOT EXISTS scheduled_expenses (
        id VARCHAR(36) PRIMARY KEY DEFAULT (UUID()),
        user_id VARCHAR(36) NOT NULL,
        category VARCHAR(255) NOT NULL,
        amount DECIMAL(15,2) NOT NULL,
        expense_date DATE NOT NULL,
        description TEXT,
        added_to_expenses BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `);

    connection.release();
    console.log('Database initialized successfully');
  } catch (error) {
    console.error('Error initializing database:', error);
  }
}

// JWT middleware for authentication
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// User routes
app.post('/api/users/register', async (req, res) => {
  try {
    const { email, password, name, profileUrl } = req.body;
    
    if (!email || !password || !name) {
      return res.status(400).json({ error: 'Email, password, and name are required' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    
    const [result] = await pool.execute(
      'INSERT INTO users (email, password, name, profile_url) VALUES (?, ?, ?, ?)',
      [email, hashedPassword, name, profileUrl || null]
    );

    const [users] = await pool.execute('SELECT * FROM users WHERE email = ?', [email]);
    const user = users[0];

    // Initialize default data for new user
    await initializeUserDefaults(user.id);

    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET);
    
    res.status(201).json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        profile_url: user.profile_url,
        created_at: user.created_at,
        updated_at: user.updated_at
      }
    });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') {
      res.status(400).json({ error: 'Email already exists' });
    } else {
      console.error('Registration error:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }
});

app.post('/api/users/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const [users] = await pool.execute('SELECT * FROM users WHERE email = ?', [email]);
    const user = users[0];

    if (!user || !await bcrypt.compare(password, user.password)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET);
    
    res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        profile_url: user.profile_url,
        created_at: user.created_at,
        updated_at: user.updated_at
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get current user
app.get('/api/users/me', authenticateToken, async (req, res) => {
  try {
    const [users] = await pool.execute('SELECT * FROM users WHERE id = ?', [req.user.userId]);
    const user = users[0];

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      profile_url: user.profile_url,
      created_at: user.created_at,
      updated_at: user.updated_at
    });
  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update user
app.put('/api/users/me', authenticateToken, async (req, res) => {
  try {
    const { name, email, profile_url } = req.body;
    
    await pool.execute(
      'UPDATE users SET name = ?, email = ?, profile_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [name, email, profile_url, req.user.userId]
    );

    const [users] = await pool.execute('SELECT * FROM users WHERE id = ?', [req.user.userId]);
    const user = users[0];

    res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      profile_url: user.profile_url,
      created_at: user.created_at,
      updated_at: user.updated_at
    });
  } catch (error) {
    console.error('Update user error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Upload profile image
app.post('/api/users/upload-profile', authenticateToken, upload.single('profile'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const profileUrl = `${req.protocol}://${req.get('host')}/uploads/${req.file.filename}`;
    
    await pool.execute(
      'UPDATE users SET profile_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [profileUrl, req.user.userId]
    );

    res.json({ profile_url: profileUrl });
  } catch (error) {
    console.error('Upload profile error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// User settings routes
app.get('/api/user-settings', authenticateToken, async (req, res) => {
  try {
    const [settings] = await pool.execute('SELECT * FROM user_settings WHERE user_id = ?', [req.user.userId]);
    
    if (settings.length === 0) {
      return res.status(404).json({ error: 'User settings not found' });
    }

    res.json(settings[0]);
  } catch (error) {
    console.error('Get user settings error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/user-settings', authenticateToken, async (req, res) => {
  try {
    const { monthly_salary, rollover_amount, current_month, current_year } = req.body;
    
    const [result] = await pool.execute(
      'INSERT INTO user_settings (user_id, monthly_salary, rollover_amount, current_month, current_year) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE monthly_salary = VALUES(monthly_salary), rollover_amount = VALUES(rollover_amount), current_month = VALUES(current_month), current_year = VALUES(current_year), updated_at = CURRENT_TIMESTAMP',
      [req.user.userId, monthly_salary || 0, rollover_amount || 0, current_month || new Date().getMonth() + 1, current_year || new Date().getFullYear()]
    );

    const [settings] = await pool.execute('SELECT * FROM user_settings WHERE user_id = ?', [req.user.userId]);
    res.json(settings[0]);
  } catch (error) {
    console.error('Create user settings error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/api/user-settings', authenticateToken, async (req, res) => {
  try {
    const { monthly_salary, rollover_amount, current_month, current_year } = req.body;
    
    await pool.execute(
      'UPDATE user_settings SET monthly_salary = ?, rollover_amount = ?, current_month = ?, current_year = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?',
      [monthly_salary, rollover_amount, current_month, current_year, req.user.userId]
    );

    const [settings] = await pool.execute('SELECT * FROM user_settings WHERE user_id = ?', [req.user.userId]);
    res.json(settings[0]);
  } catch (error) {
    console.error('Update user settings error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Expense categories routes
app.get('/api/expense-categories', authenticateToken, async (req, res) => {
  try {
    const [categories] = await pool.execute(
      'SELECT * FROM expense_categories WHERE user_id = ? ORDER BY created_at ASC',
      [req.user.userId]
    );
    res.json(categories);
  } catch (error) {
    console.error('Get expense categories error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/expense-categories', authenticateToken, async (req, res) => {
  try {
    const { category, color } = req.body;
    
    const [result] = await pool.execute(
      'INSERT INTO expense_categories (user_id, category, color) VALUES (?, ?, ?)',
      [req.user.userId, category, color]
    );

    const [categories] = await pool.execute(
      'SELECT * FROM expense_categories WHERE id = ?',
      [result.insertId]
    );
    
    res.json(categories[0]);
  } catch (error) {
    console.error('Create expense category error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Monthly expenses routes
app.get('/api/monthly-expenses', authenticateToken, async (req, res) => {
  try {
    const { month, year } = req.query;
    
    if (!month || !year) {
      return res.status(400).json({ error: 'Month and year are required' });
    }

    const [expenses] = await pool.execute(
      'SELECT * FROM monthly_expenses WHERE user_id = ? AND month = ? AND year = ?',
      [req.user.userId, month, year]
    );
    
    res.json(expenses);
  } catch (error) {
    console.error('Get monthly expenses error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/monthly-expenses', authenticateToken, async (req, res) => {
  try {
    const { category, amount, month, year } = req.body;
    
    const [result] = await pool.execute(
      'INSERT INTO monthly_expenses (user_id, category, amount, month, year) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE amount = VALUES(amount), updated_at = CURRENT_TIMESTAMP',
      [req.user.userId, category, amount, month, year]
    );

    const [expenses] = await pool.execute(
      'SELECT * FROM monthly_expenses WHERE user_id = ? AND category = ? AND month = ? AND year = ?',
      [req.user.userId, category, month, year]
    );
    
    res.json(expenses[0]);
  } catch (error) {
    console.error('Upsert monthly expense error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Scheduled expenses routes
app.get('/api/scheduled-expenses', authenticateToken, async (req, res) => {
  try {
    const [expenses] = await pool.execute(
      'SELECT * FROM scheduled_expenses WHERE user_id = ? ORDER BY expense_date ASC',
      [req.user.userId]
    );
    res.json(expenses);
  } catch (error) {
    console.error('Get scheduled expenses error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/scheduled-expenses', authenticateToken, async (req, res) => {
  try {
    const { category, amount, expense_date, description } = req.body;
    
    const [result] = await pool.execute(
      'INSERT INTO scheduled_expenses (user_id, category, amount, expense_date, description, added_to_expenses) VALUES (?, ?, ?, ?, ?, FALSE)',
      [req.user.userId, category, amount, expense_date, description]
    );

    const [expenses] = await pool.execute(
      'SELECT * FROM scheduled_expenses WHERE id = ?',
      [result.insertId]
    );
    
    res.json(expenses[0]);
  } catch (error) {
    console.error('Create scheduled expense error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/api/scheduled-expenses/:id', authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const { added_to_expenses } = req.body;
    
    await pool.execute(
      'UPDATE scheduled_expenses SET added_to_expenses = ? WHERE id = ? AND user_id = ?',
      [added_to_expenses, id, req.user.userId]
    );

    const [expenses] = await pool.execute(
      'SELECT * FROM scheduled_expenses WHERE id = ?',
      [id]
    );
    
    res.json(expenses[0]);
  } catch (error) {
    console.error('Update scheduled expense error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.delete('/api/scheduled-expenses/:id', authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    
    await pool.execute(
      'DELETE FROM scheduled_expenses WHERE id = ? AND user_id = ?',
      [id, req.user.userId]
    );
    
    res.json({ success: true });
  } catch (error) {
    console.error('Delete scheduled expense error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Initialize default categories and settings for new user
async function initializeUserDefaults(userId) {
  try {
    // Create user settings with zero values
    await pool.execute(
      'INSERT INTO user_settings (user_id, monthly_salary, rollover_amount, current_month, current_year) VALUES (?, 0, 0, ?, ?)',
      [userId, new Date().getMonth() + 1, new Date().getFullYear()]
    );

    // Initialize default categories
    const defaultCategories = [
      { category: "EMI", color: "#8B4513" },
      { category: "Loan", color: "#A0522D" },
      { category: "Groceries", color: "#CD853F" },
      { category: "Internet", color: "#DEB887" },
      { category: "Fuel", color: "#F5DEB3" },
      { category: "Miscellaneous", color: "#D2B48C" },
    ];

    const categoryPromises = defaultCategories.map(cat =>
      pool.execute(
        'INSERT INTO expense_categories (user_id, category, color) VALUES (?, ?, ?)',
        [userId, cat.category, cat.color]
      )
    );

    await Promise.all(categoryPromises);

    // Initialize monthly expenses with zero values for current month
    const currentMonth = new Date().getMonth() + 1;
    const currentYear = new Date().getFullYear();

    const expensePromises = defaultCategories.map(cat =>
      pool.execute(
        'INSERT INTO monthly_expenses (user_id, category, amount, month, year) VALUES (?, ?, 0, ?, ?)',
        [userId, cat.category, currentMonth, currentYear]
      )
    );

    await Promise.all(expensePromises);

  } catch (error) {
    console.error('Error initializing user defaults:', error);
    throw error;
  }
}

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Error handling middleware
app.use((error, req, res, next) => {
  console.error('Unhandled error:', error);
  res.status(500).json({ error: 'Internal server error' });
});

// Initialize database and start server
initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
    console.log(`Health check: http://localhost:${PORT}/health`);
  });
});

module.exports = app;