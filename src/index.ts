import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

// Load environment variables
dotenv.config();

const app = express();
const port = process.env.PORT || 8080;

// Middleware
app.use(cors());
app.use(express.json()); // Allows us to receive parsed JSON bodies

// Database Connection Pool
const pool = mysql.createPool({
  uri: process.env.DATABASE_URL as string,
  waitForConnections: true,
  connectionLimit: 10,
  maxIdle: 10,
  idleTimeout: 60000,
  queueLimit: 0
});

// ==========================================
// ROUTE 1: Database Health Check
// ==========================================
app.get('/api/health', async (req, res) => {
  try {
    const connection = await pool.getConnection();
    console.log('Successfully connected to the Aiven MySQL database!');
    connection.release();
    
    res.status(200).json({ 
      status: 'Online', 
      message: 'Backend is running and Database is connected.' 
    });
  } catch (error) {
    console.error('Database connection failed:', error);
    res.status(500).json({ 
      status: 'Error', 
      message: 'Failed to connect to the database.' 
    });
  }
});

// ==========================================
// ROUTE 2: Database Setup (Table Creation)
// ==========================================
app.get('/api/setup', async (req, res) => {
  try {
    const connection = await pool.getConnection();

    // 1. Create the Users Table
    await connection.query(`
      CREATE TABLE IF NOT EXISTS users (
          id INT AUTO_INCREMENT PRIMARY KEY,
          name VARCHAR(255) NOT NULL,
          email VARCHAR(255) UNIQUE NOT NULL,
          password_hash VARCHAR(255) NOT NULL,
          role ENUM('ADMIN', 'SUPER_ADMIN') DEFAULT 'ADMIN',
          is_active BOOLEAN DEFAULT TRUE,
          reset_token VARCHAR(255) NULL,
          reset_token_expiry DATETIME NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // 2. Create the Certificates Table
    await connection.query(`
      CREATE TABLE IF NOT EXISTS certificates (
          certificate_number VARCHAR(255) PRIMARY KEY,
          equipment_owner VARCHAR(255) NOT NULL,
          equipment VARCHAR(255) NOT NULL,
          serial_number VARCHAR(255) NOT NULL,
          location VARCHAR(255) NOT NULL,
          calibration_date DATE NOT NULL,
          due_date DATE NOT NULL,
          created_by INT NOT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (created_by) REFERENCES users(id)
      )
    `);

    connection.release();
    res.status(200).json({ 
      status: 'Success', 
      message: 'ICON Database tables created perfectly!' 
    });
  } catch (error) {
    console.error('Setup failed:', error);
    res.status(500).json({ 
      status: 'Error', 
      message: 'Failed to create tables. Check the terminal for details.' 
    });
  }
});

// ==========================================
// ROUTE 3: Admin Registration
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // 1. Basic Validation
    if (!name || !email || !password) {
       res.status(400).json({ message: 'All fields are required.' });
       return;
    }

    const connection = await pool.getConnection();

    // 2. Check if the user already exists
    const [existingUser]: any = await connection.query(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );

    if (existingUser.length > 0) {
      connection.release();
       res.status(400).json({ message: 'Email is already registered.' });
       return;
    }

    // 3. Hash the password securely
    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);

    // 4. Insert the new admin into the database
    await connection.query(
      'INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)',
      [name, email, passwordHash, 'ADMIN']
    );

    connection.release();

    res.status(201).json({ 
      status: 'Success', 
      message: 'Admin account created successfully!' 
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

// ==========================================
// ROUTE 4: Admin Login
// ==========================================
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Validation
    if (!email || !password) {
       res.status(400).json({ message: 'Email and password are required.' });
       return;
    }

    const connection = await pool.getConnection();

    // 2. Find the user in the database
    const [users]: any = await connection.query(
      'SELECT * FROM users WHERE email = ?',
      [email]
    );
    connection.release();

    if (users.length === 0) {
       res.status(401).json({ message: 'Invalid email or password.' });
       return;
    }

    const user = users[0];

    // 3. Verify the password hash
    const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    if (!isPasswordValid) {
       res.status(401).json({ message: 'Invalid email or password.' });
       return;
    }

    // 4. Generate the JWT Session Token
    const token = jwt.sign(
      { id: user.id, role: user.role },
      process.env.JWT_SECRET as string,
      { expiresIn: '24h' } // Token lasts for 1 day
    );

    // 5. Respond with user info and token
    res.status(200).json({
      status: 'Success',
      message: 'Login successful!',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

// ==========================================
// START THE SERVER
// ==========================================
app.listen(port, () => {
  console.log(`ICON Backend Engine running on http://localhost:${port}`);
});