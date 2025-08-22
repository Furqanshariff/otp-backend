// server.js - Unified Backend Server (OTP + Assessment)
const express = require('express');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const XLSX = require('xlsx');
require('dotenv').config();

const app = express();
// Restrict CORS via env when provided and allow preflight
// Support multiple origins via comma-separated env list
const CORS_ORIGIN = process.env.CORS_ORIGIN || 'http://localhost:5173,http://localhost:5174';
const allowedOrigins = CORS_ORIGIN.split(',').map(o => o.trim()).filter(Boolean);
const isDevLocalOrigin = (origin) => /^(https?:\/\/)(localhost|127\.0\.0\.1):(\d+)$/.test(origin || '');
const corsOptions = {
  origin: (origin, callback) => {
    // allow server-to-server / curl and file:// etc.
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin) || isDevLocalOrigin(origin)) return callback(null, true);
    console.warn('[CORS] Blocked origin:', origin);
    return callback(new Error('Not allowed by CORS: ' + origin));
  },
  methods: ['GET', 'POST', 'OPTIONS', 'DELETE', 'PUT', 'PATCH', 'HEAD'],
  credentials: true,
  optionsSuccessStatus: 204,
};
app.use(cors(corsOptions));
// Express 5 no longer accepts '*' path patterns; handle OPTIONS generically
app.use((req, res, next) => {
  if (req.method === 'OPTIONS') {
    const origin = req.headers.origin || '';
    const isAllowed = allowedOrigins.includes(origin) || isDevLocalOrigin(origin);
    if (isAllowed) {
      res.header('Access-Control-Allow-Origin', origin);
      res.header('Vary', 'Origin');
      res.header('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS,PUT,PATCH,HEAD');
      res.header('Access-Control-Allow-Headers', 'Content-Type,Authorization,Accept');
      res.header('Access-Control-Allow-Credentials', 'true');
      return res.sendStatus(204);
    }
  }
  return next();
});

app.use(express.json());
// Graceful JSON parse errors → return JSON instead of HTML to avoid frontend parse failures
app.use((err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  return next(err);
});

// ============ TEST ENDPOINT ============
app.get('/test', (req, res) => {
  console.log('Test endpoint called');
  res.json({ message: 'Server is working!' });
});

// ============ ENV & CONFIG ============
const SMTP_USER = process.env.SMTP_USER;
const SMTP_PASS = process.env.SMTP_PASS;
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_ME_DEV_SECRET';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'softrixsystems@gmail.com';

// Basic validation for required envs in production
if (process.env.NODE_ENV === 'production') {
  if (!SMTP_USER || !SMTP_PASS) {
    console.warn('SMTP credentials are not set. Please configure SMTP_USER and SMTP_PASS');
  }
}

// Email transporter
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: SMTP_USER,
    pass: SMTP_PASS,
  }
});

// ============ UNIFIED JSON DATA STORE ============
const usersDbPath = path.join(__dirname, 'users.json');
const submissionsDbPath = path.join(__dirname, 'submissions.json');
const userDataDbPath = path.join(__dirname, 'userData.json');

// Initialize databases if they don't exist
if (!fs.existsSync(usersDbPath)) {
  fs.writeFileSync(usersDbPath, JSON.stringify([]));
}
if (!fs.existsSync(submissionsDbPath)) {
  fs.writeFileSync(submissionsDbPath, JSON.stringify([]));
}
if (!fs.existsSync(userDataDbPath)) {
  fs.writeFileSync(userDataDbPath, JSON.stringify({}));
}

function readUsers() {
  try {
    const raw = fs.readFileSync(usersDbPath, 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to read users DB', e);
    return [];
  }
}

function writeUsers(users) {
  try {
    fs.writeFileSync(usersDbPath, JSON.stringify(users, null, 2));
  } catch (e) {
    console.error('Failed to write users DB', e);
  }
}

function readSubmissions() {
  try {
    const raw = fs.readFileSync(submissionsDbPath, 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to read submissions DB', e);
    return [];
  }
}

function writeSubmissions(submissions) {
  try {
    fs.writeFileSync(submissionsDbPath, JSON.stringify(submissions, null, 2));
  } catch (e) {
    console.error('Failed to write submissions DB', e);
  }
}

function readUserData() {
  try {
    const raw = fs.readFileSync(userDataDbPath, 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to read user data DB', e);
    return {};
  }
}

function writeUserData(userData) {
  try {
    fs.writeFileSync(userDataDbPath, JSON.stringify(userData, null, 2));
  } catch (e) {
    console.error('Failed to write user data DB', e);
  }
}

// Store OTPs temporarily (in production, use Redis or database)
const otpStore = new Map();

// Generate random 6-digit OTP
function generateOTP() {
  return crypto.randomInt(100000, 999999).toString();
}

// ============ API ENDPOINT 1: SEND OTP EMAIL ============
app.post('/send-otp', async (req, res) => {
  try {
    const { email } = req.body;
    console.log(`📧 Sending OTP to: ${email}`);
    
    if (!email) {
      return res.status(400).json({ error: 'Email is required' });
    }

    // Generate 6-digit code
    const otp = generateOTP();
    
    // Store OTP with 5-minute expiration
    otpStore.set(email, {
      otp: otp,
      expires: Date.now() + 5 * 60 * 1000 // 5 minutes
    });

    // Email content
    const mailOptions = {
      from: SMTP_USER,
      to: email,
      subject: 'Your OTP Code - SoftrixSystems',
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
          <h2 style="color: #333;">🔐 Your OTP Code</h2>
          <p>Hello!</p>
          <p>Your one-time password (OTP) for SoftrixSystems is:</p>
          <div style="background: #f4f4f4; padding: 20px; text-align: center; margin: 20px 0;">
            <h1 style="color: #007bff; font-size: 32px; margin: 0; letter-spacing: 5px;">${otp}</h1>
          </div>
          <p><strong>This code will expire in 5 minutes.</strong></p>
          <p>If you didn't request this code, please ignore this email.</p>
          <hr style="margin: 30px 0;">
          <p style="color: #666; font-size: 12px;">SoftrixSystems - Assessment Platform</p>
        </div>
      `
    };

    // Send email
    await transporter.sendMail(mailOptions);
    console.log(`✅ OTP sent to ${email}`);
    
    res.json({ success: true, message: 'OTP sent successfully' });
  } catch (error) {
    console.error('❌ Error sending OTP:', error);
    res.status(500).json({ error: 'Failed to send OTP' });
  }
});

// ============ API ENDPOINT 2: VERIFY OTP & LOGIN ============
app.post('/verify-otp', async (req, res) => {
  try {
    const { email, otp } = req.body;
    console.log(`🔍 Verifying OTP for: ${email}`);
    
    if (!email || !otp) {
      return res.status(400).json({ error: 'Email and OTP are required' });
    }

    // Check if OTP exists and is valid
    const storedOTP = otpStore.get(email);
    if (!storedOTP) {
      return res.status(400).json({ error: 'OTP not found or expired' });
    }

    if (Date.now() > storedOTP.expires) {
      otpStore.delete(email);
      return res.status(400).json({ error: 'OTP has expired' });
    }

    if (storedOTP.otp !== otp) {
      return res.status(400).json({ error: 'Invalid OTP' });
    }

    // OTP is valid - remove it from store
    otpStore.delete(email);

    // Check if user exists, create if new
    const users = readUsers();
    let user = users.find(u => u.email === email);
    
    if (!user) {
      // Create new user
      user = {
        id: crypto.randomUUID(),
        email: email,
        name: email.split('@')[0], // Use email prefix as name
        role: email === ADMIN_EMAIL ? 'admin' : 'user',
        createdAt: new Date().toISOString(),
        lastLoginAt: new Date().toISOString()
      };
      users.push(user);
      writeUsers(users);
      console.log(`👤 New user created: ${email}`);
    } else {
      // Update last login
      user.lastLoginAt = new Date().toISOString();
      writeUsers(users);
      console.log(`👤 User logged in: ${email}`);
    }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role
      },
      token: token
    });
  } catch (error) {
    console.error('❌ Error verifying OTP:', error);
    res.status(500).json({ error: 'Failed to verify OTP' });
  }
});

// ============ API ENDPOINT 3: GET ALL USERS (ADMIN) ============
app.get('/users', (req, res) => {
  console.log('GET /users endpoint called');
  try {
    const users = readUsers();
    console.log('Users found:', users.length);
    res.json(users);
  } catch (error) {
    console.error('Error fetching users:', error);
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

// Alias for API-style route
app.get('/api/users', (req, res) => {
  try {
    const users = readUsers();
    res.json(users);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

// ============ API ENDPOINT 3B: CREATE USER (ADMIN) ============
app.post('/users', (req, res) => {
  try {
    const { name, email, role } = req.body || {};
    if (!name || !email) {
      return res.status(400).json({ error: 'Name and email are required' });
    }

    const users = readUsers();
    const existing = users.find(u => u.email?.toLowerCase() === String(email).toLowerCase());
    if (existing) {
      return res.status(409).json({ error: 'User with this email already exists' });
    }

    const newUser = {
      id: crypto.randomUUID(),
      email: String(email).toLowerCase(),
      name,
      role: role === 'admin' ? 'admin' : 'user',
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
      profile: {}
    };
    users.push(newUser);
    writeUsers(users);
    return res.status(201).json(newUser);
  } catch (error) {
    console.error('Error creating user:', error);
    return res.status(500).json({ error: 'Failed to create user' });
  }
});

// Alias for API-style route
app.post('/api/users', (req, res) => {
  try {
    const { name, email, role } = req.body || {};
    if (!name || !email) {
      return res.status(400).json({ error: 'Name and email are required' });
    }
    const users = readUsers();
    const existing = users.find(u => u.email?.toLowerCase() === String(email).toLowerCase());
    if (existing) return res.status(409).json({ error: 'User with this email already exists' });
    const newUser = {
      id: crypto.randomUUID(),
      email: String(email).toLowerCase(),
      name,
      role: role === 'admin' ? 'admin' : 'user',
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
      profile: {}
    };
    users.push(newUser);
    writeUsers(users);
    return res.status(201).json(newUser);
  } catch (error) {
    return res.status(500).json({ error: 'Failed to create user' });
  }
});

// ============ API ENDPOINT 4: DELETE USER (ADMIN) ============
app.delete('/users/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const users = readUsers();
    const filteredUsers = users.filter(user => user.id !== userId);
    writeUsers(filteredUsers);
    res.json({ success: true, message: 'User deleted successfully' });
  } catch (error) {
    console.error('Error deleting user:', error);
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

// Alias for API-style route
app.delete('/api/users/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const users = readUsers();
    const filteredUsers = users.filter(user => user.id !== userId);
    writeUsers(filteredUsers);
    res.json({ success: true, message: 'User deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

// ============ API ENDPOINT 5: GET CODING QUESTIONS ============
app.get('/api/coding-questions', (req, res) => {
  try {
    // Hardcoded coding questions
    const questions = [
      {
        _id: '1',
        question_text: "Write a function that reverses a string. Example: 'hello' should return 'olleh'"
      },
      {
        _id: '2',
        question_text: "Write a function to check if a number is prime. Return true if prime, false otherwise."
      },
      {
        _id: '3',
        question_text: "Write a function that finds the maximum number in an array without using Math.max()"
      },
      {
        _id: '4',
        question_text: "Write a function that removes duplicates from an array and returns the new array"
      },
      {
        _id: '5',
        question_text: "Write a function that counts the number of vowels in a string (a, e, i, o, u)"
      }
    ];
    res.json(questions);
  } catch (error) {
    console.error('Error fetching coding questions:', error);
    res.status(500).json({ error: 'Failed to fetch coding questions' });
  }
});

// ============ API ENDPOINT 6: SAVE SUBMISSION ============
app.post('/api/submissions', (req, res) => {
  try {
    const { student_id, answers } = req.body;
    
    const submission = {
      _id: crypto.randomUUID(),
      student_id: student_id,
      answers: answers,
      submitted_at: new Date().toISOString()
    };

    const submissions = readSubmissions();
    submissions.push(submission);
    writeSubmissions(submissions);

    console.log(`📝 Submission saved for: ${student_id}`);
    res.json({ success: true, message: 'Submission saved successfully' });
  } catch (error) {
    console.error('Error saving submission:', error);
    res.status(500).json({ error: 'Failed to save submission' });
  }
});

// ============ API ENDPOINT 7: GET ALL SUBMISSIONS (ADMIN) ============
app.get('/api/submissions', (req, res) => {
  try {
    const submissions = readSubmissions();
    const users = readUsers();
    
    // Enrich submissions with user data
    const enrichedSubmissions = submissions.map(submission => {
      const user = users.find(u => u.email === submission.student_id || u.id === submission.student_id);
      return {
        ...submission,
        student_name: user ? user.name : submission.student_id,
        student_email: user ? user.email : submission.student_id
      };
    });
    
    res.json(enrichedSubmissions);
  } catch (error) {
    console.error('Error fetching submissions:', error);
    res.status(500).json({ error: 'Failed to fetch submissions' });
  }
});

// ============ API ENDPOINT 8: EXPORT SUBMISSIONS TO EXCEL ============
app.get('/api/export-submissions', (req, res) => {
  try {
    const submissions = readSubmissions();
    const users = readUsers();
    
    // Prepare data for Excel
    const excelData = submissions.map(submission => {
      const user = users.find(u => u.email === submission.student_id || u.id === submission.student_id);
      const row = {
        'Student ID': submission.student_id,
        'Student Name': user ? user.name : 'Unknown',
        'Student Email': user ? user.email : submission.student_id,
        'Submitted At': new Date(submission.submitted_at).toLocaleString()
      };
      
      // Add answers as columns
      submission.answers.forEach((answer, index) => {
        row[`Answer ${index + 1}`] = answer;
      });
      
      return row;
    });

    // Create workbook and worksheet
    const workbook = XLSX.utils.book_new();
    const worksheet = XLSX.utils.json_to_sheet(excelData);
    XLSX.utils.book_append_sheet(workbook, worksheet, 'Submissions');

    // Generate buffer
    const buffer = XLSX.write(workbook, { type: 'buffer', bookType: 'xlsx' });

    // Set headers for file download
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', 'attachment; filename=submissions.xlsx');
    
    res.send(buffer);
  } catch (error) {
    console.error('Error exporting submissions:', error);
    res.status(500).json({ error: 'Failed to export submissions' });
  }
});

// ============ API ENDPOINT 9: USER DATA MANAGEMENT ============
app.get('/user-data/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const userData = readUserData();
    const data = userData[userId] || {
      testHistory: [],
      submissions: [],
      completedTests: [],
      scores: {}
    };
    res.json(data);
  } catch (error) {
    console.error('Error fetching user data:', error);
    res.status(500).json({ error: 'Failed to fetch user data' });
  }
});

app.post('/user-data/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const newData = req.body;
    const userData = readUserData();
    
    // Merge with existing data
    userData[userId] = {
      ...userData[userId],
      ...newData
    };
    
    writeUserData(userData);
    res.json({ success: true, message: 'User data updated successfully' });
  } catch (error) {
    console.error('Error updating user data:', error);
    res.status(500).json({ error: 'Failed to update user data' });
  }
});

// ============ API ENDPOINT 10: CONTACT FORM SUBMISSIONS ============
const contactsDbPath = path.join(__dirname, 'contacts.json');

// Initialize contacts database if it doesn't exist
if (!fs.existsSync(contactsDbPath)) {
  fs.writeFileSync(contactsDbPath, JSON.stringify([]));
}

function readContacts() {
  try {
    const raw = fs.readFileSync(contactsDbPath, 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to read contacts DB', e);
    return [];
  }
}

function writeContacts(contacts) {
  try {
    fs.writeFileSync(contactsDbPath, JSON.stringify(contacts, null, 2));
  } catch (e) {
    console.error('Failed to write contacts DB', e);
  }
}

app.post('/api/contacts', (req, res) => {
  try {
    const contactData = req.body;
    
    if (!contactData.name || !contactData.email) {
      return res.status(400).json({ error: 'Name and email are required' });
    }

    const contacts = readContacts();
    const newContact = {
      id: crypto.randomUUID(),
      ...contactData,
      submittedAt: new Date().toISOString()
    };
    
    contacts.push(newContact);
    writeContacts(contacts);
    
    console.log(`📝 Contact form submitted by: ${contactData.name} (${contactData.email})`);
    res.status(201).json({ success: true, message: 'Contact form submitted successfully' });
  } catch (error) {
    console.error('Error saving contact:', error);
    res.status(500).json({ error: 'Failed to save contact form' });
  }
});

app.get('/api/contacts', (req, res) => {
  try {
    const contacts = readContacts();
    res.json(contacts);
  } catch (error) {
    console.error('Error fetching contacts:', error);
    res.status(500).json({ error: 'Failed to fetch contacts' });
  }
});

app.get('/api/export-contacts', (req, res) => {
  try {
    const contacts = readContacts();
    
    // Prepare data for Excel
    const excelData = contacts.map(contact => ({
      'Name': contact.name,
      'Email': contact.email,
      'Company': contact.company,
      'Profession': contact.profession,
      'Experience': contact.experience,
      'Industry': contact.industry,
      'Primary Goal': contact.primaryGoal,
      'Target Audience': contact.targetAudience,
      'Content Types': contact.contentTypes,
      'Color Preference': contact.colorPreference,
      'Style Preference': contact.stylePreference,
      'Inspirations': contact.inspirations,
      'Budget': contact.budget,
      'Timeline': contact.timeline,
      'Required Features': contact.features,
      'Additional Info': contact.additionalInfo,
      'Submitted At': new Date(contact.submittedAt).toLocaleString()
    }));

    // Create workbook and worksheet
    const workbook = XLSX.utils.book_new();
    const worksheet = XLSX.utils.json_to_sheet(excelData);
    XLSX.utils.book_append_sheet(workbook, worksheet, 'Contact Submissions');

    // Generate buffer
    const buffer = XLSX.write(workbook, { type: 'buffer', bookType: 'xlsx' });

    // Set headers for file download
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', 'attachment; filename=contact_submissions.xlsx');
    
    res.send(buffer);
  } catch (error) {
    console.error('Error exporting contacts:', error);
    res.status(500).json({ error: 'Failed to export contacts' });
  }
});

// ============ HEALTH CHECK ENDPOINT ============
app.get('/health', (req, res) => {
  res.json({
    status: 'Server is running!',
    activeOTPs: otpStore.size,
    timestamp: new Date().toISOString()
  });
});

// ============ CATCH-ALL ROUTE FOR DEBUGGING ============
// Express 5 no longer supports '*' in route paths; use a no-path middleware
app.use((req, res) => {
  console.log(`404 - Route not found: ${req.method} ${req.originalUrl}`);
  res.status(404).json({ error: 'Route not found', path: req.originalUrl, method: req.method });
});

// ============ START SERVER ============
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`🚀 Unified Backend Server running on port ${PORT}`);
  console.log(`📧 SMTP User: ${SMTP_USER ? 'Configured' : 'Not configured'}`);
  console.log(`🔐 JWT Secret: ${JWT_SECRET ? 'Set' : 'Using default'}`);
  console.log(`👑 Admin Email: ${ADMIN_EMAIL}`);
  console.log(`🌐 CORS Origin: ${CORS_ORIGIN}`);
  console.log(`📊 Active OTPs: ${otpStore.size}`);
});