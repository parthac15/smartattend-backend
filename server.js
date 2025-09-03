/*
 * =================================================================================
 * SmartAttend: Backend Server (server.js) - UPDATED
 * =================================================================================
 * Description: This Node.js/Express server handles all backend logic for the
 * Student Attendance System.
 *
 * FIX: This version includes a self-healing mechanism. If the user database is
 * empty, it will automatically create the default faculty and student accounts
 * with correctly hashed passwords, preventing "Invalid Credentials" errors.
 *
 * To Run This Server:
 * 1. Follow the setup instructions provided in the guide.
 * 2. If you are updating from the previous version, STOP the server, DELETE the
 * entire 'backend/data' folder, and then restart the server.
 * =================================================================================
 */

const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const csv = require('fast-csv');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = 3001;
const JWT_SECRET = 'a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890';

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());

// --- FILE PATHS & INITIALIZATION ---
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.csv');
const COURSES_FILE = path.join(DATA_DIR, 'courses.csv');
const ENROLLMENTS_FILE = path.join(DATA_DIR, 'enrollments.csv');
const ATTENDANCE_FILE = path.join(DATA_DIR, 'attendance_records.csv');

// On startup, ensure data directory and CSV files with headers exist
const initializeCsvFiles = () => {
    if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR);
    }

    const files = {
        [USERS_FILE]: 'id,fullName,email,password,role,createdAt\n',
        [COURSES_FILE]: 'id,courseName,courseCode,facultyId,createdAt\n',
        [ENROLLMENTS_FILE]: 'id,studentId,courseId\n',
        [ATTENDANCE_FILE]: 'id,studentId,courseId,markedAt,status\n',
    };

    for (const [file, header] of Object.entries(files)) {
        if (!fs.existsSync(file)) {
            fs.writeFileSync(file, header);
        }
    }
};

// --- CSV HELPER FUNCTIONS ---
const readCsv = (filePath) => {
    return new Promise((resolve, reject) => {
        const data = [];
        fs.createReadStream(filePath)
            .pipe(csv.parse({ headers: true }))
            .on('error', (error) => reject(error))
            .on('data', (row) => data.push(row))
            .on('end', () => resolve(data));
    });
};

const appendToCsv = (filePath, record) => {
    const ws = fs.createWriteStream(filePath, { flags: 'a' });
    return new Promise((resolve, reject) => {
        csv.write([record], { headers: false })
           .on('finish', resolve)
           .on('error', reject)
           .pipe(ws);
    });
};

// --- NEW: Function to create default users ---
const createDefaultUsers = async () => {
    console.log('No users found. Creating default accounts...');
    // Hash the password 'password123'
    const hashedPassword = await bcrypt.hash('password123', 10);

    const facultyUser = {
        id: 'f-1',
        fullName: 'Test Faculty',
        email: 'faculty@test.com',
        password: hashedPassword,
        role: 'FACULTY',
        createdAt: new Date().toISOString()
    };

    const studentUser = {
        id: 's-1',
        fullName: 'Test Student',
        email: 'student@test.com',
        password: hashedPassword,
        role: 'STUDENT',
        createdAt: new Date().toISOString()
    };
    
    await appendToCsv(USERS_FILE, Object.values(facultyUser));
    await appendToCsv(USERS_FILE, Object.values(studentUser));
    
    console.log('Default accounts created successfully.');
    // Return the created users so the login function can use them immediately
    return [facultyUser, studentUser];
};


// --- AUTHENTICATION MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (token == null) return res.sendStatus(401); // Unauthorized

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403); // Forbidden
        req.user = user;
        next();
    });
};

// --- IN-MEMORY STORAGE FOR ACTIVE SESSIONS ---
const activeSessions = {};

// =================================================================================
// --- API ENDPOINTS ---
// =================================================================================

// --- AUTHENTICATION ROUTES ---
app.post('/api/auth/register', async (req, res) => {
    try {
        const { fullName, email, password, role } = req.body;
        if (!fullName || !email || !password || !role) {
            return res.status(400).json({ message: 'All fields are required.' });
        }

        const users = await readCsv(USERS_FILE);
        if (users.some(user => user.email === email)) {
            return res.status(409).json({ message: 'Email already exists.' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = {
            id: uuidv4(),
            fullName,
            email,
            password: hashedPassword,
            role,
            createdAt: new Date().toISOString(),
        };

        await appendToCsv(USERS_FILE, Object.values(newUser));
        res.status(201).json({ message: 'User registered successfully.' });
    } catch (error) {
        res.status(500).json({ message: 'Server error during registration.', error });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        console.log(`[LOGIN ATTEMPT] for email: ${email}`);

        let users = await readCsv(USERS_FILE);

        // ** FIX LOGIC **
        // If no users exist, create the default ones and then continue.
        if (users.length === 0) {
            users = await createDefaultUsers();
        }

        const user = users.find(u => u.email === email);

        if (!user) {
            console.log(`[LOGIN FAILED] User not found: ${email}`);
            return res.status(404).json({ message: 'User not found.' });
        }
        
        console.log(`[LOGIN] User found: ${user.email}`);

        const isMatch = await bcrypt.compare(password, user.password);
        
        if (!isMatch) {
            console.log(`[LOGIN FAILED] Password mismatch for user: ${email}`);
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        
        console.log(`[LOGIN SUCCESS] User authenticated: ${email}`);

        const tokenPayload = { id: user.id, email: user.email, role: user.role, fullName: user.fullName };
        const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '1d' });

        res.json({ token, user: tokenPayload });
    } catch (error) {
        console.error('[LOGIN ERROR]', error);
        res.status(500).json({ message: 'Server error during login.', error });
    }
});


// --- COURSE MANAGEMENT ROUTES (FACULTY) ---
app.get('/api/courses', authenticateToken, async (req, res) => {
    if (req.user.role !== 'FACULTY') return res.sendStatus(403);
    
    try {
        const courses = await readCsv(COURSES_FILE);
        const facultyCourses = courses.filter(c => c.facultyId === req.user.id);
        res.json(facultyCourses);
    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch courses.' });
    }
});

app.post('/api/courses', authenticateToken, async (req, res) => {
    if (req.user.role !== 'FACULTY') return res.sendStatus(403);

    try {
        const { courseName, courseCode } = req.body;
        const newCourse = {
            id: uuidv4(),
            courseName,
            courseCode,
            facultyId: req.user.id,
            createdAt: new Date().toISOString(),
        };
        await appendToCsv(COURSES_FILE, Object.values(newCourse));
        res.status(201).json(newCourse);
    } catch (error) {
        res.status(500).json({ message: 'Failed to create course.' });
    }
});

// --- ENROLLMENT & COURSE DETAIL ROUTES ---
app.get('/api/users/students', authenticateToken, async (req, res) => {
     try {
        const users = await readCsv(USERS_FILE);
        const students = users.filter(u => u.role === 'STUDENT').map(s => ({ id: s.id, fullName: s.fullName, email: s.email }));
        res.json(students);
    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch students.' });
    }
});

app.get('/api/courses/:courseId', authenticateToken, async (req, res) => {
    try {
        const { courseId } = req.params;
        const courses = await readCsv(COURSES_FILE);
        const course = courses.find(c => c.id === courseId);

        if(!course || (req.user.role === 'FACULTY' && course.facultyId !== req.user.id)) {
            return res.status(404).json({ message: 'Course not found or access denied.' });
        }

        const enrollments = await readCsv(ENROLLMENTS_FILE);
        const attendance = await readCsv(ATTENDANCE_FILE);
        const users = await readCsv(USERS_FILE);

        const enrolledStudentIds = enrollments.filter(e => e.courseId === courseId).map(e => e.studentId);
        const enrolledStudents = users.filter(u => enrolledStudentIds.includes(u.id)).map(s => ({ id: s.id, fullName: s.fullName }));
        
        const attendanceRecords = attendance
            .filter(a => a.courseId === courseId)
            .map(record => {
                const student = users.find(u => u.id === record.studentId);
                return { ...record, studentName: student ? student.fullName : 'Unknown Student' };
            }).sort((a,b) => new Date(b.markedAt) - new Date(a.markedAt));

        res.json({ ...course, enrolledStudents, attendanceRecords });

    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch course details.'});
    }
});

app.post('/api/courses/:courseId/enroll', authenticateToken, async (req, res) => {
    if (req.user.role !== 'FACULTY') return res.sendStatus(403);
    
    try {
        const { courseId } = req.params;
        const { studentId } = req.body;

        const enrollments = await readCsv(ENROLLMENTS_FILE);
        const isEnrolled = enrollments.some(e => e.studentId === studentId && e.courseId === courseId);
        if (isEnrolled) {
            return res.status(409).json({ message: 'Student is already enrolled in this course.' });
        }
        
        const newEnrollment = { id: uuidv4(), studentId, courseId };
        await appendToCsv(ENROLLMENTS_FILE, Object.values(newEnrollment));
        
        const users = await readCsv(USERS_FILE);
        const student = users.find(u => u.id === studentId);

        res.status(201).json({ message: 'Student enrolled successfully.', student });
    } catch (error) {
        console.error('[ENROLLMENT ERROR]', error);
        res.status(500).json({ message: 'Failed to enroll student.' });
    }
});


// --- ATTENDANCE ROUTES ---
app.post('/api/attendance/start-session', authenticateToken, (req, res) => {
    if (req.user.role !== 'FACULTY') return res.sendStatus(403);
    
    const { courseId } = req.body;
    if (!courseId) return res.status(400).json({ message: 'Course ID is required.' });
    
    const token = Math.random().toString(36).substring(2, 10).toUpperCase();
    const expires = Date.now() + 30000; // Token is valid for 30 seconds
    
    activeSessions[courseId] = { token, expires };
    
    console.log(`[SESSION] Started for course ${courseId}. Token: ${token}`);
    res.json({ token });
});

app.post('/api/attendance/mark', authenticateToken, async (req, res) => {
    if (req.user.role !== 'STUDENT') return res.sendStatus(403);
    
    try {
        const { token, courseId } = req.body;
        const studentId = req.user.id;
        
        const session = activeSessions[courseId];
        
        if (!session) {
            return res.status(404).json({ message: 'No active attendance session for this course.' });
        }
        if (session.token !== token) {
            return res.status(400).json({ message: 'Invalid token.' });
        }
        if (Date.now() > session.expires) {
            return res.status(410).json({ message: 'Token has expired.' });
        }

        const attendance = await readCsv(ATTENDANCE_FILE);
        const fiveMinutesAgo = new Date(Date.now() - 5 * 60 * 1000);
        const alreadyMarked = attendance.some(record => 
            record.studentId === studentId &&
            record.courseId === courseId &&
            new Date(record.markedAt) > fiveMinutesAgo
        );

        if (alreadyMarked) {
             return res.status(409).json({ message: 'Attendance already marked for this session.' });
        }

        const newRecord = {
            id: uuidv4(),
            studentId,
            courseId,
            markedAt: new Date().toISOString(),
            status: 'PRESENT',
        };

        await appendToCsv(ATTENDANCE_FILE, Object.values(newRecord));
        
        res.status(201).json({ message: 'Attendance marked successfully!' });
    } catch (error) {
         res.status(500).json({ message: 'Failed to mark attendance.' });
    }
});

// --- STUDENT-SPECIFIC ROUTES (for Mobile App) ---
app.get('/api/student/courses', authenticateToken, async (req, res) => {
    if (req.user.role !== 'STUDENT') return res.sendStatus(403);
    try {
        const studentId = req.user.id;
        const enrollments = await readCsv(ENROLLMENTS_FILE);
        const allCourses = await readCsv(COURSES_FILE);
        const allAttendance = await readCsv(ATTENDANCE_FILE);
        
        const studentEnrollments = enrollments.filter(e => e.studentId === studentId);
        const courseIds = studentEnrollments.map(e => e.courseId);
        
        const courses = allCourses.filter(c => courseIds.includes(c.id));

        const coursesWithAttendance = courses.map(course => {
            const courseAttendance = allAttendance.filter(a => a.courseId === course.id);
            const studentAttendanceCount = courseAttendance.filter(a => a.studentId === studentId).length;
            
            const uniqueDays = [...new Set(courseAttendance.map(a => new Date(a.markedAt).toDateString()))].length;
            const totalClasses = uniqueDays > 0 ? uniqueDays : 0;
            
            const percentage = totalClasses > 0 ? (studentAttendanceCount / totalClasses) * 100 : 0;

            return {
                ...course,
                attendancePercentage: Math.round(percentage)
            };
        });

        res.json(coursesWithAttendance);
    } catch (error) {
        res.status(500).json({ message: 'Failed to fetch student courses.' });
    }
});

// =================================================================================
// --- START SERVER ---
// =================================================================================
app.listen(PORT, () => {
    initializeCsvFiles();
    console.log(`SmartAttend server running on http://localhost:${PORT}`);
});

