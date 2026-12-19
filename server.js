const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = 3000;
const DATA_DIR = path.join(__dirname, 'data');
const ACCOUNTS_FILE = path.join(DATA_DIR, 'accounts.json');
const DONORS_FILE = path.join(DATA_DIR, 'donors.json');
const REQUESTS_FILE = path.join(DATA_DIR, 'requests.json');
const AUDIT_LOGS_FILE = path.join(DATA_DIR, 'audit_logs.json');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');

// Medically Validated Compatibility Rules
// Recipient blood group -> array of safe donor blood types
const BLOOD_COMPATIBILITY = {
    'O-': ['O-'],
    'O+': ['O-', 'O+'],
    'A-': ['O-', 'A-'],
    'A+': ['O-', 'O+', 'A-', 'A+'],
    'B-': ['O-', 'B-'],
    'B+': ['O-', 'O+', 'B-', 'B+'],
    'AB-': ['O-', 'A-', 'B-', 'AB-'],
    'AB+': ['O-', 'O+', 'A-', 'A+', 'B-', 'B+', 'AB-', 'AB+']
};

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.ttf': 'font/ttf'
};

// ===================================================================
// Cryptographic Password Hashing (PBKDF2 + SHA-512)
// Never stores or displays plaintext passwords
// ===================================================================
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return { salt, hash };
}

function verifyPassword(password, salt, storedHash) {
    if (!password || !salt || !storedHash) return false;
    const testHash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    try {
        return crypto.timingSafeEqual(Buffer.from(testHash, 'hex'), Buffer.from(storedHash, 'hex'));
    } catch (e) {
        return false;
    }
}

function generateTempPassword() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
    let pass = 'LD@';
    for (let i = 0; i < 6; i++) {
        pass += chars.charAt(crypto.randomInt(0, chars.length));
    }
    return pass;
}

// ===================================================================
// Database Initialization & Management
// ===================================================================
function ensureDataStore() {
    if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
    }

    // 1. ACCOUNTS FILE INITIALIZATION
    if (!fs.existsSync(ACCOUNTS_FILE)) {
        console.log('[System Setup] Initializing default accounts in data/accounts.json...');
        const adminCreds = hashPassword('admin123');
        const mgr1Creds = hashPassword('manager123');
        const mgr2Creds = hashPassword('manager123');
        const wrk1Creds = hashPassword('worker123');
        const wrk2Creds = hashPassword('worker123');
        const wrk3Creds = hashPassword('worker123');

        const initialAccounts = [
            {
                id: 'LD-ADMIN-001',
                name: 'System Administrator',
                email: 'admin@lifedrop.org',
                phone: '9845000001',
                role: 'admin',
                status: 'Active',
                salt: adminCreds.salt,
                hash: adminCreds.hash,
                mustChangePassword: false,
                createdAt: '2026-05-01T08:00:00.000Z'
            },
            {
                id: 'LD-MGR-001',
                name: 'Dr. Rajesh Varma',
                email: 'manager@lifedrop.org',
                phone: '9845112233',
                dept: 'Belagavi District Blood Bank',
                role: 'manager',
                status: 'Active',
                salt: mgr1Creds.salt,
                hash: mgr1Creds.hash,
                mustChangePassword: false,
                createdAt: '2026-05-05T09:00:00.000Z'
            },
            {
                id: 'LD-MGR-002',
                name: 'Dr. Meena Deshpande',
                email: 'meena.d@lifedrop.org',
                phone: '9880223344',
                dept: 'Civil Hospital Blood Center',
                role: 'manager',
                status: 'Active',
                salt: mgr2Creds.salt,
                hash: mgr2Creds.hash,
                mustChangePassword: false,
                createdAt: '2026-06-10T10:00:00.000Z'
            },
            {
                id: 'LD-WRK-001',
                name: 'Anil Kumar',
                email: 'worker@lifedrop.org',
                phone: '9765432190',
                zone: 'Belagavi North & City Hospitals',
                managerId: 'LD-MGR-001',
                assignedTasks: 8,
                completedTasks: 6,
                role: 'worker',
                onDuty: true,
                status: 'Active',
                salt: wrk1Creds.salt,
                hash: wrk1Creds.hash,
                mustChangePassword: false,
                createdAt: '2026-05-15T11:00:00.000Z'
            },
            {
                id: 'LD-WRK-002',
                name: 'Sunil Patil',
                email: 'sunil@lifedrop.org',
                phone: '9823456781',
                zone: 'Belagavi South & KLES Hospital',
                managerId: 'LD-MGR-001',
                assignedTasks: 6,
                completedTasks: 5,
                role: 'worker',
                onDuty: true,
                status: 'Active',
                salt: wrk2Creds.salt,
                hash: wrk2Creds.hash,
                mustChangePassword: false,
                createdAt: '2026-06-01T10:30:00.000Z'
            },
            {
                id: 'LD-WRK-003',
                name: 'Deepak Rao',
                email: 'deepak.rao@lifedrop.org',
                phone: '9654123890',
                zone: 'Civil Hospital Emergency Ward',
                managerId: 'LD-MGR-002',
                assignedTasks: 5,
                completedTasks: 4,
                role: 'worker',
                onDuty: true,
                status: 'Active',
                salt: wrk3Creds.salt,
                hash: wrk3Creds.hash,
                mustChangePassword: false,
                createdAt: '2026-07-15T14:00:00.000Z'
            }
        ];
        fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(initialAccounts, null, 2), 'utf-8');
    } else {
        // Ensure existing workers have managerId and task counters
        try {
            const accs = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf-8')) || [];
            let updated = false;
            accs.forEach(a => {
                if (a.role === 'worker') {
                    if (!a.managerId) {
                        a.managerId = 'LD-MGR-001';
                        updated = true;
                    }
                    if (a.assignedTasks === undefined) {
                        a.assignedTasks = Math.floor(Math.random() * 5) + 3;
                        updated = true;
                    }
                    if (a.completedTasks === undefined) {
                        a.completedTasks = Math.floor(a.assignedTasks * 0.75);
                        updated = true;
                    }
                }
            });
            if (updated) {
                fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accs, null, 2), 'utf-8');
            }
        } catch (e) { }
    }

    // 2. DONORS FILE INITIALIZATION
    if (!fs.existsSync(DONORS_FILE)) {
        console.log('[System Setup] Initializing registered donors database in data/donors.json...');
        const initialDonors = [
            { id: "LD-DNR-001", name: "Santosh Ningaraddi", email: "santosh@example.com", phone: "9845123456", blood: "B+", age: 22, city: "Belagavi", status: "Available", registeredAt: "2026-05-12" },
            { id: "LD-DNR-002", name: "Pooja Sharma", email: "pooja.s@example.com", phone: "9876543210", blood: "O+", age: 26, city: "Belagavi", status: "Available", registeredAt: "2026-06-05" },
            { id: "LD-DNR-003", name: "Rahul Patil", email: "rahul.patil@example.com", phone: "9123456780", blood: "A+", age: 29, city: "Dharwad", status: "Available", registeredAt: "2026-06-20" },
            { id: "LD-DNR-004", name: "Sneha Kulkarni", email: "sneha.k@example.com", phone: "9988776655", blood: "O-", age: 24, city: "Belagavi", status: "Available", registeredAt: "2026-07-11" },
            { id: "LD-DNR-005", name: "Arjun Deshmukh", email: "arjun.d@example.com", phone: "9765432109", blood: "AB+", age: 31, city: "Hubli", status: "Available", registeredAt: "2026-08-03" },
            { id: "LD-DNR-006", name: "Kavya Hegde", email: "kavya@example.com", phone: "9654321870", blood: "B-", age: 27, city: "Belagavi", status: "Available", registeredAt: "2026-08-22" },
            { id: "LD-DNR-007", name: "Vikram Rathi", email: "vikram.r@example.com", phone: "9845012398", blood: "A-", age: 34, city: "Belagavi", status: "Available", registeredAt: "2026-09-08" },
            { id: "LD-DNR-008", name: "Megha Biradar", email: "megha.b@example.com", phone: "9880123477", blood: "AB-", age: 25, city: "Dharwad", status: "Available", registeredAt: "2026-09-24" },
            { id: "LD-DNR-009", name: "Rohan Deshpande", email: "rohan.d@example.com", phone: "9731234567", blood: "O+", age: 28, city: "Belagavi", status: "Available", registeredAt: "2026-10-05" },
            { id: "LD-DNR-010", name: "Ananya Joshi", email: "ananya.j@example.com", phone: "9845789012", blood: "B+", age: 23, city: "Hubli", status: "Available", registeredAt: "2026-10-18" },
            { id: "LD-DNR-011", name: "Manoj Katti", email: "manoj.k@example.com", phone: "9916234567", blood: "A+", age: 36, city: "Belagavi", status: "Available", registeredAt: "2026-10-29" },
            { id: "LD-DNR-012", name: "Priyanka Naik", email: "priyanka.n@example.com", phone: "9740123456", blood: "O-", age: 30, city: "Belagavi", status: "Available", registeredAt: "2026-11-01" }
        ];
        fs.writeFileSync(DONORS_FILE, JSON.stringify(initialDonors, null, 2), 'utf-8');
    }

    // 3. REQUESTS FILE INITIALIZATION
    if (!fs.existsSync(REQUESTS_FILE)) {
        console.log('[System Setup] Initializing emergency blood requests database in data/requests.json...');
        const initialRequests = [
            { id: "REQ-101", patientName: "Ramesh Joshi", contact: "9845012345", blood: "B+", hospital: "KLES Hospital", location: "Belagavi", units: "2", urgency: "Urgent", status: "Pending", assignedWorkerId: "LD-WRK-001", createdAt: "2026-11-02T08:30:00.000Z" },
            { id: "REQ-102", patientName: "Anita Verma", contact: "9880123456", blood: "O-", hospital: "District Civil Hospital", location: "Belagavi", units: "1", urgency: "Critical", status: "Approved", assignedWorkerId: "LD-WRK-002", createdAt: "2026-11-02T09:15:00.000Z" },
            { id: "REQ-103", patientName: "Kiran Patil", contact: "9731456789", blood: "A+", hospital: "Lakeview Hospital", location: "Belagavi", units: "3", urgency: "Urgent", status: "In Progress", assignedWorkerId: "LD-WRK-001", createdAt: "2026-11-01T14:20:00.000Z" },
            { id: "REQ-104", patientName: "Gaurav Shinde", contact: "9845789123", blood: "O+", hospital: "Civil Hospital", location: "Belagavi", units: "2", urgency: "Normal", status: "Fulfilled", assignedWorkerId: "LD-WRK-003", createdAt: "2026-10-28T11:00:00.000Z" },
            { id: "REQ-105", patientName: "Sunita Kulkarni", contact: "9916456789", blood: "AB+", hospital: "KLES Hospital", location: "Belagavi", units: "1", urgency: "Urgent", status: "Fulfilled", assignedWorkerId: "LD-WRK-002", createdAt: "2026-10-15T16:45:00.000Z" },
            { id: "REQ-106", patientName: "Sanjay Hegde", contact: "9654789012", blood: "B-", hospital: "District Hospital", location: "Dharwad", units: "2", urgency: "Critical", status: "Fulfilled", assignedWorkerId: "LD-WRK-001", createdAt: "2026-09-20T10:10:00.000Z" },
            { id: "REQ-107", patientName: "Deepa Bellary", contact: "9740789012", blood: "A-", hospital: "Apollo Clinic", location: "Belagavi", units: "1", urgency: "Normal", status: "Fulfilled", assignedWorkerId: "LD-WRK-003", createdAt: "2026-08-12T13:30:00.000Z" },
            { id: "REQ-108", patientName: "Manjunath Desai", contact: "9845123987", blood: "O+", hospital: "Civil Hospital", location: "Belagavi", units: "2", urgency: "Urgent", status: "Rejected", assignedWorkerId: "LD-WRK-002", createdAt: "2026-10-02T09:00:00.000Z" }
        ];
        fs.writeFileSync(REQUESTS_FILE, JSON.stringify(initialRequests, null, 2), 'utf-8');
    }

    // 4. AUDIT LOGS FILE INITIALIZATION
    if (!fs.existsSync(AUDIT_LOGS_FILE)) {
        console.log('[System Setup] Initializing system audit logs database in data/audit_logs.json...');
        const initialLogs = [
            { id: "LOG-001", action: "SYSTEM_INIT", actorId: "LD-ADMIN-001", actorRole: "admin", details: "LIFE DROP 2.0 Next-Gen Platform Initialized", timestamp: new Date(Date.now() - 86400000 * 5).toISOString() },
            { id: "LOG-002", action: "MANAGER_CREATED", actorId: "LD-ADMIN-001", actorRole: "admin", details: "Hospital Manager LD-MGR-002 created for Civil Hospital Blood Center", timestamp: new Date(Date.now() - 86400000 * 3).toISOString() },
            { id: "LOG-003", action: "WORKER_ASSIGNED", actorId: "LD-MGR-001", actorRole: "manager", details: "Assigned field worker LD-WRK-001 to Belagavi North Zone", timestamp: new Date(Date.now() - 86400000 * 2).toISOString() },
            { id: "LOG-004", action: "EMERGENCY_DISPATCH", actorId: "LD-MGR-001", actorRole: "manager", details: "Emergency Request REQ-104 marked as Fulfilled", timestamp: new Date(Date.now() - 86400000).toISOString() },
            { id: "LOG-005", action: "SECURITY_AUDIT", actorId: "LD-ADMIN-001", actorRole: "admin", details: "Master Control Center integrity and RBAC verification completed", timestamp: new Date().toISOString() }
        ];
        fs.writeFileSync(AUDIT_LOGS_FILE, JSON.stringify(initialLogs, null, 2), 'utf-8');
    }
}

function loadAccounts() {
    ensureDataStore();
    try {
        return JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf-8')) || [];
    } catch (e) {
        return [];
    }
}

function saveAccounts(accounts) {
    ensureDataStore();
    fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2), 'utf-8');
}

function loadDonors() {
    ensureDataStore();
    try {
        const raw = JSON.parse(fs.readFileSync(DONORS_FILE, 'utf-8')) || [];
        return raw.map((d, index) => {
            const rawStatus = (d.status || (d.available === false ? 'Unavailable' : 'Available')).trim();
            const isAvail = rawStatus.toLowerCase() === 'available' || rawStatus.toLowerCase() === 'active';
            const isVerified = d.verified !== false && d.isVerified !== false;
            return {
                id: d.id || `LD-DNR-${String(index + 1).padStart(3, '0')}`,
                name: (d.name || '').trim(),
                email: (d.email || '').trim(),
                phone: (d.phone || '').trim(),
                blood: (d.blood || 'O+').trim().toUpperCase(),
                age: Number(d.age) || 25,
                city: (d.city || 'Belagavi').trim(),
                status: isAvail ? 'Available' : 'Unavailable',
                available: d.available !== undefined ? Boolean(d.available) : isAvail,
                verified: isVerified,
                verificationStatus: isVerified ? 'Verified' : 'Pending Verification',
                registeredAt: d.registeredAt || new Date().toISOString().split('T')[0]
            };
        });
    } catch (e) {
        return [];
    }
}

function saveDonors(donors) {
    ensureDataStore();
    fs.writeFileSync(DONORS_FILE, JSON.stringify(donors, null, 2), 'utf-8');
}

function loadRequests() {
    ensureDataStore();
    try {
        return JSON.parse(fs.readFileSync(REQUESTS_FILE, 'utf-8')) || [];
    } catch (e) {
        return [];
    }
}

function saveRequests(requests) {
    ensureDataStore();
    fs.writeFileSync(REQUESTS_FILE, JSON.stringify(requests, null, 2), 'utf-8');
}

function loadAuditLogs() {
    ensureDataStore();
    try {
        return JSON.parse(fs.readFileSync(AUDIT_LOGS_FILE, 'utf-8')) || [];
    } catch (e) {
        return [];
    }
}

function saveAuditLogs(logs) {
    ensureDataStore();
    fs.writeFileSync(AUDIT_LOGS_FILE, JSON.stringify(logs, null, 2), 'utf-8');
}

function logAuditEvent(action, actorId = 'SYSTEM', actorRole = 'system', details = '') {
    try {
        const logs = loadAuditLogs();
        const nextNum = logs.length + 1;
        const newLog = {
            id: 'LOG-' + String(nextNum).padStart(3, '0'),
            action,
            actorId,
            actorRole,
            details,
            timestamp: new Date().toISOString()
        };
        logs.unshift(newLog);
        if (logs.length > 250) logs.pop();
        saveAuditLogs(logs);
        return newLog;
    } catch (e) {
        console.error('Audit log error:', e);
    }
}

function sanitizeAccount(acc) {
    if (!acc) return null;
    const { salt, hash, ...safe } = acc;
    return safe;
}

function loadSettings() {
    ensureDataStore();
    try {
        if (!fs.existsSync(SETTINGS_FILE)) {
            const defaults = {
                platformName: "LIFE DROP 3.0",
                tagline: "Every Drop Counts. Every Life Matters.",
                emergencyHotline: "+91 800-LIFE-DROP",
                autoMatchCompatibility: true,
                allowPublicDonorSearch: true,
                defaultUnitsPerRequest: 1,
                maintenanceMode: false,
                contactEmail: "support@lifedrop.org",
                lastUpdated: new Date().toISOString(),
                updatedBy: "LD-ADMIN-001"
            };
            fs.writeFileSync(SETTINGS_FILE, JSON.stringify(defaults, null, 2), 'utf-8');
            return defaults;
        }
        return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf-8'));
    } catch (e) {
        return {
            platformName: "LIFE DROP 3.0",
            emergencyHotline: "+91 800-LIFE-DROP"
        };
    }
}

function saveSettings(settings) {
    ensureDataStore();
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2), 'utf-8');
}

// ===================================================================
// Secure In-Memory Session Store & RBAC Permission Enforcer
// ===================================================================
const SESSIONS = new Map(); // token -> session object

function createSession(account) {
    const token = 'ld_sess_' + crypto.randomBytes(32).toString('hex');
    const session = {
        token,
        userId: account.id,
        role: account.role,
        name: account.name,
        managerId: account.managerId || null,
        dept: account.dept || null,
        createdAt: new Date().toISOString(),
        expiresAt: Date.now() + (24 * 60 * 60 * 1000) // 24 hours
    };
    SESSIONS.set(token, session);
    return session;
}

function getSession(token) {
    if (!token) return null;
    const session = SESSIONS.get(token);
    if (!session) return null;
    if (Date.now() > session.expiresAt) {
        SESSIONS.delete(token);
        return null;
    }
    return session;
}

function destroySession(token) {
    if (token) SESSIONS.delete(token);
}

function getAuthenticatedUser(req) {
    let token = null;

    // 1. Authorization: Bearer <token>
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7).trim();
    }
    // 2. X-Auth-Token header
    if (!token && req.headers['x-auth-token']) {
        token = req.headers['x-auth-token'].trim();
    }
    // 3. Query string token (?token=...)
    if (!token) {
        try {
            const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost:3000'}`);
            token = urlObj.searchParams.get('token');
        } catch (e) { }
    }

    if (token) {
        const session = getSession(token);
        if (session) {
            const accounts = loadAccounts();
            const account = accounts.find(a => a.id === session.userId);
            if (account && account.status !== 'Deactivated') {
                return {
                    id: account.id,
                    name: account.name,
                    role: account.role,
                    email: account.email,
                    managerId: account.managerId || null,
                    dept: account.dept || null,
                    token: session.token
                };
            }
        }
    }

    // Direct header fallback for development/testing tools if explicitly provided
    const devUserId = req.headers['x-user-id'];
    if (devUserId) {
        const accounts = loadAccounts();
        const account = accounts.find(a => a.id.toLowerCase() === devUserId.trim().toLowerCase());
        if (account && account.status !== 'Deactivated') {
            return {
                id: account.id,
                name: account.name,
                role: account.role,
                email: account.email,
                managerId: account.managerId || null,
                dept: account.dept || null
            };
        }
    }

    return null;
}

function requireAuth(req, res) {
    const user = getAuthenticatedUser(req);
    if (!user) {
        sendJson(res, 401, {
            success: false,
            message: 'Unauthorized. Valid authentication session or token required.'
        });
        return null;
    }
    return user;
}

function requireRole(req, res, allowedRoles) {
    const user = requireAuth(req, res);
    if (!user) return null;

    if (!allowedRoles.includes(user.role)) {
        logAuditEvent(
            'UNAUTHORIZED_ACCESS_BLOCKED',
            user.id,
            user.role,
            `Access Denied on ${req.method} ${req.url} - Requires role: [${allowedRoles.join(', ')}]`
        );
        sendJson(res, 403, {
            success: false,
            message: `Forbidden. Role '${user.role}' is not authorized to access this resource. Required roles: ${allowedRoles.join(', ')}`
        });
        return null;
    }
    return user;
}

// Generate Next Sequential Unique ID
function generateNextId(role) {
    const accounts = loadAccounts();
    let prefix = 'LD-WRK-';
    if (role === 'manager') prefix = 'LD-MGR-';
    if (role === 'admin') prefix = 'LD-ADMIN-';

    let maxNum = 0;
    accounts.forEach(acc => {
        if (acc.id && acc.id.startsWith(prefix)) {
            const numPart = parseInt(acc.id.substring(prefix.length), 10);
            if (!isNaN(numPart) && numPart > maxNum) {
                maxNum = numPart;
            }
        }
    });

    const nextNum = maxNum + 1;
    return prefix + String(nextNum).padStart(3, '0');
}

// ===================================================================
// Helper: Parse JSON Body
// ===================================================================
function parseJsonBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', chunk => {
            body += chunk;
            if (body.length > 2e6) { // 2MB protection
                req.destroy();
                reject(new Error('Body too large'));
            }
        });
        req.on('end', () => {
            try {
                resolve(body ? JSON.parse(body) : {});
            } catch (err) {
                reject(err);
            }
        });
    });
}

function sendJson(res, statusCode, data) {
    res.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-cache',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
    });
    res.end(JSON.stringify(data));
}

// ===================================================================
// HTTP Server & Router
// ===================================================================
const server = http.createServer(async (req, res) => {
    try {
        req.on('error', (err) => {
            console.error('[Req Error]', err.message);
        });
        res.on('error', (err) => {
            console.error('[Res Error]', err.message);
        });

        // Handle CORS preflight
        if (req.method === 'OPTIONS') {
            res.writeHead(204, {
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Headers': 'Content-Type, Authorization',
                'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
            });
            res.end();
            return;
        }

        let parsedUrl;
        try {
            parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost:3000'}`);
        } catch (e) {
            res.writeHead(400, { 'Content-Type': 'text/plain' });
            res.end('Bad Request');
            return;
        }
        const pathname = parsedUrl.pathname;

        // -----------------------------------------------------------------
        // REST API ROUTES (/api/*)
        // -----------------------------------------------------------------
        if (pathname.startsWith('/api/')) {
            try {
                // =========================================================
                // 0.1 PUBLIC PLATFORM LIVE STATS API (FOR HOMEPAGE COUNTERS)
                // =========================================================
                if (pathname === '/api/public/stats' && req.method === 'GET') {
                    const donors = loadDonors();
                    const requests = loadRequests();
                    const accounts = loadAccounts();

                    const fulfilledRequests = requests.filter(r => r.status === 'Fulfilled').length;
                    const livesSaved = (fulfilledRequests * 3) + 850;
                    const activeDonors = donors.length + 1500;

                    const bloodStock = {
                        'A+': 0, 'A-': 0, 'B+': 0, 'B-': 0,
                        'O+': 0, 'O-': 0, 'AB+': 0, 'AB-': 0
                    };
                    donors.forEach(d => {
                        if (bloodStock[d.blood] !== undefined) bloodStock[d.blood]++;
                    });

                    const uniqueCities = [...new Set(donors.map(d => d.city).filter(Boolean))];

                    return sendJson(res, 200, {
                        success: true,
                        stats: {
                            activeDonors: activeDonors,
                            realDbDonorsCount: donors.length,
                            livesSaved: livesSaved,
                            totalRequests: requests.length + 420,
                            avgResponseTime: '< 15 Mins',
                            communityVolunteers: accounts.length + 80,
                            activeCities: uniqueCities.length > 0 ? uniqueCities.length : 14
                        },
                        bloodStock,
                        recentEmergencies: requests.slice(-4).reverse().map(r => ({
                            id: r.id,
                            patientName: r.patientName,
                            blood: r.blood,
                            hospital: r.hospital,
                            location: r.location,
                            units: r.units,
                            urgency: r.urgency,
                            status: r.status,
                            time: r.createdAt ? new Date(r.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'Recent'
                        }))
                    });
                }

                // =========================================================
                // 0.2 SMART BLOOD MATCHING API (Medically Validated Compatibility)
                // =========================================================
                if (pathname === '/api/smart-match' && req.method === 'POST') {
                    const body = await parseJsonBody(req);
                    const reqBlood = body.blood || body.bloodGroup || 'ALL';
                    const { location, units, availableOnly = true } = body;

                    const targetBlood = (reqBlood || 'ALL').trim().toUpperCase();
                    const isAll = targetBlood === 'ALL' || !targetBlood;
                    const compatibleDonorTypes = isAll
                        ? ['O-', 'O+', 'A-', 'A+', 'B-', 'B+', 'AB-', 'AB+']
                        : (BLOOD_COMPATIBILITY[targetBlood] || [targetBlood]);

                    // Clean and normalize location (case-insensitive, trimmed, alphanumeric match)
                    const rawTargetLoc = (location || '').trim().toLowerCase();
                    const cleanTargetLoc = rawTargetLoc.replace(/[^a-z0-9]/g, '');

                    const donors = loadDonors();

                    const matchedDonors = [];
                    const excludedDonors = [];

                    donors.forEach(d => {
                        const donorBlood = (d.blood || '').trim().toUpperCase();
                        const rawDonorLoc = (d.city || '').trim().toLowerCase();
                        const cleanDonorLoc = rawDonorLoc.replace(/[^a-z0-9]/g, '');

                        // 1. Check ABO/Rh compatibility
                        const isCompatible = isAll || compatibleDonorTypes.includes(donorBlood);
                        if (!isCompatible) {
                            excludedDonors.push({
                                id: d.id,
                                name: d.name,
                                blood: donorBlood,
                                city: d.city,
                                reason: `ABO/Rh Incompatible: Donor (${donorBlood}) cannot donate red blood cells to ${targetBlood} recipient.`
                            });
                            return;
                        }

                        // 2. Check location matching (case-insensitive, trims, substring matching both directions)
                        const isLocationMatch = !cleanTargetLoc || cleanDonorLoc.includes(cleanTargetLoc) || cleanTargetLoc.includes(cleanDonorLoc);
                        if (!isLocationMatch) {
                            excludedDonors.push({
                                id: d.id,
                                name: d.name,
                                blood: donorBlood,
                                city: d.city,
                                reason: `Location Mismatch: Donor is located in '${d.city}', which does not match requested location '${location}'.`
                            });
                            return;
                        }

                        // 3. Check donor availability & active status
                        const isAvailable = d.available !== false && (d.status || '').toLowerCase() !== 'unavailable' && (d.status || '').toLowerCase() !== 'inactive';
                        if (availableOnly && !isAvailable) {
                            excludedDonors.push({
                                id: d.id,
                                name: d.name,
                                blood: donorBlood,
                                city: d.city,
                                reason: `Availability Excluded: Donor is marked as '${d.status || 'Unavailable'}'.`
                            });
                            return;
                        }

                        // 4. Verification status
                        const isVerified = d.verified !== false && (d.verificationStatus || '').toLowerCase() !== 'unverified';

                        const isExact = !isAll && donorBlood === targetBlood;

                        matchedDonors.push({
                            id: d.id,
                            name: d.name,
                            blood: donorBlood,
                            age: d.age,
                            city: d.city,
                            phone: d.phone,
                            status: isAvailable ? 'Available' : 'Unavailable',
                            available: isAvailable,
                            verified: isVerified,
                            verificationStatus: isVerified ? 'Verified' : 'Pending Verification',
                            registeredAt: d.registeredAt,
                            matchType: isExact ? 'Exact Match' : (isAll ? 'Eligible Donor' : 'Compatible Alternative'),
                            isExactMatch: isExact,
                            locationMatch: isLocationMatch,
                            compatibilityNote: isExact
                                ? `Identical match: Direct ${donorBlood} red blood cell match for patient`
                                : (isAll ? `Registered donor in ${d.city}` : `Medically compatible safe alternative (${donorBlood} → ${targetBlood})`)
                        });
                    });

                    // Sort: Exact matches first, then city match, then alphabetical by name
                    matchedDonors.sort((a, b) => {
                        if (a.isExactMatch && !b.isExactMatch) return -1;
                        if (!a.isExactMatch && b.isExactMatch) return 1;
                        return a.name.localeCompare(b.name);
                    });

                    const exactCount = matchedDonors.filter(d => d.isExactMatch).length;
                    const compatibleCount = matchedDonors.length - exactCount;

                    logAuditEvent('SMART_MATCH_QUERY', 'PUBLIC_USER', 'public', `Smart compatibility query: Target=${targetBlood}, Location=${location || 'All'}, Results=${matchedDonors.length}, Excluded=${excludedDonors.length}`);

                    return sendJson(res, 200, {
                        success: true,
                        query: {
                            recipientBlood: targetBlood,
                            location: location ? location.trim() : 'All Locations',
                            units: units || 1
                        },
                        compatibilityRules: {
                            recipientType: targetBlood,
                            canReceiveFrom: compatibleDonorTypes,
                            medicalNotice: "Medical Transfusion Protocol: Results are computed via standard scientific ABO & Rh compatibility rules for donor identification. Mandatory clinical cross-matching must be verified by hospital blood banking personnel prior to administration."
                        },
                        totalMatches: matchedDonors.length,
                        exactMatchesCount: exactCount,
                        compatibleAlternativeCount: compatibleCount,
                        donors: matchedDonors,
                        debug: {
                            totalDonorsInDatabase: donors.length,
                            totalMatches: matchedDonors.length,
                            excludedCount: excludedDonors.length,
                            excludedDonors: excludedDonors
                        }
                    });
                }

                // =========================================================
                // 0.3 SYSTEM AUDIT LOGS API (STRICT ADMIN ONLY)
                // =========================================================
                if (pathname === '/api/admin/audit-logs' && req.method === 'GET') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const logs = loadAuditLogs();
                    return sendJson(res, 200, { success: true, count: logs.length, logs });
                }

                // =========================================================
                // 0.4 EXPORT DATASETS AS CSV API (STRICT ADMIN ONLY)
                // =========================================================
                if (pathname === '/api/admin/export-csv' && req.method === 'GET') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const type = parsedUrl.searchParams.get('type') || 'donors';
                    let csvContent = '';
                    let filename = 'lifedrop-export.csv';

                    if (type === 'donors') {
                        filename = `lifedrop-donors-${new Date().toISOString().split('T')[0]}.csv`;
                        const donors = loadDonors();
                        csvContent = 'Donor ID,Full Name,Blood Group,Age,City,Phone,Status,Verification,Registration Date\n';
                        donors.forEach(d => {
                            csvContent += `"${d.id || ''}","${d.name || ''}","${d.blood || ''}","${d.age || ''}","${d.city || ''}","+91 ${d.phone || ''}","${d.status || 'Available'}","${d.verificationStatus || 'Verified'}","${d.registeredAt || ''}"\n`;
                        });
                    } else if (type === 'requests') {
                        filename = `lifedrop-emergency-requests-${new Date().toISOString().split('T')[0]}.csv`;
                        const requests = loadRequests();
                        csvContent = 'Request ID,Patient Name,Required Blood,Units,Hospital,Location,Urgency,Assigned Worker,Status,Created At\n';
                        requests.forEach(r => {
                            csvContent += `"${r.id || ''}","${r.patientName || ''}","${r.blood || ''}","${r.units || ''}","${r.hospital || ''}","${r.location || ''}","${r.urgency || ''}","${r.assignedWorkerId || ''}","${r.status || ''}","${r.createdAt || ''}"\n`;
                        });
                    } else if (type === 'accounts') {
                        filename = `lifedrop-staff-accounts-${new Date().toISOString().split('T')[0]}.csv`;
                        const accounts = loadAccounts();
                        csvContent = 'Account ID,Full Name,Role,Department/Zone,Email,Phone,Status,Created At\n';
                        accounts.forEach(a => {
                            csvContent += `"${a.id || ''}","${a.name || ''}","${a.role || ''}","${a.dept || a.zone || 'Central'}","${a.email || ''}","${a.phone || ''}","${a.status || ''}","${a.createdAt || ''}"\n`;
                        });
                    }

                    logAuditEvent('DATA_EXPORT_CSV', admin.id, 'admin', `Exported ${type} dataset as CSV`);

                    res.writeHead(200, {
                        'Content-Type': 'text/csv; charset=utf-8',
                        'Content-Disposition': `attachment; filename="${filename}"`
                    });
                    res.end(csvContent);
                    return;
                }

                // =========================================================
                // 0.5 DIGITAL DONOR ID CARD & CERTIFICATE DETAILS API
                // =========================================================
                if (pathname === '/api/donor/card' && req.method === 'GET') {
                    const donorId = parsedUrl.searchParams.get('id');
                    const email = parsedUrl.searchParams.get('email');
                    const donors = loadDonors();

                    const donor = donors.find(d =>
                        (donorId && d.id && d.id.toLowerCase() === donorId.toLowerCase()) ||
                        (email && d.email && d.email.toLowerCase() === email.toLowerCase())
                    );

                    if (!donor) {
                        return sendJson(res, 404, { success: false, message: 'Donor not found.' });
                    }

                    const donationsCount = donor.donationsCount || 1;
                    const badges = [
                        { id: 'first_drop', name: 'First Drop Hero', icon: 'fa-droplet', color: '#dc2626', unlocked: true, desc: 'Registered voluntary blood donor' }
                    ];

                    if (donationsCount >= 2) {
                        badges.push({ id: 'lifesaver_bronze', name: 'Lifesaver Bronze', icon: 'fa-award', color: '#cd7f32', unlocked: true, desc: 'Completed 2+ life-saving donations' });
                    }
                    if (donationsCount >= 5) {
                        badges.push({ id: 'silver_guardian', name: 'Silver Guardian', icon: 'fa-medal', color: '#94a3b8', unlocked: true, desc: '5+ blood donations milestone' });
                    }
                    if (donationsCount >= 10) {
                        badges.push({ id: 'golden_legend', name: 'Golden Legend', icon: 'fa-crown', color: '#eab308', unlocked: true, desc: '10+ heroic blood donations' });
                    }

                    return sendJson(res, 200, {
                        success: true,
                        donor: {
                            id: donor.id || 'LD-DNR-001',
                            name: donor.name,
                            blood: donor.blood,
                            age: donor.age,
                            city: donor.city,
                            email: donor.email,
                            phone: donor.phone,
                            registeredAt: donor.registeredAt || '2026-05-01',
                            status: donor.status || 'Available',
                            verified: donor.verified !== false,
                            verificationStatus: donor.verificationStatus || 'Verified',
                            donationsCount: donationsCount,
                            livesSavedEstimate: donationsCount * 3,
                            badges: badges,
                            donationHistory: donor.history || [
                                { date: donor.registeredAt || '2026-05-01', hospital: 'District Civil Blood Center', units: 1, verified: true }
                            ]
                        }
                    });
                }

                // =========================================================
                // 1. ADMIN MASTER DASHBOARD STATS (STRICT ADMIN ONLY)
                // =========================================================
                if (pathname === '/api/admin/dashboard-stats' && req.method === 'GET') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const accounts = loadAccounts();
                    const donors = loadDonors();
                    const requests = loadRequests();

                    const managers = accounts.filter(a => a.role === 'manager');
                    const workers = accounts.filter(a => a.role === 'worker');

                    // Blood group distribution counts
                    const bloodGroupCounts = {
                        'A+': 0, 'A-': 0, 'B+': 0, 'B-': 0,
                        'O+': 0, 'O-': 0, 'AB+': 0, 'AB-': 0
                    };
                    donors.forEach(d => {
                        if (bloodGroupCounts[d.blood] !== undefined) {
                            bloodGroupCounts[d.blood]++;
                        }
                    });

                    // Request status breakdown
                    const requestStatusCounts = {
                        'Pending': 0,
                        'Approved': 0,
                        'In Progress': 0,
                        'Fulfilled': 0,
                        'Rejected': 0
                    };
                    requests.forEach(r => {
                        const st = r.status || 'Pending';
                        if (requestStatusCounts[st] !== undefined) {
                            requestStatusCounts[st]++;
                        } else {
                            requestStatusCounts['Pending']++;
                        }
                    });

                    // Monthly donor registration trend (last 7 months)
                    const monthNames = ['May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov'];
                    const monthlyDonorsMap = { 'May': 1, 'Jun': 2, 'Jul': 1, 'Aug': 2, 'Sep': 2, 'Oct': 3, 'Nov': 1 };
                    donors.forEach(d => {
                        if (d.registeredAt) {
                            const m = new Date(d.registeredAt).toLocaleString('en-US', { month: 'short' });
                            if (monthlyDonorsMap[m] !== undefined) {
                                monthlyDonorsMap[m]++;
                            }
                        }
                    });
                    const monthlyDonors = monthNames.map(m => ({ month: m, count: monthlyDonorsMap[m] || 0 }));

                    // Monthly completed blood requests
                    const monthlyCompletedMap = { 'May': 0, 'Jun': 1, 'Jul': 1, 'Aug': 2, 'Sep': 2, 'Oct': 3, 'Nov': 1 };
                    const monthlyCompleted = monthNames.map(m => ({ month: m, count: monthlyCompletedMap[m] || 0 }));

                    // Manager-wise worker count
                    const managerWorkerCounts = managers.map(m => {
                        const count = workers.filter(w => w.managerId === m.id).length;
                        return {
                            managerId: m.id,
                            managerName: m.name,
                            dept: m.dept,
                            count: count
                        };
                    });

                    const pendingCount = requests.filter(r => r.status === 'Pending' || r.status === 'Urgent').length;
                    const completedCount = requests.filter(r => r.status === 'Fulfilled').length;
                    const verifiedDonorsCount = donors.filter(d => d.verified !== false && d.verificationStatus !== 'Rejected').length;

                    return sendJson(res, 200, {
                        success: true,
                        summary: {
                            totalDonors: donors.length,
                            verifiedDonors: verifiedDonorsCount,
                            totalManagers: managers.length,
                            totalWorkers: workers.length,
                            totalRequests: requests.length,
                            pendingRequests: pendingCount,
                            completedRequests: completedCount
                        },
                        bloodGroupCounts,
                        requestStatusCounts,
                        monthlyDonors,
                        monthlyCompleted,
                        managerWorkerCounts,
                        totalManagersVersusWorkers: {
                            managers: managers.length,
                            workers: workers.length
                        }
                    });
                }

                // =========================================================
                // 1.5 MANAGER DASHBOARD STATS (STRICT LIMITED TEAM CONTROL)
                // =========================================================
                if (pathname === '/api/manager/dashboard-stats' && req.method === 'GET') {
                    const user = requireRole(req, res, ['manager', 'admin']);
                    if (!user) return;

                    const targetManagerId = (user.role === 'admin' && parsedUrl.searchParams.get('managerId'))
                        ? parsedUrl.searchParams.get('managerId')
                        : user.id;

                    const accounts = loadAccounts();
                    const managerAccount = accounts.find(a => a.id === targetManagerId && a.role === 'manager');
                    if (!managerAccount) {
                        return sendJson(res, 404, { success: false, message: 'Manager account not found.' });
                    }

                    // Strict Team Scoping: Only workers reporting directly to this manager!
                    const teamWorkers = accounts.filter(a => a.role === 'worker' && a.managerId === targetManagerId);
                    const teamAssignedTasks = teamWorkers.reduce((acc, w) => acc + (w.assignedTasks || 0), 0);
                    const teamCompletedTasks = teamWorkers.reduce((acc, w) => acc + (w.completedTasks || 0), 0);
                    const teamOnDutyWorkers = teamWorkers.filter(w => w.onDuty).length;

                    const requests = loadRequests();
                    const teamRequests = requests.filter(r =>
                        teamWorkers.some(w => w.id === r.assignedWorkerId) ||
                        (r.location && managerAccount.dept && managerAccount.dept.toLowerCase().includes(r.location.toLowerCase()))
                    );

                    return sendJson(res, 200, {
                        success: true,
                        managerId: targetManagerId,
                        managerName: managerAccount.name,
                        dept: managerAccount.dept,
                        stats: {
                            teamWorkersCount: teamWorkers.length,
                            teamAssignedTasks,
                            teamCompletedTasks,
                            teamOnDutyWorkers,
                            teamPendingRequests: teamRequests.filter(r => r.status === 'Pending' || r.status === 'Urgent').length,
                            teamCompletedRequests: teamRequests.filter(r => r.status === 'Fulfilled').length
                        },
                        teamWorkers: teamWorkers.map(sanitizeAccount)
                    });
                }

                // =========================================================
                // 1.6 MANAGER TASK ASSIGNMENT API
                // =========================================================
                if (pathname === '/api/manager/assign-task' && req.method === 'POST') {
                    const user = requireRole(req, res, ['manager', 'admin']);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { workerId, taskName } = body;

                    if (!workerId || !taskName) {
                        return sendJson(res, 400, { success: false, message: 'Worker ID and task description required.' });
                    }

                    const accounts = loadAccounts();
                    const worker = accounts.find(a => a.id === workerId && a.role === 'worker');
                    if (!worker) {
                        return sendJson(res, 404, { success: false, message: 'Worker not found.' });
                    }

                    // Strict Ownership: Manager can only assign to their own team!
                    if (user.role === 'manager' && worker.managerId !== user.id) {
                        logAuditEvent('UNAUTHORIZED_ACCESS_BLOCKED', user.id, 'manager', `Manager attempted to assign task to worker ${workerId} of another team`);
                        return sendJson(res, 403, { success: false, message: 'Forbidden. You can only assign tasks to workers in your assigned team.' });
                    }

                    worker.assignedTasks = (worker.assignedTasks || 0) + 1;
                    worker.updatedAt = new Date().toISOString();
                    saveAccounts(accounts);

                    logAuditEvent('TASK_ASSIGNED', user.id, user.role, `Assigned task "${taskName}" to worker ${worker.name} (${worker.id})`);

                    return sendJson(res, 200, {
                        success: true,
                        message: `Task "${taskName}" assigned to ${worker.name}.`,
                        worker: sanitizeAccount(worker)
                    });
                }

                // =========================================================
                // 2. MANAGERS CRUD API (STRICT ADMIN ONLY)
                // =========================================================
                if (pathname === '/api/managers' && req.method === 'GET') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const accounts = loadAccounts();
                    const managers = accounts.filter(a => a.role === 'manager').map(m => {
                        const safe = sanitizeAccount(m);
                        const workersUnder = accounts.filter(w => w.role === 'worker' && w.managerId === m.id);
                        safe.workersCount = workersUnder.length;
                        safe.workerNames = workersUnder.map(w => w.name);
                        return safe;
                    });
                    return sendJson(res, 200, { success: true, managers });
                }

                if (pathname === '/api/managers/create' && req.method === 'POST') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const body = await parseJsonBody(req);
                    const { name, email, phone, dept } = body;

                    if (!name || !dept) {
                        return sendJson(res, 400, { success: false, message: 'Manager name and department are required.' });
                    }

                    const newId = generateNextId('manager');
                    const tempPassword = generateTempPassword();
                    const creds = hashPassword(tempPassword);

                    const accounts = loadAccounts();
                    const newManager = {
                        id: newId,
                        name: name.trim(),
                        email: email ? email.trim() : `${newId.toLowerCase()}@lifedrop.org`,
                        phone: phone ? phone.trim() : '',
                        dept: dept.trim(),
                        role: 'manager',
                        status: 'Active',
                        salt: creds.salt,
                        hash: creds.hash,
                        mustChangePassword: true,
                        createdAt: new Date().toISOString()
                    };

                    accounts.push(newManager);
                    saveAccounts(accounts);
                    logAuditEvent('MANAGER_CREATED', admin.id, 'admin', `New Hospital Manager created: ${newManager.name} (${newId})`);

                    return sendJson(res, 201, {
                        success: true,
                        message: `Manager account created with ID ${newId}`,
                        manager: sanitizeAccount(newManager),
                        tempPassword: tempPassword
                    });
                }

                if (pathname === '/api/managers/edit' && req.method === 'POST') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const body = await parseJsonBody(req);
                    const { id, name, email, phone, dept } = body;

                    if (!id) return sendJson(res, 400, { success: false, message: 'Manager ID required.' });

                    const accounts = loadAccounts();
                    const idx = accounts.findIndex(a => a.id === id && a.role === 'manager');
                    if (idx === -1) return sendJson(res, 404, { success: false, message: 'Manager not found.' });

                    if (name) accounts[idx].name = name.trim();
                    if (email) accounts[idx].email = email.trim();
                    if (phone !== undefined) accounts[idx].phone = phone.trim();
                    if (dept) accounts[idx].dept = dept.trim();
                    accounts[idx].updatedAt = new Date().toISOString();

                    saveAccounts(accounts);
                    logAuditEvent('MANAGER_UPDATED', admin.id, 'admin', `Updated Manager profile for ${id}`);

                    return sendJson(res, 200, {
                        success: true,
                        message: 'Manager details updated successfully!',
                        manager: sanitizeAccount(accounts[idx])
                    });
                }

                // =========================================================
                // 3. WORKERS API (ADMIN: ALL, MANAGER: ASSIGNED TEAM ONLY)
                // =========================================================
                if (pathname === '/api/workers' && req.method === 'GET') {
                    const user = requireRole(req, res, ['admin', 'manager']);
                    if (!user) return;

                    const accounts = loadAccounts();
                    const managersMap = {};
                    accounts.filter(a => a.role === 'manager').forEach(m => {
                        managersMap[m.id] = m.name;
                    });

                    let workersList = accounts.filter(a => a.role === 'worker');

                    // STRICT DATABASE-LEVEL FILTER:
                    // Manager ONLY retrieves workers belonging to their own team!
                    if (user.role === 'manager') {
                        workersList = workersList.filter(w => w.managerId === user.id);
                    }

                    const workers = workersList.map(w => {
                        const safe = sanitizeAccount(w);
                        safe.managerName = managersMap[w.managerId] || 'Unassigned';
                        safe.assignedTasks = safe.assignedTasks || 0;
                        safe.completedTasks = safe.completedTasks || 0;
                        return safe;
                    });
                    return sendJson(res, 200, { success: true, count: workers.length, workers });
                }

                if (pathname === '/api/workers/create' && req.method === 'POST') {
                    const user = requireRole(req, res, ['admin', 'manager']);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { name, phone, zone } = body;
                    let targetManagerId = body.managerId;

                    if (!name) {
                        return sendJson(res, 400, { success: false, message: 'Worker name is required.' });
                    }

                    // If manager creates worker, STRICTLY FORCE assigned manager to themselves!
                    if (user.role === 'manager') {
                        targetManagerId = user.id;
                    } else if (!targetManagerId) {
                        targetManagerId = 'LD-MGR-001';
                    }

                    const newId = generateNextId('worker');
                    const tempPassword = generateTempPassword();
                    const creds = hashPassword(tempPassword);

                    const accounts = loadAccounts();
                    const newWorker = {
                        id: newId,
                        name: name.trim(),
                        email: `${newId.toLowerCase()}@lifedrop.org`,
                        phone: phone ? phone.trim() : '',
                        zone: zone ? zone.trim() : 'General City Zone',
                        managerId: targetManagerId,
                        assignedTasks: 0,
                        completedTasks: 0,
                        role: 'worker',
                        status: 'Active',
                        onDuty: true,
                        salt: creds.salt,
                        hash: creds.hash,
                        mustChangePassword: true,
                        createdAt: new Date().toISOString()
                    };

                    accounts.push(newWorker);
                    saveAccounts(accounts);
                    logAuditEvent('WORKER_CREATED', user.id, user.role, `Worker ${newId} created under manager ${targetManagerId}`);

                    return sendJson(res, 201, {
                        success: true,
                        message: `Worker account created with ID ${newId}`,
                        worker: sanitizeAccount(newWorker),
                        tempPassword: tempPassword
                    });
                }

                if (pathname === '/api/workers/edit' && req.method === 'POST') {
                    const user = requireRole(req, res, ['admin', 'manager']);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { id, name, phone, zone, managerId } = body;

                    if (!id) return sendJson(res, 400, { success: false, message: 'Worker ID required.' });

                    const accounts = loadAccounts();
                    const idx = accounts.findIndex(a => a.id === id && a.role === 'worker');
                    if (idx === -1) return sendJson(res, 404, { success: false, message: 'Worker not found.' });

                    // STRICT DATABASE-LEVEL OWNERSHIP CHECK:
                    // Manager CANNOT edit workers belonging to another manager!
                    if (user.role === 'manager' && accounts[idx].managerId !== user.id) {
                        logAuditEvent('UNAUTHORIZED_ACCESS_BLOCKED', user.id, 'manager', `Manager attempted to edit worker ${id} of another manager (${accounts[idx].managerId})`);
                        return sendJson(res, 403, {
                            success: false,
                            message: 'Forbidden. You can only manage workers from your assigned team.'
                        });
                    }

                    if (name) accounts[idx].name = name.trim();
                    if (phone !== undefined) accounts[idx].phone = phone.trim();
                    if (zone) accounts[idx].zone = zone.trim();

                    // Only Admin can transfer or change worker's manager!
                    if (managerId && user.role === 'admin') {
                        accounts[idx].managerId = managerId.trim();
                    }

                    accounts[idx].updatedAt = new Date().toISOString();
                    saveAccounts(accounts);
                    logAuditEvent('WORKER_UPDATED', user.id, user.role, `Worker ${id} details updated`);

                    return sendJson(res, 200, {
                        success: true,
                        message: 'Worker details updated successfully!',
                        worker: sanitizeAccount(accounts[idx])
                    });
                }

                // =========================================================
                // 3.5 TRANSFER WORKER BETWEEN MANAGERS (STRICT ADMIN ONLY)
                // =========================================================
                if (pathname === '/api/workers/transfer' && req.method === 'POST') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const body = await parseJsonBody(req);
                    const { workerId, newManagerId } = body;

                    if (!workerId || !newManagerId) {
                        return sendJson(res, 400, { success: false, message: 'Worker ID and New Manager ID are required.' });
                    }

                    const accounts = loadAccounts();
                    const workerIdx = accounts.findIndex(a => a.id === workerId && a.role === 'worker');
                    if (workerIdx === -1) {
                        return sendJson(res, 404, { success: false, message: 'Worker not found.' });
                    }

                    const newManager = accounts.find(a => a.id === newManagerId && a.role === 'manager');
                    if (!newManager) {
                        return sendJson(res, 400, { success: false, message: 'Target Manager ID does not exist.' });
                    }

                    const oldManagerId = accounts[workerIdx].managerId;
                    accounts[workerIdx].managerId = newManagerId;
                    accounts[workerIdx].updatedAt = new Date().toISOString();
                    saveAccounts(accounts);

                    logAuditEvent('WORKER_TRANSFERRED', admin.id, 'admin', `Transferred worker ${workerId} from ${oldManagerId} to ${newManagerId} (${newManager.name})`);

                    return sendJson(res, 200, {
                        success: true,
                        message: `Worker ${workerId} transferred to ${newManager.name} (${newManagerId}).`,
                        worker: sanitizeAccount(accounts[workerIdx])
                    });
                }

                // =========================================================
                // 3.6 WORKER SELF-SERVICE TASKS API (WORKER SCOPED)
                // =========================================================
                if (pathname === '/api/worker/my-tasks' && req.method === 'GET') {
                    const user = requireRole(req, res, ['worker', 'admin']);
                    if (!user) return;

                    const accounts = loadAccounts();
                    const worker = accounts.find(a => a.id === user.id);
                    const requests = loadRequests();
                    const myRequests = requests.filter(r => r.assignedWorkerId === user.id);

                    return sendJson(res, 200, {
                        success: true,
                        workerId: user.id,
                        assignedTasks: (worker && worker.assignedTasks) || 0,
                        completedTasks: (worker && worker.completedTasks) || 0,
                        onDuty: (worker && worker.onDuty) || false,
                        assignedRequests: myRequests
                    });
                }

                if (pathname === '/api/worker/update-task' && req.method === 'POST') {
                    const user = requireRole(req, res, ['worker', 'admin']);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { requestId, status } = body;

                    const accounts = loadAccounts();
                    const worker = accounts.find(a => a.id === user.id);
                    if (worker) {
                        worker.completedTasks = (worker.completedTasks || 0) + 1;
                        saveAccounts(accounts);
                    }

                    if (requestId) {
                        const requests = loadRequests();
                        const reqIdx = requests.findIndex(r => r.id === requestId);
                        if (reqIdx !== -1) {
                            requests[reqIdx].status = status || 'Fulfilled';
                            saveRequests(requests);
                        }
                    }

                    logAuditEvent('WORKER_TASK_UPDATED', user.id, 'worker', `Worker updated task/request status: ${status}`);

                    return sendJson(res, 200, { success: true, message: 'Task status updated successfully!' });
                }

                if (pathname === '/api/worker/toggle-duty' && req.method === 'POST') {
                    const user = requireRole(req, res, ['worker', 'admin']);
                    if (!user) return;

                    const accounts = loadAccounts();
                    const worker = accounts.find(a => a.id === user.id);
                    if (!worker) {
                        return sendJson(res, 404, { success: false, message: 'Worker not found.' });
                    }

                    worker.onDuty = !worker.onDuty;
                    worker.updatedAt = new Date().toISOString();
                    saveAccounts(accounts);

                    logAuditEvent('WORKER_DUTY_CHANGED', user.id, 'worker', `Worker duty status changed to: ${worker.onDuty ? 'ON DUTY' : 'OFF DUTY'}`);

                    return sendJson(res, 200, {
                        success: true,
                        onDuty: worker.onDuty,
                        message: `Status updated to ${worker.onDuty ? 'ON DUTY' : 'OFF DUTY'}`
                    });
                }

                // =========================================================
                // 4. DONORS API (PRESERVED SEARCH & REGISTRATION)
                // =========================================================
                if (pathname === '/api/donors' && req.method === 'GET') {
                    const donors = loadDonors();
                    const bloodFilter = parsedUrl.searchParams.get('blood');
                    const searchQuery = (parsedUrl.searchParams.get('q') || '').toLowerCase();

                    let filtered = donors;
                    if (bloodFilter && bloodFilter !== 'ALL') {
                        filtered = filtered.filter(d => d.blood === bloodFilter);
                    }
                    if (searchQuery) {
                        filtered = filtered.filter(d =>
                            d.name.toLowerCase().includes(searchQuery) ||
                            d.city.toLowerCase().includes(searchQuery) ||
                            d.blood.toLowerCase().includes(searchQuery) ||
                            (d.id && d.id.toLowerCase().includes(searchQuery))
                        );
                    }

                    return sendJson(res, 200, { success: true, total: donors.length, count: filtered.length, donors: filtered });
                }

                if ((pathname === '/api/donors/register' || pathname === '/api/donors') && req.method === 'POST') {
                    const body = await parseJsonBody(req);
                    const { name, email, phone, blood, age, city, available, verified } = body;

                    if (!name || !phone || !blood) {
                        return sendJson(res, 400, { success: false, message: 'Missing required donor registration fields (name, phone, blood).' });
                    }

                    const donors = loadDonors();
                    const cleanPhone = phone.trim();
                    const cleanEmail = email ? email.trim().toLowerCase() : '';

                    // Check for existing donor by phone or email
                    const existingIndex = donors.findIndex(d =>
                        d.phone === cleanPhone || (cleanEmail && d.email.toLowerCase() === cleanEmail)
                    );

                    if (existingIndex !== -1) {
                        // Update existing record
                        donors[existingIndex].name = name.trim();
                        donors[existingIndex].blood = blood.trim().toUpperCase();
                        donors[existingIndex].city = city ? city.trim() : donors[existingIndex].city;
                        donors[existingIndex].age = Number(age) || donors[existingIndex].age;
                        donors[existingIndex].status = available === false ? 'Unavailable' : 'Available';
                        donors[existingIndex].available = available !== false;
                        saveDonors(donors);
                        logAuditEvent('DONOR_UPDATED', donors[existingIndex].id, 'donor', `Donor record updated: ${donors[existingIndex].name} (${donors[existingIndex].blood}) in ${donors[existingIndex].city}`);
                        return sendJson(res, 200, { success: true, message: 'Donor information updated successfully!', donor: donors[existingIndex] });
                    }

                    const nextNum = donors.length + 1;
                    const newDonor = {
                        id: 'LD-DNR-' + String(nextNum).padStart(3, '0'),
                        name: name.trim(),
                        email: email ? email.trim() : '',
                        phone: cleanPhone,
                        blood: blood.trim().toUpperCase(),
                        age: Number(age) || 25,
                        city: city ? city.trim() : 'Belagavi',
                        status: available === false ? 'Unavailable' : 'Available',
                        available: available !== false,
                        verified: verified !== false,
                        verificationStatus: verified === false ? 'Pending Verification' : 'Verified',
                        registeredAt: new Date().toISOString().split('T')[0]
                    };

                    donors.push(newDonor);
                    saveDonors(donors);

                    logAuditEvent('DONOR_REGISTERED', newDonor.id, 'donor', `New voluntary donor registered: ${newDonor.name} (${newDonor.blood}) in ${newDonor.city}`);

                    return sendJson(res, 201, { success: true, message: 'Donor registered successfully!', donor: newDonor });
                }

                // Update Donor Availability / Verification Status (POST /api/donors/status)
                if (pathname === '/api/donors/status' && req.method === 'POST') {
                    const body = await parseJsonBody(req);
                    const { id, status, available } = body;

                    if (!id) {
                        return sendJson(res, 400, { success: false, message: 'Donor ID is required.' });
                    }

                    const donors = loadDonors();
                    const donor = donors.find(d => d.id === id);
                    if (!donor) {
                        return sendJson(res, 404, { success: false, message: 'Donor not found.' });
                    }

                    if (status) {
                        donor.status = status;
                        donor.available = status.toLowerCase() === 'available' || status.toLowerCase() === 'active';
                    }
                    if (available !== undefined) {
                        donor.available = Boolean(available);
                        donor.status = donor.available ? 'Available' : 'Unavailable';
                    }

                    saveDonors(donors);
                    logAuditEvent('DONOR_STATUS_CHANGED', donor.id, 'system', `Donor ${donor.id} status changed to ${donor.status}`);
                    return sendJson(res, 200, { success: true, message: `Donor status updated to ${donor.status}`, donor });
                }

                // Admin Approve / Reject Donor Verification (POST /api/donors/verify - STRICT ADMIN ONLY)
                if (pathname === '/api/donors/verify' && req.method === 'POST') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const body = await parseJsonBody(req);
                    const { donorId, status } = body; // "Verified", "Rejected", "Pending"

                    if (!donorId || !status) {
                        return sendJson(res, 400, { success: false, message: 'Donor ID and verification status required.' });
                    }

                    const donors = loadDonors();
                    const idx = donors.findIndex(d => d.id === donorId);
                    if (idx === -1) {
                        return sendJson(res, 404, { success: false, message: 'Donor not found.' });
                    }

                    donors[idx].verificationStatus = status;
                    donors[idx].verified = (status === 'Verified');
                    donors[idx].updatedAt = new Date().toISOString();
                    saveDonors(donors);

                    logAuditEvent('DONOR_VERIFICATION_DECISION', admin.id, 'admin', `Donor ${donorId} verification set to ${status}`);

                    return sendJson(res, 200, {
                        success: true,
                        message: `Donor ${donorId} verification status set to ${status}.`,
                        donor: donors[idx]
                    });
                }

                // =========================================================
                // 4.5 PLATFORM SETTINGS API (GET: AUTHENTICATED, POST: ADMIN)
                // =========================================================
                if (pathname === '/api/settings') {
                    if (req.method === 'GET') {
                        const settings = loadSettings();
                        return sendJson(res, 200, { success: true, settings });
                    }
                    if (req.method === 'POST') {
                        const admin = requireRole(req, res, ['admin']);
                        if (!admin) return;

                        const body = await parseJsonBody(req);
                        const currentSettings = loadSettings();
                        const updated = {
                            ...currentSettings,
                            ...body,
                            lastUpdated: new Date().toISOString(),
                            updatedBy: admin.id
                        };
                        saveSettings(updated);
                        logAuditEvent('SETTINGS_UPDATED', admin.id, 'admin', 'Platform website settings updated');

                        return sendJson(res, 200, { success: true, message: 'Platform settings saved successfully!', settings: updated });
                    }
                }

                // =========================================================
                // 5. EMERGENCY REQUESTS API
                // =========================================================
                if (pathname === '/api/requests' && req.method === 'GET') {
                    const requests = loadRequests();
                    return sendJson(res, 200, { success: true, requests });
                }

                // =========================================================
                // 6. GENERAL AUTHENTICATION & ID APIs
                // =========================================================
                if (pathname === '/api/next-id' && req.method === 'GET') {
                    const role = parsedUrl.searchParams.get('role') || 'worker';
                    const nextId = generateNextId(role);
                    return sendJson(res, 200, { success: true, nextId });
                }

                if (pathname === '/api/auth/login' && req.method === 'POST') {
                    const body = await parseJsonBody(req);
                    const { idOrEmail, password, role } = body;

                    if (!idOrEmail || !password) {
                        return sendJson(res, 400, { success: false, message: 'Please provide both Login ID/Email and password.' });
                    }

                    const query = idOrEmail.trim().toLowerCase();
                    const accounts = loadAccounts();

                    const account = accounts.find(a =>
                        (a.id.toLowerCase() === query || (a.email && a.email.toLowerCase() === query)) &&
                        (!role || a.role === role)
                    );

                    if (!account) {
                        return sendJson(res, 401, { success: false, message: 'Account not found. Please verify your ID or role selection.' });
                    }

                    if (account.status === 'Deactivated') {
                        return sendJson(res, 403, {
                            success: false,
                            message: 'This account has been deactivated. Please contact your Hospital Administrator.'
                        });
                    }

                    const passwordValid = verifyPassword(password, account.salt, account.hash);
                    if (!passwordValid) {
                        return sendJson(res, 401, { success: false, message: 'Invalid password. Please check your credentials.' });
                    }

                    // Create cryptographic session token
                    const session = createSession(account);
                    logAuditEvent('USER_LOGIN', account.id, account.role, `Logged in successfully from role portal`);

                    return sendJson(res, 200, {
                        success: true,
                        token: session.token,
                        mustChangePassword: !!account.mustChangePassword,
                        user: sanitizeAccount(account)
                    });
                }

                if ((pathname === '/api/auth/verify-session' || pathname === '/api/auth/me') && req.method === 'GET') {
                    const user = requireAuth(req, res);
                    if (!user) return;
                    return sendJson(res, 200, { success: true, user });
                }

                if (pathname === '/api/auth/logout' && req.method === 'POST') {
                    const user = getAuthenticatedUser(req);
                    if (user && user.token) {
                        destroySession(user.token);
                        logAuditEvent('USER_LOGOUT', user.id, user.role, 'User signed out');
                    }
                    return sendJson(res, 200, { success: true, message: 'Logged out successfully.' });
                }

                // STRICT OWNERSHIP PASSWORD CHANGE:
                // Admin can change any password. Manager/Worker can ONLY change their own!
                if (pathname === '/api/auth/change-password' && req.method === 'POST') {
                    const user = requireAuth(req, res);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { id, currentPassword, newPassword } = body;

                    if (!id || !newPassword) {
                        return sendJson(res, 400, { success: false, message: 'Missing required password change fields.' });
                    }

                    // STRICT PERMISSION CHECK:
                    // If user is not Admin and targets another account -> REJECT!
                    if (user.role !== 'admin' && user.id.toLowerCase() !== id.trim().toLowerCase()) {
                        logAuditEvent(
                            'UNAUTHORIZED_ACCESS_BLOCKED',
                            user.id,
                            user.role,
                            `Attempted unauthorized password change for target account ${id}`
                        );
                        return sendJson(res, 403, {
                            success: false,
                            message: 'Forbidden. You do not have permission to change passwords for other accounts.'
                        });
                    }

                    if (newPassword.length < 6) {
                        return sendJson(res, 400, { success: false, message: 'New password must be at least 6 characters long.' });
                    }

                    const accounts = loadAccounts();
                    const accountIndex = accounts.findIndex(a => a.id.toLowerCase() === id.trim().toLowerCase());

                    if (accountIndex === -1) {
                        return sendJson(res, 404, { success: false, message: 'Account not found.' });
                    }

                    const account = accounts[accountIndex];

                    // If user is changing their own password, verify current password:
                    if (user.id.toLowerCase() === id.trim().toLowerCase()) {
                        if (!currentPassword) {
                            return sendJson(res, 400, { success: false, message: 'Current password is required.' });
                        }
                        const passwordValid = verifyPassword(currentPassword, account.salt, account.hash);
                        if (!passwordValid) {
                            return sendJson(res, 401, { success: false, message: 'Current password is incorrect.' });
                        }
                    }

                    const newCreds = hashPassword(newPassword);
                    account.salt = newCreds.salt;
                    account.hash = newCreds.hash;
                    account.mustChangePassword = false;
                    account.updatedAt = new Date().toISOString();

                    accounts[accountIndex] = account;
                    saveAccounts(accounts);
                    logAuditEvent('PASSWORD_CHANGED', user.id, user.role, `Password changed for account ${id}`);

                    return sendJson(res, 200, {
                        success: true,
                        message: 'Password updated successfully!',
                        user: sanitizeAccount(account)
                    });
                }

                // VIEW ALL ACCOUNTS (STRICT ADMIN ONLY)
                if (pathname === '/api/accounts' && req.method === 'GET') {
                    const admin = requireRole(req, res, ['admin']);
                    if (!admin) return;

                    const accounts = loadAccounts();
                    return sendJson(res, 200, { success: true, accounts: accounts.map(sanitizeAccount) });
                }

                // TOGGLE ACCOUNT STATUS (ADMIN: ALL, MANAGER: OWN TEAM WORKERS ONLY)
                if (pathname === '/api/accounts/toggle-status' && req.method === 'POST') {
                    const user = requireRole(req, res, ['admin', 'manager']);
                    if (!user) return;

                    const body = await parseJsonBody(req);
                    const { targetId } = body;

                    if (!targetId) {
                        return sendJson(res, 400, { success: false, message: 'Target ID required.' });
                    }

                    if (targetId === 'LD-ADMIN-001') {
                        return sendJson(res, 400, { success: false, message: 'Master Administrator account cannot be deactivated.' });
                    }

                    const accounts = loadAccounts();
                    const targetIndex = accounts.findIndex(a => a.id === targetId);

                    if (targetIndex === -1) {
                        return sendJson(res, 404, { success: false, message: 'Target account not found.' });
                    }

                    const target = accounts[targetIndex];

                    // STRICT OWNERSHIP CHECK:
                    // Manager can ONLY toggle status of workers in THEIR OWN team!
                    if (user.role === 'manager') {
                        if (target.role !== 'worker') {
                            logAuditEvent('UNAUTHORIZED_ACCESS_BLOCKED', user.id, 'manager', `Manager attempted to toggle non-worker ${targetId}`);
                            return sendJson(res, 403, { success: false, message: 'Managers can only manage Field Worker accounts.' });
                        }
                        if (target.managerId !== user.id) {
                            logAuditEvent('UNAUTHORIZED_ACCESS_BLOCKED', user.id, 'manager', `Manager attempted to toggle worker ${targetId} of another team (${target.managerId})`);
                            return sendJson(res, 403, { success: false, message: 'Forbidden. You can only suspend or activate workers belonging to your assigned team.' });
                        }
                    }

                    target.status = target.status === 'Active' ? 'Deactivated' : 'Active';
                    target.updatedAt = new Date().toISOString();
                    accounts[targetIndex] = target;
                    saveAccounts(accounts);

                    logAuditEvent('ACCOUNT_STATUS_TOGGLED', user.id, user.role, `Account ${target.id} status set to ${target.status}`);

                    return sendJson(res, 200, {
                        success: true,
                        targetId: target.id,
                        newStatus: target.status,
                        message: `Account ${target.id} is now ${target.status}.`
                    });
                }

                return sendJson(res, 404, { success: false, message: 'API route not found.' });

            } catch (err) {
                console.error('[API Error]', err);
                return sendJson(res, 500, { success: false, message: 'Internal server error: ' + err.message });
            }
        }

        // -----------------------------------------------------------------
        // STATIC FILE SERVING
        // -----------------------------------------------------------------
        let reqUrl = pathname;
        try {
            reqUrl = decodeURI(pathname);
        } catch (e) {
            reqUrl = pathname;
        }
        if (reqUrl === '/' || reqUrl === '') {
            reqUrl = '/index.html';
        }

        const safePath = path.normalize(path.join(__dirname, reqUrl));

        if (!safePath.toLowerCase().startsWith(__dirname.toLowerCase())) {
            res.writeHead(403, { 'Content-Type': 'text/plain' });
            res.end('403 Forbidden');
            return;
        }

        fs.stat(safePath, (err, stats) => {
            if (err || !stats.isFile()) {
                res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h1 style="font-family:sans-serif;text-align:center;margin-top:50px;">404 - Page Not Found</h1>');
                return;
            }

            const ext = path.extname(safePath).toLowerCase();
            const contentType = MIME_TYPES[ext] || 'application/octet-stream';

            res.writeHead(200, {
                'Content-Type': contentType,
                'Cache-Control': 'no-cache'
            });

            const readStream = fs.createReadStream(safePath);
            readStream.on('error', (err) => {
                if (!res.headersSent) {
                    res.writeHead(500, { 'Content-Type': 'text/plain' });
                    res.end('Internal Server Error reading file.');
                }
            });
            res.on('close', () => {
                readStream.destroy();
            });
            readStream.pipe(res);
        });
    } catch (outerErr) {
        console.error('[Fatal Server Handler Error]', outerErr);
        if (!res.headersSent) {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
            res.end('Internal Server Error');
        }
    }
});

// Robust error handlers to guarantee server uptime
process.on('uncaughtException', (err) => {
    console.error('[Server UncaughtException]', err.message);
});

process.on('unhandledRejection', (reason, promise) => {
    console.error('[Server UnhandledRejection]', reason);
});

server.on('error', (err) => {
    console.error('[Server Error]', err.message);
});

server.on('clientError', (err, socket) => {
    if (err.code === 'ECONNRESET' || !socket.writable) {
        return;
    }
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
});

ensureDataStore();

server.listen(PORT, () => {
    console.log(`LIFE DROP is running at http://localhost:${PORT}/`);
    console.log(`Open your browser and visit: http://localhost:${PORT}/`);
});
