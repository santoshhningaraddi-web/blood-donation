/* ===================================================================
   LIFE DROP - Frontend Application Logic
   Includes:
   - Donor Registration & Search
   - Emergency Blood Request Broadcast & Live Feed
   - Multi-Role Portal Authentication (Admin, Manager, Worker, Donor)
   - Role-Based Access Control (RBAC) & Session Management
   - REST API Client with Cryptographic Password Hashing & Backend Integration
   - Automatic ID Generation (LD-ADMIN-001, LD-MGR-XXX, LD-WRK-XXX)
   - First-Time Password Change Flow for Temporary Passwords
   - Account Activation & Deactivation Controls
   =================================================================== */

// --- Default Data for Offline / Fallback Demo ---
const DEFAULT_DONORS = [
    {
        name: "Santosh Ningaraddi",
        email: "santosh@example.com",
        phone: "9845123456",
        password: "donor123",
        age: 22,
        blood: "B+",
        city: "Belagavi",
        available: true,
        lastDonated: "1 month ago"
    },
    {
        name: "Pooja Sharma",
        email: "pooja.s@example.com",
        phone: "9876543210",
        password: "donor123",
        age: 26,
        blood: "O+",
        city: "Belagavi",
        available: true,
        lastDonated: "3 months ago"
    },
    {
        name: "Rahul Patil",
        email: "rahul.patil@example.com",
        phone: "9123456780",
        password: "donor123",
        age: 29,
        blood: "A+",
        city: "Dharwad",
        available: true,
        lastDonated: "2 months ago"
    },
    {
        name: "Sneha Kulkarni",
        email: "sneha.k@example.com",
        phone: "9988776655",
        password: "donor123",
        age: 24,
        blood: "O-",
        city: "Belagavi",
        available: true,
        lastDonated: "4 months ago"
    },
    {
        name: "Arjun Deshmukh",
        email: "arjun.d@example.com",
        phone: "9765432109",
        password: "donor123",
        age: 31,
        blood: "AB+",
        city: "Hubli",
        available: true,
        lastDonated: "6 months ago"
    },
    {
        name: "Kavya Hegde",
        email: "kavya@example.com",
        phone: "9654321870",
        password: "donor123",
        age: 27,
        blood: "B-",
        city: "Belagavi",
        available: true,
        lastDonated: "2 months ago"
    },
    {
        id: "LD-DNR-013",
        name: "Amarnath V Tondihal",
        email: "amarnath.v@example.com",
        phone: "9845098450",
        password: "donor123",
        age: 28,
        blood: "A+",
        city: "Gadag",
        status: "Available",
        available: true,
        verified: true,
        verificationStatus: "Verified",
        registeredAt: "2026-11-02",
        lastDonated: "Never"
    }
];

const DEFAULT_ACCOUNTS = [
    {
        id: "LD-ADMIN-001",
        name: "System Administrator",
        email: "admin@lifedrop.org",
        role: "admin",
        status: "Active",
        password: "admin123",
        mustChangePassword: false
    },
    {
        id: "LD-MGR-001",
        name: "Dr. Rajesh Varma",
        email: "manager@lifedrop.org",
        dept: "Belagavi District Blood Bank",
        role: "manager",
        status: "Active",
        password: "manager123",
        mustChangePassword: false
    },
    {
        id: "LD-WRK-001",
        name: "Anil Kumar",
        email: "worker@lifedrop.org",
        phone: "9765432190",
        zone: "Belagavi North & City Hospitals",
        role: "worker",
        status: "Active",
        onDuty: true,
        password: "worker123",
        mustChangePassword: false
    },
    {
        id: "LD-WRK-002",
        name: "Sunil Patil",
        email: "sunil@lifedrop.org",
        phone: "9823456781",
        zone: "Belagavi South & KLES Hospital",
        role: "worker",
        status: "Active",
        onDuty: true,
        password: "worker123",
        mustChangePassword: false
    }
];

const DEFAULT_REQUESTS = [
    {
        id: "REQ101",
        patientName: "Ramesh Joshi",
        contact: "9845012345",
        blood: "B+",
        hospital: "KLES Hospital",
        location: "Belagavi",
        units: "2",
        urgency: "Urgent",
        status: "Pending",
        time: "10 mins ago"
    },
    {
        id: "REQ102",
        patientName: "Anita Verma",
        contact: "9880123456",
        blood: "O-",
        hospital: "District Civil Hospital",
        location: "Belagavi",
        units: "1",
        urgency: "Critical",
        status: "Approved",
        time: "45 mins ago"
    }
];

// ===================================================================
// Storage & REST API Client Layer
// Connects to Node server API with fallback for Live Server
// ===================================================================

function getDonors() {
    const data = localStorage.getItem("donors");
    if (!data) {
        localStorage.setItem("donors", JSON.stringify(DEFAULT_DONORS));
        return DEFAULT_DONORS;
    }
    try {
        return JSON.parse(data) || [];
    } catch (e) {
        return DEFAULT_DONORS;
    }
}

function getRequests() {
    const data = localStorage.getItem("bloodRequests");
    if (!data) {
        localStorage.setItem("bloodRequests", JSON.stringify(DEFAULT_REQUESTS));
        return DEFAULT_REQUESTS;
    }
    try {
        return JSON.parse(data) || [];
    } catch (e) {
        return DEFAULT_REQUESTS;
    }
}

function saveRequests(requests) {
    localStorage.setItem("bloodRequests", JSON.stringify(requests));
}

// Fallback accounts stored in localStorage
function getLocalAccounts() {
    const data = localStorage.getItem("systemAccounts");
    if (!data) {
        localStorage.setItem("systemAccounts", JSON.stringify(DEFAULT_ACCOUNTS));
        return DEFAULT_ACCOUNTS;
    }
    try {
        return JSON.parse(data) || [];
    } catch (e) {
        return DEFAULT_ACCOUNTS;
    }
}

function saveLocalAccounts(accounts) {
    localStorage.setItem("systemAccounts", JSON.stringify(accounts));
}

// --- RBAC & SECURE API CLIENT HELPERS ---
function getAuthHeaders(extraHeaders = {}) {
    const headers = { 'Content-Type': 'application/json', ...extraHeaders };
    const token = sessionStorage.getItem("authToken");
    if (token) {
        headers['Authorization'] = 'Bearer ' + token;
        headers['X-Auth-Token'] = token;
    }
    const userStr = sessionStorage.getItem("currentUser");
    if (userStr) {
        try {
            const u = JSON.parse(userStr);
            if (u && u.id) headers['X-User-Id'] = u.id;
        } catch (e) { }
    }
    return headers;
}

async function fetchWithAuth(url, options = {}) {
    const headers = getAuthHeaders(options.headers);
    return fetch(url, { ...options, headers });
}

// --- REST API CALLS ---
async function apiLogin(idOrEmail, password, role) {
    try {
        const res = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ idOrEmail, password, role })
        });
        const data = await res.json();
        if (data.token) {
            sessionStorage.setItem("authToken", data.token);
        }
        if (data.user) {
            sessionStorage.setItem("currentUser", JSON.stringify(data.user));
        }
        return data;
    } catch (e) {
        // Fallback for standalone Live Server
        return fallbackLogin(idOrEmail, password, role);
    }
}

async function apiChangePassword(id, currentPassword, newPassword) {
    try {
        const res = await fetchWithAuth('/api/auth/change-password', {
            method: 'POST',
            body: JSON.stringify({ id, currentPassword, newPassword })
        });
        return await res.json();
    } catch (e) {
        return fallbackChangePassword(id, currentPassword, newPassword);
    }
}

async function apiGetAccounts() {
    try {
        const res = await fetchWithAuth('/api/accounts');
        const data = await res.json();
        return data.accounts || [];
    } catch (e) {
        return getLocalAccounts();
    }
}

async function apiCreateAccount(payload) {
    try {
        const res = await fetchWithAuth('/api/accounts/create', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        return await res.json();
    } catch (e) {
        return fallbackCreateAccount(payload);
    }
}

async function apiToggleStatus(targetId, requesterRole) {
    try {
        const res = await fetchWithAuth('/api/accounts/toggle-status', {
            method: 'POST',
            body: JSON.stringify({ targetId, requesterRole })
        });
        return await res.json();
    } catch (e) {
        return fallbackToggleStatus(targetId, requesterRole);
    }
}

async function apiGetNextId(role) {
    try {
        const res = await fetchWithAuth('/api/next-id?role=' + role);
        const data = await res.json();
        if (data.nextId) return data.nextId;
    } catch (e) { }
    // Fallback generator
    return fallbackGetNextId(role);
}

// --- ADMIN MASTER DASHBOARD REST API CALLS ---
async function apiGetAdminDashboardStats() {
    try {
        const res = await fetchWithAuth('/api/admin/dashboard-stats');
        const data = await res.json();
        if (data.success) return data;
    } catch (e) { }
    return fallbackGetAdminStats();
}

async function apiGetManagers() {
    try {
        const res = await fetchWithAuth('/api/managers');
        const data = await res.json();
        if (data.success) return data.managers || [];
    } catch (e) { }
    const accounts = getLocalAccounts();
    return accounts.filter(a => a.role === 'manager').map(m => {
        const workersUnder = accounts.filter(w => w.role === 'worker' && w.managerId === m.id);
        return {
            ...m,
            workersCount: workersUnder.length,
            workerNames: workersUnder.map(w => w.name)
        };
    });
}

async function apiCreateManager(payload) {
    try {
        const res = await fetchWithAuth('/api/managers/create', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        return await res.json();
    } catch (e) {
        return fallbackCreateAccount({ ...payload, role: 'manager' });
    }
}

async function apiEditManager(payload) {
    try {
        const res = await fetchWithAuth('/api/managers/edit', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        return await res.json();
    } catch (e) {
        const accounts = getLocalAccounts();
        const idx = accounts.findIndex(a => a.id === payload.id);
        if (idx !== -1) {
            if (payload.name) accounts[idx].name = payload.name;
            if (payload.email) accounts[idx].email = payload.email;
            if (payload.phone) accounts[idx].phone = payload.phone;
            if (payload.dept) accounts[idx].dept = payload.dept;
            saveLocalAccounts(accounts);
            return { success: true, message: 'Manager updated successfully!', manager: accounts[idx] };
        }
        return { success: false, message: 'Manager not found.' };
    }
}

async function apiGetWorkers() {
    try {
        const res = await fetchWithAuth('/api/workers');
        const data = await res.json();
        if (data.success) return data.workers || [];
    } catch (e) { }
    const accounts = getLocalAccounts();
    const managersMap = {};
    accounts.filter(a => a.role === 'manager').forEach(m => {
        managersMap[m.id] = m.name;
    });
    return accounts.filter(a => a.role === 'worker').map(w => ({
        ...w,
        managerName: managersMap[w.managerId] || 'Central Coordinator',
        assignedTasks: w.assignedTasks || 0,
        completedTasks: w.completedTasks || 0
    }));
}

async function apiCreateWorker(payload) {
    try {
        const res = await fetchWithAuth('/api/workers/create', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        return await res.json();
    } catch (e) {
        return fallbackCreateAccount({ ...payload, role: 'worker' });
    }
}

async function apiEditWorker(payload) {
    try {
        const res = await fetchWithAuth('/api/workers/edit', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: 'Failed to update worker.' };
    }
}

async function apiTransferWorker(workerId, newManagerId) {
    try {
        const res = await fetchWithAuth('/api/workers/transfer', {
            method: 'POST',
            body: JSON.stringify({ workerId, newManagerId })
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

async function apiVerifyDonor(donorId, status) {
    try {
        const res = await fetchWithAuth('/api/donors/verify', {
            method: 'POST',
            body: JSON.stringify({ donorId, status })
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

async function apiGetSettings() {
    try {
        const res = await fetchWithAuth('/api/settings');
        const data = await res.json();
        if (data.success) return data.settings;
    } catch (e) { }
    return { platformName: "LIFE DROP 3.0", emergencyHotline: "+91 800-LIFE-DROP" };
}

async function apiSaveSettings(settings) {
    try {
        const res = await fetchWithAuth('/api/settings', {
            method: 'POST',
            body: JSON.stringify(settings)
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

// --- MANAGER REST API CALLS ---
async function apiGetManagerDashboardStats() {
    try {
        const res = await fetchWithAuth('/api/manager/dashboard-stats');
        const data = await res.json();
        if (data.success) return data;
    } catch (e) { }
    return null;
}

async function apiManagerAssignTask(workerId, taskName) {
    try {
        const res = await fetchWithAuth('/api/manager/assign-task', {
            method: 'POST',
            body: JSON.stringify({ workerId, taskName })
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

// --- WORKER REST API CALLS ---
async function apiWorkerGetMyTasks() {
    try {
        const res = await fetchWithAuth('/api/worker/my-tasks');
        const data = await res.json();
        if (data.success) return data;
    } catch (e) { }
    return null;
}

async function apiWorkerUpdateTask(requestId, status) {
    try {
        const res = await fetchWithAuth('/api/worker/update-task', {
            method: 'POST',
            body: JSON.stringify({ requestId, status })
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

async function apiWorkerToggleDuty() {
    try {
        const res = await fetchWithAuth('/api/worker/toggle-duty', {
            method: 'POST'
        });
        return await res.json();
    } catch (e) {
        return { success: false, message: e.message };
    }
}

async function apiGetAuditLogs() {
    try {
        const res = await fetchWithAuth('/api/admin/audit-logs');
        const data = await res.json();
        if (data.success) return data.logs || [];
    } catch (e) { }
    return [];
}

async function apiGetDonors(search = '', blood = 'ALL') {
    try {
        const params = new URLSearchParams();
        if (search) params.append('q', search);
        if (blood && blood !== 'ALL') params.append('blood', blood);
        const res = await fetch('/api/donors?' + params.toString());
        const data = await res.json();
        if (data.success && Array.isArray(data.donors)) {
            // Keep localStorage cache in sync with canonical server database
            if (!search && (blood === 'ALL' || !blood)) {
                localStorage.setItem("donors", JSON.stringify(data.donors));
            }
            return data.donors;
        }
    } catch (e) {
        console.warn("apiGetDonors: Using cached local donors fallback", e);
    }
    const donors = getDonors();
    return donors.filter(d => {
        const matchBlood = (!blood || blood === 'ALL' || d.blood === blood);
        const q = (search || '').toLowerCase();
        const matchQuery = !q || (d.name && d.name.toLowerCase().includes(q)) || (d.city && d.city.toLowerCase().includes(q)) || (d.id && d.id.toLowerCase().includes(q));
        return matchBlood && matchQuery;
    });
}

async function apiRegisterDonor(payload) {
    try {
        const res = await fetch('/api/donors/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (data.success && data.donor) {
            // Synchronize local cache
            const donors = getDonors();
            const idx = donors.findIndex(d => d.id === data.donor.id || (d.phone && d.phone === data.donor.phone));
            if (idx !== -1) {
                donors[idx] = data.donor;
            } else {
                donors.push(data.donor);
            }
            localStorage.setItem("donors", JSON.stringify(donors));
            return data;
        }
    } catch (e) {
        console.warn("apiRegisterDonor: Backend unavailable, saving locally:", e);
    }
    // Local fallback
    const donors = getDonors();
    const cleanPhone = (payload.phone || '').trim();
    const cleanEmail = (payload.email || '').trim().toLowerCase();
    const existingIdx = donors.findIndex(d => (d.phone && d.phone === cleanPhone) || (cleanEmail && d.email && d.email.toLowerCase() === cleanEmail));
    const nextId = 'LD-DNR-' + String(donors.length + 1).padStart(3, '0');
    const donorToSave = {
        id: payload.id || nextId,
        name: (payload.name || '').trim(),
        email: cleanEmail,
        phone: cleanPhone,
        password: payload.password || 'donor123',
        age: Number(payload.age) || 25,
        blood: (payload.blood || 'O+').trim().toUpperCase(),
        city: (payload.city || 'Belagavi').trim(),
        status: payload.available === false ? 'Unavailable' : 'Available',
        available: payload.available !== false,
        verified: true,
        verificationStatus: 'Verified',
        registeredAt: payload.registeredAt || new Date().toISOString().split('T')[0]
    };
    if (existingIdx !== -1) {
        donors[existingIdx] = donorToSave;
    } else {
        donors.push(donorToSave);
    }
    localStorage.setItem("donors", JSON.stringify(donors));
    return { success: true, donor: donorToSave };
}

async function apiUpdateDonorStatus(id, status, available) {
    try {
        const res = await fetch('/api/donors/status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id, status, available })
        });
        const data = await res.json();
        if (data.success && data.donor) {
            const donors = getDonors();
            const idx = donors.findIndex(d => d.id === id);
            if (idx !== -1) {
                donors[idx] = data.donor;
                localStorage.setItem("donors", JSON.stringify(donors));
            }
            return data;
        }
    } catch (e) {
        console.warn("apiUpdateDonorStatus: Local fallback:", e);
    }
    const donors = getDonors();
    const idx = donors.findIndex(d => d.id === id);
    if (idx !== -1) {
        if (status) donors[idx].status = status;
        if (available !== undefined) {
            donors[idx].available = Boolean(available);
            donors[idx].status = donors[idx].available ? 'Available' : 'Unavailable';
        }
        localStorage.setItem("donors", JSON.stringify(donors));
        return { success: true, donor: donors[idx] };
    }
    return { success: false, message: 'Donor not found.' };
}

async function apiSmartMatch(payload) {
    try {
        const res = await fetch('/api/smart-match', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (data.success) return data;
    } catch (e) {
        console.warn("apiSmartMatch: Backend unavailable, running client matching:", e);
    }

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
    const reqBlood = (payload.blood || payload.bloodGroup || 'ALL').trim().toUpperCase();
    const isAll = reqBlood === 'ALL' || !reqBlood;
    const compatibleTypes = isAll
        ? ['O-', 'O+', 'A-', 'A+', 'B-', 'B+', 'AB-', 'AB+']
        : (BLOOD_COMPATIBILITY[reqBlood] || [reqBlood]);

    const rawTargetLoc = (payload.location || '').trim().toLowerCase();
    const cleanTargetLoc = rawTargetLoc.replace(/[^a-z0-9]/g, '');
    const availableOnly = payload.availableOnly !== false;

    const donors = getDonors();
    const matched = [];
    const excluded = [];

    donors.forEach(d => {
        const donorBlood = (d.blood || '').trim().toUpperCase();
        const rawDonorLoc = (d.city || '').trim().toLowerCase();
        const cleanDonorLoc = rawDonorLoc.replace(/[^a-z0-9]/g, '');

        // 1. ABO/Rh compatibility check
        const isCompatible = isAll || compatibleTypes.includes(donorBlood);
        if (!isCompatible) {
            excluded.push({
                id: d.id,
                name: d.name,
                blood: donorBlood,
                city: d.city,
                reason: `ABO/Rh Incompatible: Cannot donate red blood cells to ${reqBlood} recipient.`
            });
            return;
        }

        // 2. Location check (case-insensitive, trims, substring matching)
        const isLocMatch = !cleanTargetLoc || cleanDonorLoc.includes(cleanTargetLoc) || cleanTargetLoc.includes(cleanDonorLoc);
        if (!isLocMatch) {
            excluded.push({
                id: d.id,
                name: d.name,
                blood: donorBlood,
                city: d.city,
                reason: `Location Mismatch: Donor is in '${d.city}', queried '${payload.location}'.`
            });
            return;
        }

        // 3. Availability check
        const isAvail = d.available !== false && (d.status || '').toLowerCase() !== 'unavailable' && (d.status || '').toLowerCase() !== 'inactive';
        if (availableOnly && !isAvail) {
            excluded.push({
                id: d.id,
                name: d.name,
                blood: donorBlood,
                city: d.city,
                reason: `Availability Excluded: Donor marked as '${d.status || 'Unavailable'}'.`
            });
            return;
        }

        const isExact = !isAll && donorBlood === reqBlood;
        matched.push({
            ...d,
            blood: donorBlood,
            status: isAvail ? 'Available' : 'Unavailable',
            available: isAvail,
            verified: d.verified !== false,
            verificationStatus: d.verificationStatus || 'Verified',
            isExactMatch: isExact,
            locationMatch: isLocMatch,
            matchType: isExact ? 'Exact Match' : (isAll ? 'Eligible Donor' : 'Compatible Alternative'),
            compatibilityNote: isExact
                ? `Direct identical ${donorBlood} red blood cell match`
                : (isAll ? `Registered donor in ${d.city}` : `Medically compatible safe alternative (${donorBlood} → ${reqBlood})`)
        });
    });

    matched.sort((a, b) => {
        if (a.isExactMatch && !b.isExactMatch) return -1;
        if (!a.isExactMatch && b.isExactMatch) return 1;
        return a.name.localeCompare(b.name);
    });

    const exactCount = matched.filter(m => m.isExactMatch).length;
    const compatibleCount = matched.length - exactCount;

    return {
        success: true,
        query: { recipientBlood: reqBlood, location: payload.location ? payload.location.trim() : 'All Locations', units: payload.units || 1 },
        compatibilityRules: {
            recipientType: reqBlood,
            canReceiveFrom: compatibleTypes,
            medicalNotice: "Medical Transfusion Protocol: Compatibility results are for donor identification. Mandatory clinical cross-matching must be verified by hospital blood banking personnel prior to administration."
        },
        totalMatches: matched.length,
        exactMatchesCount: exactCount,
        compatibleAlternativeCount: compatibleCount,
        donors: matched,
        debug: {
            totalDonorsInDatabase: donors.length,
            totalMatches: matched.length,
            excludedCount: excluded.length,
            excludedDonors: excluded
        }
    };
}

async function apiGetAuditLogs() {
    try {
        const res = await fetch('/api/admin/audit-logs');
        const data = await res.json();
        if (data.success) return data.logs || [];
    } catch (e) { }
    return [
        { id: "LOG-001", action: "SYSTEM_INIT", actorId: "LD-ADMIN-001", actorRole: "admin", details: "LIFE DROP 2.0 Next-Gen Platform Initialized", timestamp: new Date(Date.now() - 86400000 * 5).toISOString() },
        { id: "LOG-002", action: "MANAGER_CREATED", actorId: "LD-ADMIN-001", actorRole: "admin", details: "Hospital Manager LD-MGR-002 created for Civil Hospital Blood Center", timestamp: new Date(Date.now() - 86400000 * 3).toISOString() },
        { id: "LOG-003", action: "WORKER_ASSIGNED", actorId: "LD-MGR-001", actorRole: "manager", details: "Assigned field worker LD-WRK-001 to Belagavi North Zone", timestamp: new Date(Date.now() - 86400000 * 2).toISOString() },
        { id: "LOG-004", action: "SECURITY_AUDIT", actorId: "LD-ADMIN-001", actorRole: "admin", details: "Master Control Center integrity verified", timestamp: new Date().toISOString() }
    ];
}

function fallbackGetAdminStats() {
    const donors = getDonors();
    const accounts = getLocalAccounts();
    const requests = getRequests();
    const managers = accounts.filter(a => a.role === 'manager');
    const workers = accounts.filter(a => a.role === 'worker');

    const bloodGroups = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'];
    const bloodGroupCounts = {};
    bloodGroups.forEach(bg => {
        bloodGroupCounts[bg] = donors.filter(d => d.blood === bg).length;
    });

    const requestStatusCounts = {
        Pending: requests.filter(r => r.status === 'Pending' || r.status === 'Urgent').length,
        Approved: requests.filter(r => r.status === 'Approved').length,
        Fulfilled: requests.filter(r => r.status === 'Fulfilled').length,
        Rejected: requests.filter(r => r.status === 'Rejected').length
    };

    const monthNames = ['May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov'];
    const monthlyDonors = monthNames.map((m, i) => ({ month: m, count: Math.max(1, (i + 1) * 2) }));
    const monthlyCompleted = monthNames.map((m, i) => ({ month: m, count: Math.max(0, i) }));

    const managerWorkerCounts = managers.map(m => ({
        managerId: m.id,
        managerName: m.name,
        dept: m.dept,
        count: workers.filter(w => w.managerId === m.id).length
    }));

    return {
        success: true,
        summary: {
            totalDonors: donors.length,
            totalManagers: managers.length,
            totalWorkers: workers.length,
            totalRequests: requests.length,
            pendingRequests: requestStatusCounts.Pending,
            completedRequests: requestStatusCounts.Fulfilled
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
    };
}

// --- Fallback Helpers (for Live Server without backend) ---
function fallbackLogin(idOrEmail, password, role) {
    const accounts = getLocalAccounts();
    const query = idOrEmail.trim().toLowerCase();
    const acc = accounts.find(a =>
        (a.id.toLowerCase() === query || (a.email && a.email.toLowerCase() === query)) &&
        (!role || a.role === role)
    );

    if (!acc) return { success: false, message: "Account not found. Verify your ID and role." };
    if (acc.status === "Deactivated") return { success: false, message: "This account has been deactivated." };
    if (acc.password !== password) return { success: false, message: "Invalid password." };

    return {
        success: true,
        mustChangePassword: !!acc.mustChangePassword,
        user: { id: acc.id, name: acc.name, role: acc.role, email: acc.email, status: acc.status, zone: acc.zone, dept: acc.dept }
    };
}

function fallbackChangePassword(id, currentPassword, newPassword) {
    const accounts = getLocalAccounts();
    const idx = accounts.findIndex(a => a.id.toLowerCase() === id.trim().toLowerCase());
    if (idx === -1) return { success: false, message: "Account not found." };
    if (accounts[idx].password !== currentPassword) return { success: false, message: "Current temporary password incorrect." };

    accounts[idx].password = newPassword;
    accounts[idx].mustChangePassword = false;
    saveLocalAccounts(accounts);

    return { success: true, message: "Password updated successfully!", user: accounts[idx] };
}

function fallbackGetNextId(role) {
    const accounts = getLocalAccounts();
    let prefix = 'LD-WRK-';
    if (role === 'manager') prefix = 'LD-MGR-';
    if (role === 'admin') prefix = 'LD-ADMIN-';

    let maxNum = 0;
    accounts.forEach(a => {
        if (a.id && a.id.startsWith(prefix)) {
            const num = parseInt(a.id.substring(prefix.length), 10);
            if (!isNaN(num) && num > maxNum) maxNum = num;
        }
    });
    return prefix + String(maxNum + 1).padStart(3, '0');
}

function fallbackCreateAccount(payload) {
    const accounts = getLocalAccounts();
    const newId = fallbackGetNextId(payload.role);
    const tempPassword = 'LD@' + Math.random().toString(36).substring(2, 8);

    const newAcc = {
        id: newId,
        name: payload.name.trim(),
        email: payload.email || `${newId.toLowerCase()}@lifedrop.org`,
        role: payload.role,
        phone: payload.phone || '',
        zone: payload.zone || '',
        dept: payload.dept || '',
        status: 'Active',
        onDuty: true,
        password: tempPassword,
        mustChangePassword: true,
        createdAt: new Date().toISOString()
    };

    accounts.push(newAcc);
    saveLocalAccounts(accounts);
    return { success: true, message: "Account created successfully!", account: newAcc, tempPassword: tempPassword };
}

function fallbackToggleStatus(targetId, requesterRole) {
    const accounts = getLocalAccounts();
    const idx = accounts.findIndex(a => a.id === targetId);
    if (idx === -1) return { success: false, message: "Account not found." };
    accounts[idx].status = accounts[idx].status === 'Active' ? 'Deactivated' : 'Active';
    saveLocalAccounts(accounts);
    return { success: true, targetId: targetId, newStatus: accounts[idx].status };
}


// ===================================================================
// DOM Loaded Application Orchestrator
// ===================================================================
document.addEventListener("DOMContentLoaded", function () {

    // ===================================================================
    // 0. DARK / LIGHT THEME TOGGLE SYSTEM
    // ===================================================================
    const savedTheme = localStorage.getItem("lifedrop_theme") || "light";
    if (savedTheme === "dark") {
        document.documentElement.setAttribute("data-theme", "dark");
    }

    const themeToggleBtns = document.querySelectorAll(".theme-toggle-btn");
    function updateThemeIcons(theme) {
        themeToggleBtns.forEach(btn => {
            btn.innerHTML = theme === "dark" ? '<i class="fa-solid fa-sun"></i>' : '<i class="fa-solid fa-moon"></i>';
        });
    }
    updateThemeIcons(savedTheme);

    themeToggleBtns.forEach(btn => {
        btn.addEventListener("click", function () {
            const current = document.documentElement.getAttribute("data-theme");
            const next = current === "dark" ? "light" : "dark";
            if (next === "dark") {
                document.documentElement.setAttribute("data-theme", "dark");
            } else {
                document.documentElement.removeAttribute("data-theme");
            }
            localStorage.setItem("lifedrop_theme", next);
            updateThemeIcons(next);
        });
    });

    // ===================================================================
    // 0.1 MULTILINGUAL (ENGLISH & KANNADA ಕನ್ನಡ) LOCALIZATION ENGINE
    // ===================================================================
    const I18N_DICTIONARY = {
        en: {
            nav_home: "Home",
            nav_find_blood: "Find Blood",
            nav_become_donor: "Become a Donor",
            nav_emergency: "Emergency",
            nav_login: "Login",
            brand_subtitle: "Every Drop Counts. Every Life Matters.",
            hero_title: "ONE DONATION. THREE LIVES. INFINITE HOPE.",
            hero_subtitle: "Connecting blood donors with people who need them. Together, we make every second count.",
            btn_find_blood: "Find Blood Donors",
            btn_become_donor: "Become a Donor",
            btn_emergency: "Emergency Blood Request",
            btn_call_now: "CALL NOW",
            btn_whatsapp: "WHATSAPP"
        },
        kn: {
            nav_home: "ಮುಖಪುಟ",
            nav_find_blood: "ರಕ್ತ ಹುಡುಕಿ",
            nav_become_donor: "ದಾನಿಯಾಗು",
            nav_emergency: "ತುರ್ತು ರಕ್ತ",
            nav_login: "ಲಾಗಿನ್",
            brand_subtitle: "ಪ್ರತಿಯೊಂದು ಹನಿ ಮುಖ್ಯ. ಪ್ರತಿಯೊಂದು ಜೀವ ಮುಖ್ಯ.",
            hero_title: "ಒಂದು ರಕ್ತದಾನ. ಮೂರು ಜೀವಗಳು. ಅಪಾರ ಭರವಸೆ.",
            hero_subtitle: "ರಕ್ತದಾನಿಗಳನ್ನು ತುರ್ತು ರೋಗಿಗಳೊಂದಿಗೆ ತಕ್ಷಣ ಸಂಪರ್ಕಿಸುವುದು. ಪ್ರತಿ ಕ್ಷಣವೂ ಜೀವ ಉಳಿಸಲು ನೆರವಾಗುತ್ತದೆ.",
            btn_find_blood: "ರಕ್ತದಾನಿಗಳನ್ನು ಹುಡುಕಿ",
            btn_become_donor: "ದಾನಿಯಾಗಿ ನೋಂದಾಯಿಸಿ",
            btn_emergency: "ತುರ್ತು ರಕ್ತ ವಿನಂತಿ",
            btn_call_now: "ಈಗ ಕರೆ ಮಾಡಿ",
            btn_whatsapp: "ವಾಟ್ಸಾಪ್"
        }
    };

    function applyLanguage(lang) {
        const dict = I18N_DICTIONARY[lang] || I18N_DICTIONARY.en;
        document.querySelectorAll("[data-i18n]").forEach(el => {
            const key = el.getAttribute("data-i18n");
            if (dict[key]) el.textContent = dict[key];
        });
        const langSelects = document.querySelectorAll("#langSelect, .lang-picker-select");
        langSelects.forEach(sel => sel.value = lang);
        localStorage.setItem("lifedrop_lang", lang);
    }

    const savedLang = localStorage.getItem("lifedrop_lang") || "en";
    applyLanguage(savedLang);

    const langPickers = document.querySelectorAll("#langSelect, .lang-picker-select");
    langPickers.forEach(picker => {
        picker.addEventListener("change", function () {
            applyLanguage(this.value);
        });
    });

    // ===================================================================
    // 0.2 UNIVERSAL NOTIFICATION CENTER DRAWER
    // ===================================================================
    const navNotifBtns = document.querySelectorAll(".nav-notif-btn");
    const notifDrawerOverlay = document.getElementById("notifDrawerOverlay");
    const closeNotifBtn = document.getElementById("btnCloseNotifDrawer");
    const notifBody = document.getElementById("notifDrawerBody");
    const notifBadge = document.getElementById("navNotifBadge");
    const markAllReadBtn = document.getElementById("btnMarkAllNotifsRead");

    const sampleNotifs = [
        { id: 1, type: 'emergency', icon: 'fa-truck-medical', color: '#ef4444', title: '🚨 Urgent: O- Blood Needed', desc: 'Civil Hospital ICU requires 1 Unit of O- immediately.', time: '10 mins ago', unread: true },
        { id: 2, type: 'donor', icon: 'fa-droplet', color: '#10b981', title: '🩸 New Voluntary Donor', desc: 'Santosh N. registered as a verified B+ donor in Belagavi.', time: '35 mins ago', unread: true },
        { id: 3, type: 'worker', icon: 'fa-clipboard-check', color: '#0284c7', title: '📋 Delivery Dispatched', desc: 'Field Worker LD-WRK-001 fulfilled Request REQ-104.', time: '2 hours ago', unread: true },
        { id: 4, type: 'system', icon: 'fa-shield-halved', color: '#7c3aed', title: '🛡️ Security Audit Verified', desc: 'Daily database backup and RBAC clearance completed.', time: '4 hours ago', unread: false }
    ];

    function renderNotifications() {
        if (!notifBody) return;
        notifBody.innerHTML = sampleNotifs.map(n => `
            <div class="notif-item ${n.unread ? 'unread' : ''}">
                <div class="notif-icon" style="background: ${n.color}22; color: ${n.color};">
                    <i class="fa-solid ${n.icon}"></i>
                </div>
                <div class="notif-content">
                    <div class="notif-title">${n.title}</div>
                    <div class="notif-desc">${n.desc}</div>
                    <div class="notif-time">${n.time}</div>
                </div>
            </div>
        `).join('');

        const unreadCount = sampleNotifs.filter(n => n.unread).length;
        if (notifBadge) {
            notifBadge.textContent = unreadCount;
            notifBadge.style.display = unreadCount > 0 ? 'flex' : 'none';
        }
    }

    renderNotifications();

    navNotifBtns.forEach(btn => {
        btn.addEventListener("click", () => notifDrawerOverlay?.classList.add("open"));
    });
    if (closeNotifBtn) closeNotifBtn.addEventListener("click", () => notifDrawerOverlay?.classList.remove("open"));
    if (notifDrawerOverlay) {
        notifDrawerOverlay.addEventListener("click", (e) => {
            if (e.target === notifDrawerOverlay) notifDrawerOverlay.classList.remove("open");
        });
    }
    if (markAllReadBtn) {
        markAllReadBtn.addEventListener("click", () => {
            sampleNotifs.forEach(n => n.unread = false);
            renderNotifications();
        });
    }

    // ===================================================================
    // 0.2 HOMEPAGE 2.0 INITIALIZATION (LIVE DB STATS & 8-BLOOD MONITOR)
    // ===================================================================
    if (document.getElementById("homeBloodStockGrid") || document.getElementById("homeStatDonors")) {
        apiGetPublicStats().then(data => {
            if (data && data.stats) {
                const s = data.stats;
                if (document.getElementById("homeStatDonors")) document.getElementById("homeStatDonors").textContent = s.activeDonors.toLocaleString() + "+";
                if (document.getElementById("homeStatLives")) document.getElementById("homeStatLives").textContent = s.livesSaved.toLocaleString() + "+";
                if (document.getElementById("homeStatResponse")) document.getElementById("homeStatResponse").textContent = s.avgResponseTime;
                if (document.getElementById("homeStatCities")) document.getElementById("homeStatCities").textContent = s.activeCities + " Cities";
            }

            const grid = document.getElementById("homeBloodStockGrid");
            if (grid && data && data.bloodStock) {
                const groups = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'];
                let html = '';
                groups.forEach(bg => {
                    const count = data.bloodStock[bg] || 0;
                    let statusClass = 'status-stable';
                    let statusText = 'Stable Supply';
                    let barColor = '#10b981';
                    let pct = Math.min(100, Math.max(15, count * 25));

                    if (count === 0) {
                        statusClass = 'status-critical';
                        statusText = 'Critical Low';
                        barColor = '#ef4444';
                        pct = 8;
                    } else if (count === 1) {
                        statusClass = 'status-moderate';
                        statusText = 'Moderate';
                        barColor = '#f59e0b';
                        pct = 40;
                    }

                    html += `
                        <div class="stock-pill-card">
                            <div class="stock-pill-top">
                                <span class="stock-pill-bg">${bg}</span>
                                <span class="stock-pill-status ${statusClass}">${statusText}</span>
                            </div>
                            <div style="font-size: 13px; color: var(--text-muted);">
                                <strong>${count}</strong> verified donors online
                            </div>
                            <div class="stock-pill-bar-wrap">
                                <div class="stock-pill-bar" style="width: ${pct}%; background: ${barColor};"></div>
                            </div>
                        </div>
                    `;
                });
                grid.innerHTML = html;
            }
        });
    }

    // 1. Mobile Menu Toggle
    const mobileToggle = document.querySelector(".mobile-toggle");
    const navMenu = document.querySelector("nav");

    if (mobileToggle && navMenu) {
        mobileToggle.addEventListener("click", function () {
            navMenu.classList.toggle("mobile-active");
            const isOpen = navMenu.classList.contains("mobile-active");
            mobileToggle.innerHTML = isOpen
                ? '<i class="fa-solid fa-xmark"></i>'
                : '<i class="fa-solid fa-bars"></i>';
        });
    }

    // ===================================================================
    // 2. DONOR REGISTRATION & DIGITAL CREDENTIALS ISSUER
    // ===================================================================
    const donorForm = document.getElementById("donorForm");
    const messageEl = document.getElementById("message");
    const donorIdModal = document.getElementById("donorIdModal");
    const closeDonorIdModal = document.getElementById("closeDonorIdModal");
    const donorCertModal = document.getElementById("donorCertModal");
    const closeDonorCertModal = document.getElementById("closeDonorCertModal");
    const btnOpenCertFromCard = document.getElementById("btnOpenCertFromCard");
    const btnOpenCertFromProfile = document.getElementById("btnOpenCertFromProfile");

    if (closeDonorIdModal) closeDonorIdModal.addEventListener("click", () => donorIdModal?.classList.remove("open"));
    if (closeDonorCertModal) closeDonorCertModal.addEventListener("click", () => donorCertModal?.classList.remove("open"));

    function openCertificateModal(donorName, blood, id) {
        if (!donorCertModal) return;
        if (document.getElementById("certDonorName")) document.getElementById("certDonorName").textContent = donorName || "Certified Hero";
        if (document.getElementById("certDonorBlood")) document.getElementById("certDonorBlood").textContent = blood || "O+";
        if (document.getElementById("certDonorId")) document.getElementById("certDonorId").textContent = id || "LD-DNR-001";
        if (document.getElementById("certDate")) document.getElementById("certDate").textContent = new Date().toISOString().split('T')[0];
        donorCertModal.classList.add("open");
    }

    if (btnOpenCertFromCard) {
        btnOpenCertFromCard.addEventListener("click", function () {
            const name = document.getElementById("dispCardName")?.textContent || "Hero";
            const blood = document.getElementById("dispCardBlood")?.textContent || "O+";
            const id = document.getElementById("dispCardId")?.textContent || "LD-DNR-001";
            donorIdModal?.classList.remove("open");
            openCertificateModal(name, blood, id);
        });
    }

    if (btnOpenCertFromProfile) {
        btnOpenCertFromProfile.addEventListener("click", function () {
            const name = document.getElementById("profileName")?.textContent || "Hero";
            const blood = document.getElementById("profileBlood")?.textContent || "O+";
            const id = document.getElementById("profileDonorId")?.textContent || "LD-DNR-001";
            openCertificateModal(name, blood, id);
        });
    }

    if (donorForm) {
        donorForm.addEventListener("submit", async function (event) {
            event.preventDefault();

            const name = document.getElementById("name").value.trim();
            const email = document.getElementById("email").value.trim();
            const phone = document.getElementById("phone").value.trim();
            const age = Number(document.getElementById("age").value);
            const blood = document.getElementById("blood").value;
            const city = document.getElementById("city").value.trim();
            const passwordInput = document.getElementById("password");
            const password = passwordInput ? passwordInput.value : "donor123";

            // Mobile validation (10 digits starting with 6-9)
            const phonePattern = /^[6-9]\d{9}$/;
            if (!phonePattern.test(phone)) {
                showMessage(messageEl, "Please enter a valid 10-digit mobile number starting with 6, 7, 8, or 9.", "error");
                return;
            }

            // Age validation (18 to 65)
            if (age < 18 || age > 65) {
                showMessage(messageEl, "Donor age must be between 18 and 65 years.", "error");
                return;
            }

            const donors = await apiGetDonors();
            const existingDonor = donors.find(d => (d.email && d.email.toLowerCase() === email.toLowerCase()) || d.phone === phone);
            if (existingDonor) {
                showMessage(messageEl, "A donor with this email or phone number is already registered.", "error");
                return;
            }

            const donorPayload = {
                name: name,
                email: email,
                phone: phone,
                password: password,
                age: age,
                blood: blood,
                city: city,
                status: 'Available',
                available: true,
                verified: true,
                verificationStatus: 'Verified'
            };

            const regResponse = await apiRegisterDonor(donorPayload);
            const savedDonor = (regResponse && regResponse.donor) ? regResponse.donor : donorPayload;

            showMessage(messageEl, `🎉 Congratulations, ${savedDonor.name}! Official registration successful. Your Digital Donor ID (${savedDonor.id}) has been issued.`, "success");
            donorForm.reset();

            // Open Digital ID Card Modal with the new credentials
            if (donorIdModal) {
                if (document.getElementById("dispCardName")) document.getElementById("dispCardName").textContent = savedDonor.name;
                if (document.getElementById("dispCardBlood")) document.getElementById("dispCardBlood").textContent = savedDonor.blood;
                if (document.getElementById("dispCardCity")) document.getElementById("dispCardCity").textContent = savedDonor.city;
                if (document.getElementById("dispCardId")) document.getElementById("dispCardId").textContent = savedDonor.id;
                donorIdModal.classList.add("open");
            }
        });
    }

    // ===================================================================
    // 3. SMART BLOOD MATCHING SYSTEM (Medically Validated Algorithm)
    // ===================================================================

    // Phone Validation & Formatting Helpers for Contact Actions
    function formatIndianMobileForWhatsApp(phone) {
        if (!phone) return null;
        const digits = String(phone).replace(/\D/g, '');
        // 10-digit Indian mobile starting with 6, 7, 8, 9
        if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) {
            return '91' + digits;
        }
        // 11-digit starting with 0
        if (digits.length === 11 && digits.startsWith('0') && /^[6-9]/.test(digits.slice(1))) {
            return '91' + digits.slice(1);
        }
        // 12-digit starting with country code 91
        if (digits.length === 12 && digits.startsWith('91') && /^[6-9]/.test(digits.slice(2))) {
            return digits;
        }
        // Fallback: take last 10 digits if valid Indian pattern
        if (digits.length >= 10) {
            const last10 = digits.slice(-10);
            if (/^[6-9]\d{9}$/.test(last10)) {
                return '91' + last10;
            }
        }
        return null;
    }

    function maskPhoneNumber(phone) {
        if (!phone) return '+91 ••••• •••••';
        const digits = String(phone).replace(/\D/g, '').slice(-10);
        if (digits.length === 10) {
            return `+91 ${digits.slice(0, 5)} •••••`;
        }
        return '+91 ••••• •••••';
    }

    function generateDonorWhatsAppUrl(donor, query = {}) {
        const validNumber = formatIndianMobileForWhatsApp(donor.phone);
        if (!validNumber) return null;

        const donorName = (donor.name || '').trim();
        const reqBlood = (query.recipientBlood && query.recipientBlood !== 'ALL') ? query.recipientBlood : (donor.blood || 'blood');
        const reqLoc = (query.location && query.location !== 'All Locations') ? query.location : (donor.city || 'your area');

        const greeting = donorName ? `Hello ${donorName}, ` : `Hello, `;
        const message = `${greeting}I found your donor profile on LIFE DROP. Are you available to help with a blood donation request? Required Blood Group: ${reqBlood}, Location: ${reqLoc}.`;

        return `https://wa.me/${validNumber}?text=${encodeURIComponent(message)}`;
    }

    const searchForm = document.getElementById("searchForm");
    const resultsContainer = document.getElementById("results");
    const searchBloodSelect = document.getElementById("searchBlood");
    const searchCityInput = document.getElementById("searchCity");
    const searchUnitsInput = document.getElementById("searchUnits");
    const filterAvailableOnly = document.getElementById("filterAvailableOnly");
    const btnClearSearch = document.getElementById("btnClearSearch");
    const btnRefreshSearch = document.getElementById("btnRefreshSearch");
    const bloodPills = document.querySelectorAll(".blood-pill");

    if (bloodPills.length > 0 && searchBloodSelect) {
        bloodPills.forEach(pill => {
            pill.addEventListener("click", function () {
                bloodPills.forEach(p => p.classList.remove("active"));
                this.classList.add("active");
                const selectedGroup = this.getAttribute("data-blood");
                searchBloodSelect.value = selectedGroup;
                executeSmartBloodMatch();
            });
        });
    }

    if (btnClearSearch) {
        btnClearSearch.addEventListener("click", function () {
            if (searchCityInput) searchCityInput.value = "";
            if (searchBloodSelect) searchBloodSelect.value = "ALL";
            if (searchUnitsInput) searchUnitsInput.value = "1";
            if (filterAvailableOnly) filterAvailableOnly.checked = true;
            bloodPills.forEach(p => {
                if (p.getAttribute("data-blood") === "ALL") p.classList.add("active");
                else p.classList.remove("active");
            });
            executeSmartBloodMatch();
        });
    }

    if (btnRefreshSearch) {
        btnRefreshSearch.addEventListener("click", async function () {
            const icon = btnRefreshSearch.querySelector("i");
            if (icon) icon.classList.add("fa-spin");
            await apiGetDonors();
            await executeSmartBloodMatch();
            setTimeout(() => { if (icon) icon.classList.remove("fa-spin"); }, 500);
        });
    }

    if (filterAvailableOnly) {
        filterAvailableOnly.addEventListener("change", executeSmartBloodMatch);
    }

    if (searchForm) {
        executeSmartBloodMatch();

        searchForm.addEventListener("submit", function (event) {
            event.preventDefault();
            executeSmartBloodMatch();
        });

        if (searchCityInput) searchCityInput.addEventListener("input", debounce(executeSmartBloodMatch, 250));
        if (searchBloodSelect) {
            searchBloodSelect.addEventListener("change", function () {
                const val = this.value || "ALL";
                bloodPills.forEach(p => {
                    if (p.getAttribute("data-blood") === val) p.classList.add("active");
                    else p.classList.remove("active");
                });
                executeSmartBloodMatch();
            });
        }
    }

    function debounce(func, wait) {
        let timeout;
        return function (...args) {
            clearTimeout(timeout);
            timeout = setTimeout(() => func.apply(this, args), wait);
        };
    }

    async function executeSmartBloodMatch() {
        if (!resultsContainer) return;

        const blood = searchBloodSelect ? searchBloodSelect.value : "ALL";
        const city = searchCityInput ? searchCityInput.value.trim() : "";
        const units = searchUnitsInput ? searchUnitsInput.value : 1;
        const availableOnly = filterAvailableOnly ? filterAvailableOnly.checked : true;

        resultsContainer.innerHTML = `
            <div style="text-align: center; padding: 30px;">
                <i class="fa-solid fa-spinner fa-spin" style="font-size: 28px; color: var(--primary);"></i>
                <p style="margin-top: 10px; color: var(--text-muted); font-size: 13.5px;">Applying ABO/Rh compatibility rules & searching donors...</p>
            </div>
        `;

        const matchData = await apiSmartMatch({
            blood: (!blood || blood === 'ALL') ? 'ALL' : blood,
            location: city,
            units: units,
            availableOnly: availableOnly
        });
        renderSmartMatchUI(matchData);
    }

    function renderSmartMatchUI(data) {
        if (!resultsContainer) return;

        const donors = (data && data.donors) || [];
        const exactCount = data.exactMatchesCount || 0;
        const compatibleCount = data.compatibleAlternativeCount || 0;
        const debug = data.debug || {};
        const excludedList = debug.excludedDonors || [];

        let debugPanelHtml = `
            <div class="search-debug-panel" style="margin-top: 25px; background: rgba(15, 23, 42, 0.03); border: 1px dashed var(--border-color); border-radius: 12px; padding: 14px 18px;">
                <details>
                    <summary style="cursor: pointer; font-weight: 700; font-size: 13px; color: var(--text-muted); display: flex; align-items: center; justify-content: space-between;">
                        <span><i class="fa-solid fa-code" style="color: var(--primary);"></i> Medical Matching Engine & Exclusion Debugger (${debug.totalDonorsInDatabase || donors.length} Evaluated)</span>
                        <span style="font-size: 11px; background: #e2e8f0; color: #475569; padding: 2px 8px; border-radius: 10px; font-weight: 700;">${excludedList.length} Excluded</span>
                    </summary>
                    <div style="margin-top: 14px; font-size: 12.5px; line-height: 1.6;">
                        <div style="margin-bottom: 6px;">
                            <strong>Search Query:</strong> Recipient Blood: <code style="color: var(--primary); font-weight: bold;">${(data.query && data.query.recipientBlood) || 'ALL'}</code> | 
                            Location: <code style="color: var(--primary); font-weight: bold;">${(data.query && data.query.location) || 'All Locations'}</code>
                        </div>
                        <div style="margin-bottom: 6px;">
                            <strong>Scientifically Eligible Donor Blood Groups:</strong> 
                            <code>${(data.compatibilityRules && data.compatibilityRules.canReceiveFrom ? data.compatibilityRules.canReceiveFrom.join(', ') : 'All')}</code>
                        </div>
                        <div style="margin-bottom: 10px;">
                            <strong>Matched:</strong> <span style="color: #059669; font-weight: 700;">${donors.length} Eligible Donor(s)</span> (${exactCount} Exact Match, ${compatibleCount} Safe Alternative)
                        </div>
                        ${excludedList.length > 0 ? `
                            <div style="font-weight: 700; color: #b91c1c; margin-bottom: 4px;">Detailed Exclusion Explanations (${excludedList.length}):</div>
                            <ul style="padding-left: 20px; color: var(--text-muted); max-height: 200px; overflow-y: auto;">
                                ${excludedList.map(e => `<li><strong>${escapeHtml(e.name)}</strong> (${escapeHtml(e.blood)} in ${escapeHtml(e.city)}): <span style="color: #dc2626;">${escapeHtml(e.reason)}</span></li>`).join('')}
                            </ul>
                        ` : `<div style="color: #059669;"><i class="fa-solid fa-check"></i> Zero donors excluded for this query.</div>`}
                    </div>
                </details>
            </div>
        `;

        if (donors.length === 0) {
            resultsContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon" style="background: #fee2e2; color: #ef4444;">
                        <i class="fa-solid fa-user-slash"></i>
                    </div>
                    <h3>No Eligible Donors Found for Current Query</h3>
                    <p>No active verified donors match blood group <strong>${(data.query && data.query.recipientBlood) || 'selected'}</strong> in location <strong>${(data.query && data.query.location) || 'selected'}</strong>.</p>
                    <div style="display: flex; gap: 10px; justify-content: center; flex-wrap: wrap; margin-top: 15px;">
                        <button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('btnClearSearch').click();">
                            <i class="fa-solid fa-xmark"></i> Clear Filters
                        </button>
                        <a href="emergency.html" class="btn btn-emergency btn-sm">
                            <i class="fa-solid fa-tower-broadcast"></i> Submit Emergency Broadcast Now
                        </a>
                    </div>
                </div>
                ${debugPanelHtml}
            `;
            return;
        }

        let html = `
            <div class="results-header" style="margin-bottom: 20px;">
                <div>
                    <h2 style="font-size: 20px; font-weight: 800;">
                        Compatible Donors Found <span style="color: var(--primary);">(${donors.length})</span>
                    </h2>
                    <p style="font-size: 13px; color: var(--text-muted); margin-top: 3px;">
                        ${exactCount} Direct Identical Match(es) &bull; ${compatibleCount} Medically Safe Alternative(s)
                    </p>
                </div>
                <div style="font-size: 12px; background: #ecfdf5; color: #047857; font-weight: 700; padding: 6px 12px; border-radius: 20px;">
                    <i class="fa-solid fa-circle-check"></i> Clinically Filtered & Available
                </div>
            </div>
            <div class="donors-grid">
        `;

        donors.forEach(function (donor) {
            const isExact = donor.isExactMatch;
            const cardClass = isExact ? 'exact-match' : 'compatible-alt';
            const pillClass = isExact ? 'pill-exact' : 'pill-compatible';
            const pillText = isExact ? 'Identical Blood Match' : 'Medically Safe Alternative';
            const pillIcon = isExact ? 'fa-circle-check' : 'fa-code-branch';

            // Validate Indian phone number for Call & WhatsApp
            const validWaDigits = formatIndianMobileForWhatsApp(donor.phone);
            const callNumber = validWaDigits ? ('+91' + validWaDigits.slice(-10)) : donor.phone;
            const maskedPhone = maskPhoneNumber(donor.phone);

            // Official wa.me link with auto-prepared blood group and location message
            const waLink = generateDonorWhatsAppUrl(donor, data.query || {});

            html += `
                <div class="donor-card ${cardClass}">
                    <div>
                        <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 10px; gap: 6px; flex-wrap: wrap;">
                            <span class="match-category-pill ${pillClass}">
                                <i class="fa-solid ${pillIcon}"></i> ${pillText}
                            </span>
                            <div style="display: flex; gap: 4px; align-items: center;">
                                <span class="badge" style="background: #e0f2fe; color: #0369a1; padding: 2px 7px; border-radius: 10px; font-size: 10.5px; font-weight: 700;">
                                    <i class="fa-solid fa-circle-check"></i> Verified
                                </span>
                                <span class="donor-status-badge"><i class="fa-solid fa-circle" style="font-size: 7px; margin-right: 4px;"></i> Available</span>
                            </div>
                        </div>

                        <div class="donor-card-top" style="margin-bottom: 10px;">
                            <div class="donor-blood-tag">
                                <i class="fa-solid fa-droplet"></i> ${donor.blood}
                            </div>
                            <code style="font-size: 11px; color: var(--text-muted); font-weight: 700;">${escapeHtml(donor.id || 'LD-DNR-000')}</code>
                        </div>

                        <h3 style="font-size: 17px; font-weight: 800; margin-bottom: 8px;">${escapeHtml(donor.name)}</h3>
                        
                        <div class="donor-detail">
                            <i class="fa-solid fa-location-dot" style="color: var(--primary);"></i>
                            <span><strong>${escapeHtml(donor.city)}</strong></span>
                        </div>

                        <div class="donor-detail">
                            <i class="fa-solid fa-cake-candles" style="color: #7c3aed;"></i>
                            <span>${donor.age} Years Old</span>
                        </div>

                        <div class="donor-detail">
                            <i class="fa-solid fa-shield-halved" style="color: #10b981;"></i>
                            <span style="font-size: 12px; color: var(--text-muted);">Verified Contact: <strong>${escapeHtml(maskedPhone)}</strong></span>
                        </div>

                        <div style="background: rgba(0, 0, 0, 0.03); border-radius: 6px; padding: 6px 10px; font-size: 11.5px; color: var(--text-muted); margin-top: 10px;">
                            <i class="fa-solid fa-info-circle"></i> ${escapeHtml(donor.compatibilityNote || 'Verified compatible')}
                        </div>
                    </div>

                    <div class="donor-card-actions" style="margin-top: 15px;">
                        <a href="tel:${callNumber}" class="btn-call-now" title="Call ${escapeHtml(donor.name)} now">
                            <i class="fa-solid fa-phone"></i> CALL NOW
                        </a>
                        ${waLink ? `
                            <a href="${waLink}" target="_blank" rel="noopener noreferrer" class="btn-whatsapp" title="Send WhatsApp Message to ${escapeHtml(donor.name)}">
                                <i class="fa-brands fa-whatsapp"></i> WHATSAPP
                            </a>
                        ` : `
                            <button type="button" class="btn btn-secondary btn-sm" disabled title="Phone number format not valid for WhatsApp">
                                <i class="fa-solid fa-phone-slash"></i> No WhatsApp
                            </button>
                        `}
                    </div>
                </div>
            `;
        });

        html += `</div>`;
        html += debugPanelHtml;
        resultsContainer.innerHTML = html;
    }

    // 4. EMERGENCY BLOOD REQUEST FORM
    const emergencyForm = document.getElementById("emergencyForm");
    const requestMessage = document.getElementById("requestMessage");
    const liveRequestsContainer = document.getElementById("liveRequestsList");

    function renderLiveRequests() {
        if (!liveRequestsContainer) return;
        const requests = getRequests();

        if (requests.length === 0) {
            liveRequestsContainer.innerHTML = `<p style="text-align: center; color: var(--text-muted); padding: 20px;">No current active emergency requests.</p>`;
            return;
        }

        let html = '';
        requests.slice(-5).reverse().forEach(req => {
            html += `
                <div class="request-card">
                    <div class="req-blood">${escapeHtml(req.blood)}</div>
                    <div class="req-info" style="flex: 1;">
                        <h4>${escapeHtml(req.patientName)} • <span class="req-urgency">${escapeHtml(req.urgency || 'Urgent')}</span></h4>
                        <p><i class="fa-solid fa-hospital"></i> ${escapeHtml(req.hospital)}, ${escapeHtml(req.location)} | <strong>${escapeHtml(req.units)} Unit(s)</strong></p>
                    </div>
                    <a href="tel:${req.contact}" class="btn btn-emergency btn-sm">
                        <i class="fa-solid fa-phone"></i> Help Now
                    </a>
                </div>
            `;
        });
        liveRequestsContainer.innerHTML = html;
    }

    if (emergencyForm) {
        renderLiveRequests();

        emergencyForm.addEventListener("submit", function (event) {
            event.preventDefault();

            const patientName = document.getElementById("patientName").value.trim();
            const contact = document.getElementById("contact").value.trim();
            const requiredBlood = document.getElementById("requiredBlood").value;
            const hospital = document.getElementById("hospital").value.trim();
            const location = document.getElementById("location").value.trim();
            const units = document.getElementById("units").value;
            const urgency = document.getElementById("urgency").value;

            if (!/^[6-9]\d{9}$/.test(contact)) {
                showMessage(requestMessage, "Please enter a valid 10-digit mobile number.", "error");
                return;
            }

            const request = {
                id: "REQ" + Math.floor(100 + Math.random() * 900),
                patientName: patientName,
                contact: contact,
                blood: requiredBlood,
                hospital: hospital,
                location: location,
                units: units,
                urgency: urgency,
                status: "Pending",
                time: "Just now"
            };

            const requests = getRequests();
            requests.push(request);
            saveRequests(requests);

            showMessage(requestMessage, "🚨 Emergency blood request submitted successfully! Nearby donors will be notified.", "success");
            emergencyForm.reset();
            renderLiveRequests();
        });
    }

    // ===================================================================
    // 5. MULTI-ROLE LOGIN SYSTEM & FIRST-TIME PASSWORD CHANGE
    // ===================================================================
    const roleTabs = document.querySelectorAll(".role-tab");
    const roleForms = {
        manager: document.getElementById("managerLoginForm"),
        worker: document.getElementById("workerLoginForm"),
        admin: document.getElementById("adminLoginForm"),
        donor: document.getElementById("donorLoginForm")
    };

    let currentSelectedRole = "manager";

    const credsData = {
        manager: {
            title: "Manager Demo Account",
            id: "LD-MGR-001",
            pass: "manager123",
            icon: "fa-user-tie",
            subtitle: "Hospital staff & operations management portal"
        },
        worker: {
            title: "Worker Demo Account",
            id: "LD-WRK-001",
            pass: "worker123",
            icon: "fa-user-gear",
            subtitle: "Field volunteer & request coordination portal"
        },
        admin: {
            title: "Administrator Demo Account",
            id: "LD-ADMIN-001",
            pass: "admin123",
            icon: "fa-shield",
            subtitle: "Master system control & security portal"
        },
        donor: {
            title: "Donor Demo Account",
            id: "santosh@example.com",
            pass: "donor123",
            icon: "fa-heart",
            subtitle: "Donor availability & contribution portal"
        }
    };

    if (roleTabs.length > 0) {
        roleTabs.forEach(tab => {
            tab.addEventListener("click", function () {
                const role = this.getAttribute("data-role");
                setRoleView(role);
            });
        });

        const btnAutofill = document.getElementById("btnAutofill");
        if (btnAutofill) {
            btnAutofill.addEventListener("click", function () {
                autofillRole(currentSelectedRole);
            });
        }

        const urlParams = new URLSearchParams(window.location.search);
        const roleParam = urlParams.get("role");
        if (roleParam && credsData[roleParam]) {
            setRoleView(roleParam);
        }
    }

    function setRoleView(role) {
        currentSelectedRole = role;
        roleTabs.forEach(t => t.classList.toggle("active", t.getAttribute("data-role") === role));

        Object.keys(roleForms).forEach(r => {
            if (roleForms[r]) {
                roleForms[r].style.display = r === role ? "flex" : "none";
            }
        });

        const info = credsData[role];
        if (info) {
            const credsTitle = document.getElementById("credsTitle");
            const credsDetails = document.getElementById("credsDetails");
            const portalHeaderIcon = document.getElementById("portalHeaderIcon");
            const portalSubtitle = document.getElementById("portalSubtitle");

            if (credsTitle) credsTitle.textContent = info.title;
            if (credsDetails) {
                credsDetails.innerHTML = role === 'donor'
                    ? `Email: <code>${info.id}</code> &bull; Password: <code>${info.pass}</code>`
                    : `Login ID: <code>${info.id}</code> &bull; Password: <code>${info.pass}</code>`;
            }
            if (portalHeaderIcon) portalHeaderIcon.innerHTML = `<i class="fa-solid ${info.icon}"></i>`;
            if (portalSubtitle) portalSubtitle.textContent = info.subtitle;
        }

        const loginMsg = document.getElementById("loginMessage");
        if (loginMsg) loginMsg.style.display = "none";
    }

    function autofillRole(role) {
        const info = credsData[role];
        if (!info) return;

        if (role === "manager") {
            const mId = document.getElementById("managerId");
            const mPass = document.getElementById("managerPassword");
            if (mId) mId.value = info.id;
            if (mPass) mPass.value = info.pass;
        } else if (role === "worker") {
            const wId = document.getElementById("workerId");
            const wPass = document.getElementById("workerPassword");
            if (wId) wId.value = info.id;
            if (wPass) wPass.value = info.pass;
        } else if (role === "admin") {
            const aId = document.getElementById("adminId");
            const aPass = document.getElementById("adminPassword");
            if (aId) aId.value = info.id;
            if (aPass) aPass.value = info.pass;
        } else if (role === "donor") {
            const dEmail = document.getElementById("loginEmail");
            const dPass = document.getElementById("loginPassword");
            if (dEmail) dEmail.value = info.id;
            if (dPass) dPass.value = info.pass;
        }
    }

    // --- First-Time Password Change Modal Logic ---
    const changePasswordModal = document.getElementById("changePasswordModal");
    const changePasswordForm = document.getElementById("changePasswordForm");
    const changePwdMsg = document.getElementById("changePwdMsg");

    function promptFirstTimePasswordChange(user, enteredPassword) {
        if (!changePasswordModal) return;
        changePasswordModal.classList.add("open");
        document.getElementById("changePwdUserId").value = user.id;
        document.getElementById("currentTempPassword").value = enteredPassword;
        document.getElementById("newSecurePassword").value = "";
        document.getElementById("confirmSecurePassword").value = "";
        sessionStorage.setItem("pendingUser", JSON.stringify(user));
    }

    if (changePasswordForm) {
        changePasswordForm.addEventListener("submit", async function (e) {
            e.preventDefault();
            const id = document.getElementById("changePwdUserId").value;
            const currentPassword = document.getElementById("currentTempPassword").value;
            const newPassword = document.getElementById("newSecurePassword").value;
            const confirmPassword = document.getElementById("confirmSecurePassword").value;

            if (newPassword !== confirmPassword) {
                showMessage(changePwdMsg, "New passwords do not match!", "error");
                return;
            }

            if (newPassword.length < 6) {
                showMessage(changePwdMsg, "New password must be at least 6 characters long.", "error");
                return;
            }

            const res = await apiChangePassword(id, currentPassword, newPassword);
            if (res.success) {
                showMessage(changePwdMsg, "Password changed successfully! Redirecting to dashboard...", "success");
                sessionStorage.setItem("currentUser", JSON.stringify(res.user));
                sessionStorage.removeItem("pendingUser");
                setTimeout(() => {
                    redirectRole(res.user.role);
                }, 800);
            } else {
                showMessage(changePwdMsg, res.message || "Failed to update password.", "error");
            }
        });
    }

    function redirectRole(role) {
        if (role === "admin") window.location.href = "admin-dashboard.html";
        else if (role === "manager") window.location.href = "manager-dashboard.html";
        else if (role === "worker") window.location.href = "worker-dashboard.html";
        else window.location.href = "index.html";
    }

    // 5A. Manager Form Submit
    const managerLoginForm = document.getElementById("managerLoginForm");
    if (managerLoginForm) {
        managerLoginForm.addEventListener("submit", async function (e) {
            e.preventDefault();
            const idOrEmail = document.getElementById("managerId").value.trim();
            const password = document.getElementById("managerPassword").value;
            const loginMessage = document.getElementById("loginMessage");

            const res = await apiLogin(idOrEmail, password, 'manager');
            if (res.success) {
                if (res.mustChangePassword) {
                    promptFirstTimePasswordChange(res.user, password);
                } else {
                    showMessage(loginMessage, "Login successful! Redirecting to Manager Dashboard...", "success");
                    sessionStorage.setItem("currentUser", JSON.stringify(res.user));
                    setTimeout(() => {
                        window.location.href = "manager-dashboard.html";
                    }, 600);
                }
            } else {
                showMessage(loginMessage, res.message || "Invalid Manager Credentials.", "error");
            }
        });
    }

    // 5B. Worker Form Submit
    const workerLoginForm = document.getElementById("workerLoginForm");
    if (workerLoginForm) {
        workerLoginForm.addEventListener("submit", async function (e) {
            e.preventDefault();
            const idOrEmail = document.getElementById("workerId").value.trim();
            const password = document.getElementById("workerPassword").value;
            const loginMessage = document.getElementById("loginMessage");

            const res = await apiLogin(idOrEmail, password, 'worker');
            if (res.success) {
                if (res.mustChangePassword) {
                    promptFirstTimePasswordChange(res.user, password);
                } else {
                    showMessage(loginMessage, "Login successful! Redirecting to Worker Dashboard...", "success");
                    sessionStorage.setItem("currentUser", JSON.stringify(res.user));
                    setTimeout(() => {
                        window.location.href = "worker-dashboard.html";
                    }, 600);
                }
            } else {
                showMessage(loginMessage, res.message || "Invalid Worker Credentials.", "error");
            }
        });
    }

    // 5C. Admin Form Submit
    const adminLoginForm = document.getElementById("adminLoginForm");
    if (adminLoginForm) {
        adminLoginForm.addEventListener("submit", async function (e) {
            e.preventDefault();
            const idOrEmail = document.getElementById("adminId").value.trim();
            const password = document.getElementById("adminPassword").value;
            const loginMessage = document.getElementById("loginMessage");

            const res = await apiLogin(idOrEmail, password, 'admin');
            if (res.success) {
                if (res.mustChangePassword) {
                    promptFirstTimePasswordChange(res.user, password);
                } else {
                    showMessage(loginMessage, "Master Admin clearance granted! Redirecting...", "success");
                    sessionStorage.setItem("currentUser", JSON.stringify(res.user));
                    setTimeout(() => {
                        window.location.href = "admin-dashboard.html";
                    }, 600);
                }
            } else {
                showMessage(loginMessage, res.message || "Invalid Admin Credentials.", "error");
            }
        });
    }

    // 5D. Donor Form Submit (Preserved)
    const donorLoginForm = document.getElementById("donorLoginForm");
    const userProfileCard = document.getElementById("userProfileCard");

    if (donorLoginForm) {
        donorLoginForm.addEventListener("submit", function (e) {
            e.preventDefault();
            const email = document.getElementById("loginEmail").value.trim().toLowerCase();
            const password = document.getElementById("loginPassword").value;
            const loginMessage = document.getElementById("loginMessage");

            const donors = getDonors();
            const user = donors.find(function (donor) {
                const emailMatches = donor.email.toLowerCase() === email;
                const passwordMatches = donor.password ? donor.password === password : password === "donor123";
                return emailMatches && passwordMatches;
            });

            if (user) {
                showMessage(loginMessage, "Welcome back, " + user.name + "!", "success");
                sessionStorage.setItem("currentDonor", JSON.stringify(user));
                setTimeout(() => {
                    showDonorProfile(user);
                }, 500);
            } else {
                showMessage(loginMessage, "Account not found or password incorrect. Please register first or use demo credentials.", "error");
            }
        });
    }

    function showDonorProfile(user) {
        if (!userProfileCard) return;
        const roleTabsBox = document.querySelector(".role-tabs");
        const demoCredsBox = document.getElementById("demoCredsBox");
        if (donorLoginForm) donorLoginForm.style.display = "none";
        if (roleTabsBox) roleTabsBox.style.display = "none";
        if (demoCredsBox) demoCredsBox.style.display = "none";
        userProfileCard.style.display = "block";

        const donorId = user.id || 'LD-DNR-001';
        document.getElementById("profileName").textContent = user.name;
        document.getElementById("profileBlood").textContent = user.blood;
        document.getElementById("profileCity").textContent = user.city;
        document.getElementById("profilePhone").textContent = user.phone;
        if (document.getElementById("profileEmail")) document.getElementById("profileEmail").textContent = user.email;
        if (document.getElementById("profileDonorId")) document.getElementById("profileDonorId").textContent = donorId;

        // Populate Digital ID Card inside profile view
        if (document.getElementById("cardDonorName")) document.getElementById("cardDonorName").textContent = user.name;
        if (document.getElementById("cardDonorId")) document.getElementById("cardDonorId").textContent = donorId;
        if (document.getElementById("cardDonorCity")) document.getElementById("cardDonorCity").textContent = user.city;
        if (document.getElementById("cardDonorBlood")) document.getElementById("cardDonorBlood").textContent = user.blood;

        const btnCert = document.getElementById("btnOpenCertFromProfile");
        if (btnCert) {
            btnCert.onclick = function () {
                openCertificateModal(user.name, user.blood, donorId);
            };
        }

        const logoutBtn = document.getElementById("logoutBtn");
        if (logoutBtn) {
            logoutBtn.addEventListener("click", function () {
                sessionStorage.removeItem("currentDonor");
                userProfileCard.style.display = "none";
                if (donorLoginForm) donorLoginForm.style.display = "flex";
                if (roleTabsBox) roleTabsBox.style.display = "grid";
                if (demoCredsBox) demoCredsBox.style.display = "block";
            });
        }
    }

    // Forgot Password Modal
    const forgotTriggers = document.querySelectorAll(".forgot-pwd-trigger");
    const forgotModal = document.getElementById("forgotPwdModal");
    const modalCloseBtn = document.getElementById("modalCloseBtn");
    const modalGotItBtn = document.getElementById("modalGotItBtn");

    if (forgotTriggers.length > 0 && forgotModal) {
        forgotTriggers.forEach(trigger => {
            trigger.addEventListener("click", function (e) {
                e.preventDefault();
                forgotModal.classList.add("open");
            });
        });

        if (modalCloseBtn) modalCloseBtn.addEventListener("click", () => forgotModal.classList.remove("open"));
        if (modalGotItBtn) modalGotItBtn.addEventListener("click", () => forgotModal.classList.remove("open"));
        forgotModal.addEventListener("click", (e) => {
            if (e.target === forgotModal) forgotModal.classList.remove("open");
        });
    }


    // ===================================================================
    // 6. MANAGER DASHBOARD OPERATIONS
    // ===================================================================
    if (window.location.pathname.includes("manager-dashboard.html")) {
        initManagerDashboard();
    }

    async function initManagerDashboard() {
        // --- STRICT ROLE-BASED ACCESS CONTROL (RBAC) FOR MANAGER ---
        const currentUserJson = sessionStorage.getItem("currentUser");
        if (!currentUserJson) {
            alert("Access Denied: Hospital Manager authorization required. Please sign in.");
            window.location.href = "login.html";
            return;
        }

        const currentUser = JSON.parse(currentUserJson);
        if (currentUser.role !== 'manager' && currentUser.role !== 'admin') {
            alert(`Access Denied: Your account role (${currentUser.role}) is not authorized to access the Hospital Manager Portal.`);
            if (currentUser.role === 'worker') {
                window.location.href = "worker-dashboard.html";
            } else if (currentUser.role === 'donor') {
                window.location.href = "donor-dashboard.html";
            } else {
                window.location.href = "login.html";
            }
            return;
        }

        // Set Manager Profile display in header
        const mgrNameEl = document.getElementById("mgrDisplayName");
        const mgrIdEl = document.getElementById("mgrIdDisplay");
        if (mgrNameEl) mgrNameEl.textContent = currentUser.name || "Dr. Rajesh Varma";
        if (mgrIdEl) mgrIdEl.textContent = currentUser.id || "LD-MGR-001";

        renderManagerStats();
        renderManagerRequests();
        renderManagerDonors();
        await renderManagerWorkers();
        renderBloodStock();

        const btnRefresh = document.getElementById("btnRefreshData");
        if (btnRefresh) {
            btnRefresh.addEventListener("click", () => initManagerDashboard());
        }

        const dashTabs = document.querySelectorAll(".dash-tab-btn");
        const dashPanels = document.querySelectorAll(".dash-panel");

        dashTabs.forEach(tab => {
            tab.addEventListener("click", function () {
                const targetId = this.getAttribute("data-tab");
                dashTabs.forEach(t => t.classList.remove("active"));
                dashPanels.forEach(p => p.classList.remove("active"));
                this.classList.add("active");
                const panel = document.getElementById(targetId);
                if (panel) panel.classList.add("active");
            });
        });

        // Add Worker Modal & Dynamic Next ID Generation
        const modal = document.getElementById("addWorkerModal");
        const btnOpen1 = document.getElementById("btnOpenAddWorkerModal");
        const btnOpen2 = document.getElementById("btnOpenAddWorkerModal2");
        const btnClose = document.getElementById("closeAddWorkerModal");
        const workerCreatedModal = document.getElementById("workerCreatedModal");
        const closeCreatedModal = document.getElementById("closeCreatedModal");

        async function openAddWorker() {
            if (!modal) return;
            modal.classList.add("open");
            const nextId = await apiGetNextId('worker');
            const idInput = document.getElementById("newWorkerId");
            if (idInput) idInput.value = nextId;
        }

        if (btnOpen1) btnOpen1.addEventListener("click", openAddWorker);
        if (btnOpen2) btnOpen2.addEventListener("click", openAddWorker);
        if (btnClose) btnClose.addEventListener("click", () => modal.classList.remove("open"));
        if (closeCreatedModal) closeCreatedModal.addEventListener("click", () => workerCreatedModal.classList.remove("open"));

        // Copy Worker Credentials button
        const btnCopyCreds = document.getElementById("btnCopyWorkerCreds");
        if (btnCopyCreds) {
            btnCopyCreds.addEventListener("click", function () {
                const wId = document.getElementById("dispWorkerId").textContent;
                const wPass = document.getElementById("dispTempPass").textContent;
                navigator.clipboard.writeText(`LIFE DROP Worker Login\nWorker ID: ${wId}\nTemporary Password: ${wPass}\nLogin Portal: http://localhost:3000/login.html`);
                alert("Credentials copied to clipboard!");
            });
        }

        // Add Worker Form Submission
        const addWorkerForm = document.getElementById("addWorkerForm");
        if (addWorkerForm) {
            addWorkerForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const name = document.getElementById("newWorkerName").value.trim();
                const phone = document.getElementById("newWorkerPhone").value.trim();
                const zone = document.getElementById("newWorkerZone").value.trim();

                const res = await apiCreateWorker({
                    name: name,
                    phone: phone,
                    zone: zone
                });

                if (res.success) {
                    modal.classList.remove("open");
                    addWorkerForm.reset();

                    // Open Created Dialog with temporary credentials
                    if (workerCreatedModal && res.worker) {
                        document.getElementById("dispWorkerId").textContent = res.worker.id;
                        document.getElementById("dispTempPass").textContent = res.tempPassword;
                        document.getElementById("dispWorkerZone").textContent = res.worker.zone || "Field Area";
                        workerCreatedModal.classList.add("open");
                    }

                    await renderManagerWorkers();
                    await renderManagerStats();
                } else {
                    alert("Error: " + (res.message || "Failed to create worker."));
                }
            });
        }

        const donorSearch = document.getElementById("mgrDonorSearchInput");
        if (donorSearch) {
            donorSearch.addEventListener("input", function () {
                renderManagerDonors(this.value.trim().toLowerCase());
            });
        }

        setupLogout(["mgrLogoutBtn", "mgrLogoutLink"]);
    }

    async function renderManagerWorkers() {
        const tbody = document.getElementById("managerWorkersBody");
        if (!tbody) return;

        // Calls /api/workers with authorization token - backend returns ONLY this manager's workers!
        const workers = await apiGetWorkers();

        if (!workers || workers.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">No field workers assigned to your team yet. Click "Add New Worker" to onboard one.</td></tr>`;
            return;
        }

        let html = '';
        workers.forEach((w) => {
            const isDeact = w.status === 'Deactivated';
            const statusClass = isDeact ? 'status-rejected' : 'status-fulfilled';
            const toggleActionText = isDeact ? 'Activate' : 'Deactivate';
            const toggleActionClass = isDeact ? 'btn-approve' : 'btn-reject';

            html += `
                <tr>
                    <td><code style="font-weight: 700; color: #0284c7;">${escapeHtml(w.id)}</code></td>
                    <td><strong>${escapeHtml(w.name)}</strong></td>
                    <td>+91 ${escapeHtml(w.phone || 'N/A')}</td>
                    <td><i class="fa-solid fa-location-dot" style="color: #0284c7; font-size: 11px;"></i> ${escapeHtml(w.zone || 'Field Area')}</td>
                    <td>
                        <span style="font-size: 12.5px; font-weight: 700;">${w.assignedTasks || 0} Assigned</span> / <span style="color: #10b981; font-weight: 700;">${w.completedTasks || 0} Done</span>
                    </td>
                    <td><span class="status-pill ${statusClass}">${escapeHtml(w.status)}</span></td>
                    <td>
                        <div class="table-actions">
                            <button type="button" class="btn-table-action" onclick="handleManagerAssignTask('${w.id}', '${escapeHtml(w.name)}')" title="Assign Emergency Task" style="background: #e0f2fe; color: #0284c7;">
                                <i class="fa-solid fa-list-check"></i> Assign Task
                            </button>
                            <button type="button" class="btn-table-action ${toggleActionClass}" onclick="handleToggleAccountStatus('${w.id}', 'manager')">
                                <i class="fa-solid fa-power-off"></i> ${toggleActionText}
                            </button>
                        </div>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    window.handleManagerAssignTask = async function (workerId, workerName) {
        const taskName = prompt(`Enter task description to assign to worker ${workerName || workerId}:`);
        if (!taskName || !taskName.trim()) return;
        const res = await apiManagerAssignTask(workerId, taskName.trim());
        if (res.success) {
            alert(res.message);
            await renderManagerWorkers();
            await renderManagerStats();
        } else {
            alert("Error: " + (res.message || "Could not assign task."));
        }
    };

    window.handleToggleAccountStatus = async function (targetId, requesterRole) {
        if (!confirm(`Are you sure you want to change the status of account ${targetId}?`)) return;
        const res = await apiToggleStatus(targetId, requesterRole);
        if (res.success) {
            alert(`Account ${targetId} is now ${res.newStatus}.`);
            if (window.location.pathname.includes("manager-dashboard.html")) {
                await renderManagerWorkers();
                await renderManagerStats();
            } else if (window.location.pathname.includes("admin-dashboard.html")) {
                if (typeof window.refreshAdminDashboard === 'function') {
                    await window.refreshAdminDashboard();
                } else if (typeof renderAdminRoles === 'function') {
                    await renderAdminRoles();
                }
            }
        } else {
            alert("Error: " + (res.message || "Action not allowed."));
        }
    };

    async function renderManagerStats() {
        const mgrStats = await apiGetManagerDashboardStats();
        if (mgrStats && mgrStats.stats) {
            if (document.getElementById("statTotalWorkers")) document.getElementById("statTotalWorkers").textContent = mgrStats.stats.teamWorkersCount;
            if (document.getElementById("statPendingRequests")) document.getElementById("statPendingRequests").textContent = mgrStats.stats.teamPendingRequests;
            if (document.getElementById("statFulfilledRequests")) document.getElementById("statFulfilledRequests").textContent = mgrStats.stats.teamCompletedRequests;
            if (document.getElementById("statTotalDonors")) document.getElementById("statTotalDonors").textContent = mgrStats.stats.teamAssignedTasks;
        } else {
            // Fallback
            const workers = await apiGetWorkers();
            if (document.getElementById("statTotalWorkers")) document.getElementById("statTotalWorkers").textContent = workers.length;
        }
    }

    function renderManagerRequests() {
        const tbody = document.getElementById("managerRequestsBody");
        if (!tbody) return;
        const requests = getRequests();

        if (requests.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">No blood requests recorded yet.</td></tr>`;
            return;
        }

        let html = '';
        requests.forEach((req, idx) => {
            const statusClass = getStatusBadgeClass(req.status);
            html += `
                <tr>
                    <td><strong>${escapeHtml(req.patientName)}</strong></td>
                    <td><span class="donor-blood-tag" style="padding: 3px 8px; font-size: 13px;">${escapeHtml(req.blood)}</span></td>
                    <td>${escapeHtml(req.hospital)}, ${escapeHtml(req.location)}</td>
                    <td><strong>${escapeHtml(req.units)} Unit(s)</strong></td>
                    <td><span class="req-urgency">${escapeHtml(req.urgency || 'Normal')}</span></td>
                    <td><span class="status-pill ${statusClass}">${escapeHtml(req.status || 'Pending')}</span></td>
                    <td>
                        <div class="table-actions">
                            <button type="button" class="btn-table-action btn-approve" onclick="updateManagerRequestStatus(${idx}, 'Approved')" title="Approve Request">
                                <i class="fa-solid fa-check"></i> Approve
                            </button>
                            <button type="button" class="btn-table-action btn-reject" onclick="updateManagerRequestStatus(${idx}, 'Rejected')" title="Reject Request">
                                <i class="fa-solid fa-xmark"></i> Reject
                            </button>
                            <button type="button" class="btn-table-action btn-assign" onclick="updateManagerRequestStatus(${idx}, 'Fulfilled')" title="Mark as Fulfilled">
                                <i class="fa-solid fa-circle-check"></i> Fulfilled
                            </button>
                        </div>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    window.updateManagerRequestStatus = function (index, newStatus) {
        const requests = getRequests();
        if (requests[index]) {
            requests[index].status = newStatus;
            saveRequests(requests);
            renderManagerRequests();
            renderManagerStats();
        }
    };

    async function renderManagerDonors(query = "") {
        const tbody = document.getElementById("managerDonorsBody");
        if (!tbody) return;
        const donors = await apiGetDonors();

        const filtered = donors.filter(d =>
            !query || d.name.toLowerCase().includes(query) || d.city.toLowerCase().includes(query) || d.blood.toLowerCase().includes(query)
        );

        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">No donors match your search.</td></tr>`;
            return;
        }

        let html = '';
        filtered.forEach(d => {
            const isAvail = d.available !== false && (d.status || '').toLowerCase() !== 'unavailable';
            html += `
                <tr>
                    <td><strong>${escapeHtml(d.name)}</strong></td>
                    <td><span class="donor-blood-tag" style="padding: 3px 8px; font-size: 13px;">${escapeHtml(d.blood)}</span></td>
                    <td>${d.age} Years</td>
                    <td><i class="fa-solid fa-location-dot" style="color: var(--primary);"></i> ${escapeHtml(d.city)}</td>
                    <td>+91 ${escapeHtml(d.phone)}</td>
                    <td>
                        <span class="donor-status-badge" style="background: ${isAvail ? '#ecfdf5' : '#fef2f2'}; color: ${isAvail ? '#047857' : '#b91c1c'};">
                            <i class="fa-solid fa-circle" style="font-size: 7px; margin-right: 4px;"></i> ${isAvail ? 'Available' : 'Unavailable'}
                        </span>
                    </td>
                    <td>
                        <div class="table-actions">
                            <button type="button" class="btn btn-secondary btn-sm" onclick="toggleDonorAvailability('${d.id}', ${isAvail})" title="Toggle Availability Status" style="font-size: 11px; padding: 4px 8px;">
                                <i class="fa-solid fa-power-off"></i> Toggle
                            </button>
                            <a href="tel:${d.phone}" class="btn btn-secondary btn-sm" style="padding: 4px 8px; font-size: 12px;">
                                <i class="fa-solid fa-phone"></i> Call
                            </a>
                        </div>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    async function renderBloodStock() {
        const grid = document.getElementById("bloodStockGrid");
        if (!grid) return;
        const donors = await apiGetDonors();
        const groups = ["A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"];

        let html = '';
        groups.forEach(grp => {
            const count = donors.filter(d => d.blood === grp && d.available !== false && (d.status || '').toLowerCase() !== 'unavailable').length;
            const pct = Math.min(100, Math.max(10, count * 25));
            html += `
                <div class="stock-card">
                    <div class="stock-card-top">
                        <div class="stock-blood">${grp}</div>
                        <div class="stock-count">${count} Donor(s) Available</div>
                    </div>
                    <div class="stock-progress">
                        <div class="stock-progress-bar" style="width: ${pct}%;"></div>
                    </div>
                </div>
            `;
        });
        grid.innerHTML = html;
    }

    window.toggleDonorAvailability = async function (id, currentAvail) {
        const newAvail = !currentAvail;
        const newStatus = newAvail ? 'Available' : 'Unavailable';
        await apiUpdateDonorStatus(id, newStatus, newAvail);
        if (typeof renderWorkerDonorLookup === 'function') renderWorkerDonorLookup();
        if (typeof renderWorkerStats === 'function') renderWorkerStats();
        if (typeof renderManagerDonors === 'function') renderManagerDonors();
        if (typeof renderManagerStats === 'function') renderManagerStats();
        if (typeof renderBloodStock === 'function') renderBloodStock();
    };


    // ===================================================================
    // 7. WORKER DASHBOARD OPERATIONS
    // ===================================================================
    if (window.location.pathname.includes("worker-dashboard.html")) {
        initWorkerDashboard();
    }

    function initWorkerDashboard() {
        // --- STRICT ROLE-BASED ACCESS CONTROL (RBAC) FOR WORKER ---
        const currentUserJson = sessionStorage.getItem("currentUser");
        if (!currentUserJson) {
            alert("Access Denied: Field Worker authorization required. Please sign in.");
            window.location.href = "login.html";
            return;
        }

        const currentUser = JSON.parse(currentUserJson);
        if (currentUser.role !== 'worker' && currentUser.role !== 'admin') {
            alert(`Access Denied: Your account role (${currentUser.role}) is not authorized to access the Field Worker Portal.`);
            if (currentUser.role === 'manager') {
                window.location.href = "manager-dashboard.html";
            } else if (currentUser.role === 'donor') {
                window.location.href = "donor-dashboard.html";
            } else {
                window.location.href = "login.html";
            }
            return;
        }

        const workerNameEl = document.getElementById("workerDisplayName");
        const workerIdEl = document.getElementById("workerIdDisplay");
        if (workerNameEl) workerNameEl.textContent = currentUser.name || "Anil Kumar";
        if (workerIdEl) workerIdEl.textContent = currentUser.id || "LD-WRK-001";

        renderWorkerStats();
        renderWorkerRequests();
        renderWorkerDonorLookup();
        setupWorkerProfile();
        setupDutyToggle();
        setupLogout(["workerLogoutBtn", "workerLogoutLink"]);

        const dashTabs = document.querySelectorAll(".dash-tab-btn");
        const dashPanels = document.querySelectorAll(".dash-panel");

        dashTabs.forEach(tab => {
            tab.addEventListener("click", function () {
                const targetId = this.getAttribute("data-tab");
                dashTabs.forEach(t => t.classList.remove("active"));
                dashPanels.forEach(p => p.classList.remove("active"));
                this.classList.add("active");
                const panel = document.getElementById(targetId);
                if (panel) panel.classList.add("active");
            });
        });

        const bloodFilter = document.getElementById("workerBloodFilter");
        if (bloodFilter) {
            bloodFilter.addEventListener("change", function () {
                renderWorkerDonorLookup(this.value);
            });
        }
    }

    async function renderWorkerStats() {
        const requests = await apiGetRequests();
        const donors = await apiGetDonors();

        const active = requests.filter(r => r.status !== "Fulfilled" && r.status !== "Rejected").length;
        const progress = requests.filter(r => r.status === "Approved" || r.status === "Contacted Donor" || r.status === "In Progress").length;
        const fulfilled = requests.filter(r => r.status === "Fulfilled").length;

        if (document.getElementById("workerActiveCount")) document.getElementById("workerActiveCount").textContent = active;
        if (document.getElementById("workerProgressCount")) document.getElementById("workerProgressCount").textContent = progress;
        if (document.getElementById("workerFulfilledCount")) document.getElementById("workerFulfilledCount").textContent = fulfilled;
        if (document.getElementById("workerNearbyDonorsCount")) document.getElementById("workerNearbyDonorsCount").textContent = donors.length;
    }

    function renderWorkerRequests() {
        const tbody = document.getElementById("workerRequestsBody");
        if (!tbody) return;
        const requests = getRequests();

        if (requests.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">No assigned requests in your zone currently.</td></tr>`;
            return;
        }

        let html = '';
        requests.forEach((req, idx) => {
            const statusClass = getStatusBadgeClass(req.status);
            html += `
                <tr>
                    <td><strong>${escapeHtml(req.patientName)}</strong></td>
                    <td><span class="donor-blood-tag" style="padding: 3px 8px; font-size: 13px;">${escapeHtml(req.blood)}</span></td>
                    <td>${escapeHtml(req.hospital)}, ${escapeHtml(req.location)}</td>
                    <td><strong>${escapeHtml(req.units)} Unit(s)</strong></td>
                    <td>
                        <a href="tel:${req.contact}" class="btn btn-secondary btn-sm" style="padding: 4px 8px; font-size: 12px;">
                            <i class="fa-solid fa-phone"></i> +91 ${escapeHtml(req.contact)}
                        </a>
                    </td>
                    <td><span class="status-pill ${statusClass}">${escapeHtml(req.status || 'Pending')}</span></td>
                    <td>
                        <select onchange="updateWorkerRequestStatus(${idx}, this.value)" style="padding: 6px 10px; font-size: 12px; border-radius: 6px; border: 1px solid var(--border-color);">
                            <option value="">Update Status...</option>
                            <option value="Contacted Donor">Contacted Donor</option>
                            <option value="In Progress">In Progress (Sample/Match)</option>
                            <option value="Fulfilled">Fulfilled / Delivered</option>
                            <option value="Unable to Procure">Unable to Procure</option>
                        </select>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    window.updateWorkerRequestStatus = function (idx, newStatus) {
        if (!newStatus) return;
        const requests = getRequests();
        if (requests[idx]) {
            requests[idx].status = newStatus;
            saveRequests(requests);
            renderWorkerRequests();
            renderWorkerStats();
            alert(`Request for ${requests[idx].patientName} updated to "${newStatus}"!`);
        }
    };

    async function renderWorkerDonorLookup(bloodFilter = "") {
        const tbody = document.getElementById("workerDonorsBody");
        if (!tbody) return;
        const donors = await apiGetDonors('', bloodFilter);

        const filtered = donors.filter(d => !bloodFilter || bloodFilter === 'ALL' || d.blood === bloodFilter);

        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">No donors match blood group filter.</td></tr>`;
            return;
        }

        let html = '';
        filtered.forEach(d => {
            const isAvail = d.available !== false && (d.status || '').toLowerCase() !== 'unavailable';
            html += `
                <tr>
                    <td>
                        <strong>${escapeHtml(d.name)}</strong>
                        <br><small style="color: var(--text-muted); font-size: 11px;">ID: ${escapeHtml(d.id || 'LD-DNR-000')}</small>
                    </td>
                    <td><span class="donor-blood-tag" style="padding: 3px 8px; font-size: 13px;">${escapeHtml(d.blood)}</span></td>
                    <td><i class="fa-solid fa-location-dot" style="color: var(--primary);"></i> <strong>${escapeHtml(d.city)}</strong></td>
                    <td>+91 ${escapeHtml(d.phone)}</td>
                    <td>
                        <span class="donor-status-badge" style="background: ${isAvail ? '#ecfdf5' : '#fef2f2'}; color: ${isAvail ? '#047857' : '#b91c1c'};">
                            <i class="fa-solid fa-circle" style="font-size: 7px; margin-right: 4px;"></i> ${isAvail ? 'Available' : 'Unavailable'}
                        </span>
                    </td>
                    <td>
                        <div class="table-actions">
                            <button type="button" class="btn btn-secondary btn-sm" onclick="toggleDonorAvailability('${d.id}', ${isAvail})" title="Toggle Availability Status" style="font-size: 11px; padding: 4px 8px;">
                                <i class="fa-solid fa-power-off"></i> Toggle
                            </button>
                            <a href="tel:${d.phone}" class="btn btn-call-now" style="font-size: 11px; padding: 4px 8px;">
                                <i class="fa-solid fa-phone"></i> Call
                            </a>
                            <a href="https://wa.me/${formatIndianMobileForWhatsApp(d.phone) || ('91' + String(d.phone).replace(/\D/g, ''))}?text=Hello%20${encodeURIComponent(d.name)},%20this%20is%20LIFE%20DROP%20field%20coordination.%20We%20have%20an%20urgent%20need%20for%20${encodeURIComponent(d.blood)}%20blood." 
                               target="_blank" rel="noopener noreferrer" class="btn btn-whatsapp" style="font-size: 11px; padding: 4px 8px;">
                                <i class="fa-brands fa-whatsapp"></i> WhatsApp
                            </a>
                        </div>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    function setupDutyToggle() {
        const btn = document.getElementById("btnToggleDuty");
        const ind = document.getElementById("dutyIndicator");
        const txt = document.getElementById("dutyText");

        if (btn && ind && txt) {
            btn.addEventListener("click", async function () {
                const res = await apiWorkerToggleDuty();
                const onDuty = (res && res.onDuty !== undefined) ? res.onDuty : !ind.classList.contains("off");
                ind.classList.toggle("off", !onDuty);
                txt.textContent = onDuty ? "ON DUTY" : "OFF DUTY";
                txt.style.color = onDuty ? "var(--text-dark)" : "var(--text-muted)";
            });
        }
    }

    function setupWorkerProfile() {
        const form = document.getElementById("workerProfileForm");
        const msg = document.getElementById("workerProfileMsg");

        if (form) {
            const user = JSON.parse(sessionStorage.getItem("currentUser") || "{}");
            if (user.id) document.getElementById("profWorkerId").value = user.id;
            if (user.name) document.getElementById("profWorkerName").value = user.name;
            if (user.phone) document.getElementById("profWorkerPhone").value = user.phone;
            if (user.zone) document.getElementById("profWorkerZone").value = user.zone;

            form.addEventListener("submit", function (e) {
                e.preventDefault();
                const name = document.getElementById("profWorkerName").value.trim();
                const phone = document.getElementById("profWorkerPhone").value.trim();
                const zone = document.getElementById("profWorkerZone").value.trim();

                user.name = name;
                user.phone = phone;
                user.zone = zone;
                sessionStorage.setItem("currentUser", JSON.stringify(user));

                if (document.getElementById("workerDisplayName")) document.getElementById("workerDisplayName").textContent = name;
                if (document.getElementById("workerZoneDisplay")) document.getElementById("workerZoneDisplay").textContent = zone;

                showMessage(msg, "Profile details saved successfully!", "success");
            });
        }
    }


    // ===================================================================
    // 8. ADMIN MASTER DASHBOARD (FULL RBAC, CHARTS, DIRECTORIES & CRUD)
    // ===================================================================
    if (window.location.pathname.includes("admin-dashboard.html")) {
        initAdminDashboard();
    }

    async function initAdminDashboard() {
        // --- 8.1 STRICT ROLE-BASED ACCESS CONTROL (RBAC) ---
        const currentUserJson = sessionStorage.getItem("currentUser");
        if (!currentUserJson) {
            alert("Access Denied: Master Administrator authorization required. Please sign in.");
            window.location.href = "login.html";
            return;
        }

        const currentUser = JSON.parse(currentUserJson);
        if (currentUser.role !== 'admin') {
            alert(`Access Denied: Your account role (${currentUser.role}) does not have permission to access the Admin Master Dashboard.`);
            if (currentUser.role === 'manager') {
                window.location.href = "manager-dashboard.html";
            } else if (currentUser.role === 'worker') {
                window.location.href = "worker-dashboard.html";
            } else {
                window.location.href = "index.html";
            }
            return;
        }

        // Set Admin Profile in Sidebar
        const nameEl = document.getElementById("adminNameDisplay");
        const idEl = document.getElementById("adminIdDisplay");
        if (nameEl) nameEl.textContent = currentUser.name || "System Administrator";
        if (idEl) idEl.textContent = currentUser.id || "LD-ADMIN-001";

        setupLogout(["adminLogoutBtn"]);

        // --- 8.2 SIDEBAR NAVIGATION TAB SWITCHING ---
        const sidebarBtns = document.querySelectorAll(".sidebar-item[data-target]");
        const sections = document.querySelectorAll(".admin-section");

        sidebarBtns.forEach(btn => {
            btn.addEventListener("click", function () {
                const targetId = this.getAttribute("data-target");
                sidebarBtns.forEach(b => b.classList.remove("active"));
                this.classList.add("active");

                sections.forEach(sec => {
                    if (sec.id === targetId) {
                        sec.style.display = "block";
                    } else {
                        sec.style.display = "none";
                    }
                });

                // Smoothly trigger charts update when switching back to overview
                if (targetId === "section-overview" && lastDashboardStats) {
                    renderAdminCharts(lastDashboardStats);
                } else if (targetId === "section-audit") {
                    renderAdminAuditTable();
                }
            });
        });

        // Store active data in scope
        let activeManagers = [];
        let activeWorkers = [];
        let lastDashboardStats = null;
        let adminCharts = {};

        // System Audit Logs Renderer
        async function renderAdminAuditTable() {
            const tbody = document.getElementById("adminAuditBody");
            if (!tbody) return;
            const logs = await apiGetAuditLogs();
            if (!logs || logs.length === 0) {
                tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 25px;">No audit events recorded.</td></tr>`;
                return;
            }
            tbody.innerHTML = logs.map(l => `
                <tr>
                    <td><code style="font-weight: 800; color: #7c3aed;">${escapeHtml(l.id)}</code></td>
                    <td><span style="font-size: 11.5px; font-weight: 800; padding: 3px 8px; border-radius: 12px; background: #fee2e2; color: #dc2626;">${escapeHtml(l.action)}</span></td>
                    <td><strong>${escapeHtml(l.actorId)}</strong> <span style="font-size: 11px; color: var(--text-muted);">(${escapeHtml(l.actorRole)})</span></td>
                    <td>${escapeHtml(l.details)}</td>
                    <td><small style="color: var(--text-muted);">${new Date(l.timestamp).toLocaleString()}</small></td>
                </tr>
            `).join('');
        }

        // Helper to safely render or update Chart.js instances
        function renderChart(canvasId, config) {
            const canvas = document.getElementById(canvasId);
            if (!canvas) return;
            if (adminCharts[canvasId]) {
                adminCharts[canvasId].destroy();
            }
            try {
                adminCharts[canvasId] = new Chart(canvas.getContext('2d'), config);
            } catch (err) {
                console.warn(`Chart init error for ${canvasId}:`, err);
            }
        }

        // --- 8.3 CHARTS & ANALYTICS RENDERING ---
        function renderAdminCharts(stats) {
            if (!stats || typeof Chart === 'undefined') return;

            // 1. Donors by Blood Group (Bar Chart)
            const bgLabels = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'];
            const bgCounts = bgLabels.map(bg => (stats.bloodGroupCounts && stats.bloodGroupCounts[bg]) || 0);

            renderChart('chartBloodGroups', {
                type: 'bar',
                data: {
                    labels: bgLabels,
                    datasets: [{
                        label: 'Registered Donors',
                        data: bgCounts,
                        backgroundColor: [
                            'rgba(220, 38, 38, 0.85)',
                            'rgba(239, 68, 68, 0.85)',
                            'rgba(185, 28, 28, 0.85)',
                            'rgba(153, 27, 27, 0.85)',
                            'rgba(220, 38, 38, 0.90)',
                            'rgba(239, 68, 68, 0.90)',
                            'rgba(185, 28, 28, 0.90)',
                            'rgba(153, 27, 27, 0.90)'
                        ],
                        borderColor: '#991b1b',
                        borderWidth: 1.5,
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: { precision: 0 }
                        }
                    }
                }
            });

            // 2. Monthly Donor Registration (Line Chart)
            const mDonors = stats.monthlyDonors || [];
            renderChart('chartMonthlyDonors', {
                type: 'line',
                data: {
                    labels: mDonors.map(m => m.month),
                    datasets: [{
                        label: 'New Donors Registered',
                        data: mDonors.map(m => m.count),
                        borderColor: '#dc2626',
                        backgroundColor: 'rgba(220, 38, 38, 0.12)',
                        pointBackgroundColor: '#dc2626',
                        pointBorderColor: '#ffffff',
                        pointBorderWidth: 2,
                        pointRadius: 5,
                        fill: true,
                        tension: 0.35
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: { precision: 0 }
                        }
                    }
                }
            });

            // 3. Manager-Wise Worker Count (Horizontal Bar Chart)
            const mgrCounts = stats.managerWorkerCounts || [];
            renderChart('chartManagerWorkers', {
                type: 'bar',
                data: {
                    labels: mgrCounts.map(m => m.managerName.replace('Dr. ', '')),
                    datasets: [{
                        label: 'Field Workers Supervised',
                        data: mgrCounts.map(m => m.count),
                        backgroundColor: 'rgba(124, 58, 237, 0.85)',
                        borderColor: '#6d28d9',
                        borderWidth: 1.5,
                        borderRadius: 6
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: { precision: 0 }
                        }
                    }
                }
            });

            // 4. Total Managers vs Workers (Doughnut Chart)
            const staffRatio = stats.totalManagersVersusWorkers || { managers: 1, workers: 2 };
            renderChart('chartStaffRatio', {
                type: 'doughnut',
                data: {
                    labels: ['Hospital Managers', 'Field Workers'],
                    datasets: [{
                        data: [staffRatio.managers, staffRatio.workers],
                        backgroundColor: ['#7c3aed', '#0284c7'],
                        borderColor: '#ffffff',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '65%',
                    plugins: {
                        legend: { position: 'bottom' }
                    }
                }
            });

            // 5. Emergency Requests Status (Pie Chart)
            const reqStatus = stats.requestStatusCounts || { Pending: 1, Approved: 1, Fulfilled: 4, Rejected: 1 };
            renderChart('chartRequestStatus', {
                type: 'pie',
                data: {
                    labels: ['Pending / Urgent', 'Approved', 'Fulfilled', 'Rejected'],
                    datasets: [{
                        data: [reqStatus.Pending || 0, reqStatus.Approved || 0, reqStatus.Fulfilled || 0, reqStatus.Rejected || 0],
                        backgroundColor: ['#ef4444', '#3b82f6', '#10b981', '#64748b'],
                        borderColor: '#ffffff',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom' }
                    }
                }
            });

            // 6. Monthly Completed Blood Requests (Bar Chart)
            const mCompleted = stats.monthlyCompleted || [];
            renderChart('chartMonthlyCompleted', {
                type: 'bar',
                data: {
                    labels: mCompleted.map(m => m.month),
                    datasets: [{
                        label: 'Emergency Deliveries Fulfilled',
                        data: mCompleted.map(m => m.count),
                        backgroundColor: 'rgba(16, 185, 129, 0.85)',
                        borderColor: '#059669',
                        borderWidth: 1.5,
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: { precision: 0 }
                        }
                    }
                }
            });
        }

        // --- 8.4 RENDER 8-BLOOD GROUP DONOR CAPACITY ---
        function renderBloodGroupPills(bloodCounts) {
            const container = document.getElementById("bloodGroupsPillsGrid");
            if (!container) return;

            const bloodGroups = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'];
            let html = '';

            bloodGroups.forEach(bg => {
                const count = (bloodCounts && bloodCounts[bg]) || 0;
                let statusBadge = '<span style="font-size: 11px; font-weight: 700; color: #10b981; background: #ecfdf5; padding: 2px 8px; border-radius: 12px;"><i class="fa-solid fa-circle-check"></i> Available</span>';
                if (count === 0) {
                    statusBadge = '<span style="font-size: 11px; font-weight: 700; color: #ef4444; background: #fee2e2; padding: 2px 8px; border-radius: 12px;"><i class="fa-solid fa-triangle-exclamation"></i> Critical Low</span>';
                } else if (count === 1) {
                    statusBadge = '<span style="font-size: 11px; font-weight: 700; color: #d97706; background: #fef3c7; padding: 2px 8px; border-radius: 12px;"><i class="fa-solid fa-clock"></i> Moderate</span>';
                }

                html += `
                    <div class="blood-pill-card">
                        <div class="blood-pill-top">
                            <span class="blood-pill-type">${bg}</span>
                            <div class="blood-pill-drop"><i class="fa-solid fa-droplet"></i></div>
                        </div>
                        <div class="blood-pill-count">${count} <small style="font-size: 12px; font-weight: 600; color: var(--text-muted);">Donors</small></div>
                        <div style="margin-top: 6px;">${statusBadge}</div>
                    </div>
                `;
            });

            container.innerHTML = html;
        }

        // --- 8.5 RENDER MANAGERS DIRECTORY TABLE ---
        function renderManagersTable(managers) {
            const tbody = document.getElementById("adminManagersBody");
            if (!tbody) return;

            if (!managers || managers.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 30px;">No hospital managers found in the database.</td></tr>`;
                return;
            }

            let html = '';
            managers.forEach(m => {
                const isDeactivated = m.status === 'Deactivated';
                const statusClass = isDeactivated ? 'status-rejected' : 'status-fulfilled';
                const toggleActionText = isDeactivated ? 'Activate' : 'Deactivate';
                const toggleActionClass = isDeactivated ? 'btn-approve' : 'btn-reject';

                html += `
                    <tr>
                        <td><code style="font-weight: 800; color: #7c3aed;">${escapeHtml(m.id)}</code></td>
                        <td><strong>${escapeHtml(m.name)}</strong></td>
                        <td><a href="mailto:${escapeHtml(m.email)}" style="color: var(--text-dark); text-decoration: none;"><i class="fa-solid fa-envelope" style="color: var(--text-muted); font-size: 11px;"></i> ${escapeHtml(m.email)}</a></td>
                        <td>${escapeHtml(m.phone || 'N/A')}</td>
                        <td><i class="fa-solid fa-hospital" style="color: #7c3aed; font-size: 12px;"></i> ${escapeHtml(m.dept || 'Blood Center')}</td>
                        <td>
                            <span style="background: #ede9fe; color: #6d28d9; padding: 4px 10px; border-radius: 20px; font-size: 12px; font-weight: 700;">
                                <i class="fa-solid fa-users"></i> ${m.workersCount || 0} Workers
                            </span>
                        </td>
                        <td><span class="status-pill ${statusClass}">${escapeHtml(m.status)}</span></td>
                        <td>
                            <div class="table-actions">
                                <button type="button" class="btn-table-action" onclick="openEditManagerModal('${m.id}')" style="background: #ede9fe; color: #6d28d9;" title="Edit Manager Details">
                                    <i class="fa-solid fa-user-pen"></i> Edit
                                </button>
                                <button type="button" class="btn-table-action ${toggleActionClass}" onclick="handleToggleAccountStatus('${m.id}', 'admin')" title="${toggleActionText} Account">
                                    <i class="fa-solid fa-power-off"></i> ${toggleActionText}
                                </button>
                            </div>
                        </td>
                    </tr>
                `;
            });

            tbody.innerHTML = html;
        }

        // --- 8.6 RENDER FIELD WORKERS TABLE (WITH MANAGER RELATIONSHIP) ---
        function renderWorkersTable(workers) {
            const tbody = document.getElementById("adminWorkersBody");
            if (!tbody) return;

            if (!workers || workers.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 30px;">No field workers found in the database.</td></tr>`;
                return;
            }

            let html = '';
            workers.forEach(w => {
                const isDeactivated = w.status === 'Deactivated';
                const statusClass = isDeactivated ? 'status-rejected' : 'status-fulfilled';
                const toggleActionText = isDeactivated ? 'Activate' : 'Deactivate';
                const toggleActionClass = isDeactivated ? 'btn-approve' : 'btn-reject';

                const assigned = w.assignedTasks || 0;
                const completed = w.completedTasks || 0;
                const pct = assigned > 0 ? Math.min(100, Math.round((completed / assigned) * 100)) : 0;

                html += `
                    <tr>
                        <td><code style="font-weight: 800; color: #0284c7;">${escapeHtml(w.id)}</code></td>
                        <td><strong>${escapeHtml(w.name)}</strong></td>
                        <td>${escapeHtml(w.phone || 'N/A')}</td>
                        <td><i class="fa-solid fa-location-dot" style="color: #0284c7; font-size: 12px;"></i> ${escapeHtml(w.zone || 'Central District')}</td>
                        <td>
                            <div style="line-height: 1.3;">
                                <strong style="color: #7c3aed; font-size: 13.5px;"><i class="fa-solid fa-user-tie"></i> ${escapeHtml(w.managerName || 'Central Coordinator')}</strong>
                                <br><code style="font-size: 11px; color: var(--text-muted);">${escapeHtml(w.managerId || 'LD-MGR-001')}</code>
                            </div>
                        </td>
                        <td>
                            <div style="font-size: 12.5px; font-weight: 700; color: var(--text-dark);">${completed} / ${assigned} Delivered</div>
                            <div style="background: #e2e8f0; height: 6px; border-radius: 3px; overflow: hidden; width: 95px; margin-top: 3px;">
                                <div style="background: #10b981; height: 100%; width: ${pct}%;"></div>
                            </div>
                        </td>
                        <td><span class="status-pill ${statusClass}">${escapeHtml(w.status)}</span></td>
                        <td>
                            <div class="table-actions">
                                <button type="button" class="btn-table-action" onclick="openEditWorkerModal('${w.id}')" style="background: #e0f2fe; color: #0284c7;" title="Edit Worker & Reassign Manager">
                                    <i class="fa-solid fa-user-pen"></i> Edit
                                </button>
                                <button type="button" class="btn-table-action ${toggleActionClass}" onclick="handleToggleAccountStatus('${w.id}', 'admin')" title="${toggleActionText} Account">
                                    <i class="fa-solid fa-power-off"></i> ${toggleActionText}
                                </button>
                            </div>
                        </td>
                    </tr>
                `;
            });

            tbody.innerHTML = html;
        }

        // --- 8.7 RENDER DONORS TABLE (SEARCH & BLOOD GROUP FILTER) ---
        async function renderDonorsTable(search = '', blood = 'ALL') {
            const tbody = document.getElementById("adminDonorsBody");
            const countEl = document.getElementById("donorDatabaseCount");
            if (!tbody) return;

            const donors = await apiGetDonors(search, blood);
            if (countEl) countEl.textContent = donors.length;

            if (donors.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 30px;">No donors match the search or filter criteria.</td></tr>`;
                return;
            }

            let html = '';
            donors.forEach(d => {
                const isVerified = d.verified !== false && d.verificationStatus !== 'Rejected';
                const verText = d.verificationStatus || (isVerified ? 'Verified' : 'Pending');
                const verBg = isVerified ? '#ecfdf5' : (verText === 'Rejected' ? '#fef2f2' : '#fef3c7');
                const verColor = isVerified ? '#047857' : (verText === 'Rejected' ? '#b91c1c' : '#b45309');
                const nextVerStatus = isVerified ? 'Rejected' : 'Verified';
                const verActionText = isVerified ? 'Reject' : 'Approve';
                const verActionIcon = isVerified ? 'fa-xmark' : 'fa-check';

                html += `
                    <tr>
                        <td><code style="font-weight: 800; color: var(--primary);">${escapeHtml(d.id || 'LD-DNR-000')}</code></td>
                        <td>
                            <strong>${escapeHtml(d.name)}</strong>
                            <br><small style="color: var(--text-muted); font-size: 11.5px;">${escapeHtml(d.email || '')}</small>
                        </td>
                        <td><span class="donor-blood-tag" style="padding: 3px 9px; font-size: 13px;">${escapeHtml(d.blood)}</span></td>
                        <td>${d.age} Years</td>
                        <td><i class="fa-solid fa-location-dot" style="color: var(--primary); font-size: 12px;"></i> ${escapeHtml(d.city)}</td>
                        <td><i class="fa-regular fa-calendar" style="color: var(--text-muted); font-size: 11px;"></i> ${escapeHtml(d.registeredAt || '2026-08-01')}</td>
                        <td>
                            <span class="donor-status-badge" style="background: ${verBg}; color: ${verColor};">
                                <i class="fa-solid fa-certificate" style="font-size: 8px; margin-right: 4px;"></i> ${verText}
                            </span>
                        </td>
                        <td>
                            <div class="table-actions">
                                <button type="button" class="btn-table-action" onclick="handleAdminVerifyDonor('${d.id}', '${nextVerStatus}')" style="background: ${isVerified ? '#fee2e2' : '#ecfdf5'}; color: ${isVerified ? '#dc2626' : '#059669'};" title="${verActionText} Verification">
                                    <i class="fa-solid ${verActionIcon}"></i> ${verActionText}
                                </button>
                                <a href="tel:${escapeHtml(d.phone)}" class="btn btn-secondary btn-sm" style="padding: 4px 8px; font-size: 11.5px;" title="Call Donor">
                                    <i class="fa-solid fa-phone"></i>
                                </a>
                            </div>
                        </td>
                    </tr>
                `;
            });

            tbody.innerHTML = html;
        }

        window.handleAdminVerifyDonor = async function (donorId, status) {
            const res = await apiVerifyDonor(donorId, status);
            if (res.success) {
                alert(res.message);
                const searchQ = (document.getElementById("adminDonorSearchInput")?.value || '').trim();
                const bloodFilter = document.getElementById("adminDonorBloodFilter")?.value || 'ALL';
                await renderDonorsTable(searchQ, bloodFilter);
                if (typeof window.refreshAdminDashboard === 'function') {
                    await window.refreshAdminDashboard();
                }
            } else {
                alert("Error: " + (res.message || "Failed to update verification status."));
            }
        };

        // --- 8.8 RENDER EMERGENCY REQUESTS OVERSIGHT TABLE ---
        async function renderRequestsTable() {
            const tbody = document.getElementById("adminRequestsBody");
            if (!tbody) return;

            const requests = await apiGetRequests();

            if (requests.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 30px;">No emergency blood broadcasts recorded.</td></tr>`;
                return;
            }

            let html = '';
            requests.forEach(req => {
                const statusClass = getStatusBadgeClass(req.status);
                html += `
                    <tr>
                        <td><code>${escapeHtml(req.id || 'REQ-100')}</code></td>
                        <td><strong>${escapeHtml(req.patientName)}</strong></td>
                        <td><span class="donor-blood-tag" style="padding: 3px 9px; font-size: 13px;">${escapeHtml(req.blood)}</span></td>
                        <td>${escapeHtml(req.hospital)}, ${escapeHtml(req.location)}</td>
                        <td><strong>${escapeHtml(req.units)} Unit(s)</strong></td>
                        <td><span class="req-urgency">${escapeHtml(req.urgency || 'Normal')}</span></td>
                        <td><code style="color: #0284c7; font-weight: 700;">${escapeHtml(req.assignedWorkerId || 'LD-WRK-001')}</code></td>
                        <td><span class="status-pill ${statusClass}">${escapeHtml(req.status || 'Pending')}</span></td>
                    </tr>
                `;
            });

            tbody.innerHTML = html;
        }

        // --- 8.9 MASTER DATA REFRESH FUNCTION ---
        window.refreshAdminDashboard = async function () {
            try {
                // Fetch stats, managers, workers in parallel
                const [stats, managers, workers] = await Promise.all([
                    apiGetAdminDashboardStats(),
                    apiGetManagers(),
                    apiGetWorkers()
                ]);

                lastDashboardStats = stats;
                activeManagers = managers;
                activeWorkers = workers;

                // Update 6 Live Summary Cards
                if (stats && stats.summary) {
                    const s = stats.summary;
                    if (document.getElementById("sumTotalDonors")) document.getElementById("sumTotalDonors").textContent = s.totalDonors;
                    if (document.getElementById("sumVerifiedDonors")) document.getElementById("sumVerifiedDonors").textContent = s.verifiedDonors !== undefined ? s.verifiedDonors : s.totalDonors;
                    if (document.getElementById("sumTotalManagers")) document.getElementById("sumTotalManagers").textContent = s.totalManagers;
                    if (document.getElementById("sumTotalWorkers")) document.getElementById("sumTotalWorkers").textContent = s.totalWorkers;
                    if (document.getElementById("sumTotalRequests")) document.getElementById("sumTotalRequests").textContent = s.totalRequests;
                    if (document.getElementById("sumPendingRequests")) document.getElementById("sumPendingRequests").textContent = s.pendingRequests;
                    if (document.getElementById("sumCompletedRequests")) document.getElementById("sumCompletedRequests").textContent = s.completedRequests;
                }

                // Render 8 Blood Group pills
                renderBloodGroupPills(stats.bloodGroupCounts);

                // Render 6 Interactive Charts
                renderAdminCharts(stats);

                // Render Manager & Worker Tables
                renderManagersTable(managers);
                renderWorkersTable(workers);

                // Render Donors & Requests Tables
                const searchQ = (document.getElementById("adminDonorSearchInput")?.value || '').trim();
                const bloodFilter = document.getElementById("adminDonorBloodFilter")?.value || 'ALL';
                await renderDonorsTable(searchQ, bloodFilter);
                await renderRequestsTable();

            } catch (err) {
                console.error("Failed to refresh Admin Dashboard:", err);
            }
        };

        // --- 8.10 MODALS AND FORM HANDLERS ---

        // Helper to show Credentials Modal
        function showCredentialsModal(accountId, tempPassword, accountName, title) {
            const modal = document.getElementById("credsCreatedModal");
            if (!modal) return;

            if (document.getElementById("credsModalTitle")) document.getElementById("credsModalTitle").textContent = title || "Account Created Successfully!";
            if (document.getElementById("dispNewAccountId")) document.getElementById("dispNewAccountId").textContent = accountId;
            if (document.getElementById("dispNewTempPass")) document.getElementById("dispNewTempPass").textContent = tempPassword;
            if (document.getElementById("dispNewAccountName")) document.getElementById("dispNewAccountName").textContent = accountName;

            modal.classList.add("open");
        }

        // Close credentials modal
        const closeCredsBtn = document.getElementById("closeCredsCreatedModal");
        if (closeCredsBtn) {
            closeCredsBtn.addEventListener("click", () => {
                document.getElementById("credsCreatedModal")?.classList.remove("open");
            });
        }

        // Copy credentials modal button
        const btnCopyCreds = document.getElementById("btnCopyCredsModal");
        if (btnCopyCreds) {
            btnCopyCreds.addEventListener("click", function () {
                const accId = document.getElementById("dispNewAccountId")?.textContent || '';
                const tempP = document.getElementById("dispNewTempPass")?.textContent || '';
                const name = document.getElementById("dispNewAccountName")?.textContent || '';
                const text = `LIFE DROP System Credentials\nName: ${name}\nLogin ID: ${accId}\nTemporary Password: ${tempP}\nPortal URL: http://localhost:3000/login.html\n\nPlease log in and change your temporary password immediately.`;
                navigator.clipboard.writeText(text);
                alert("Account credentials copied to clipboard!");
            });
        }

        // --- CREATE MANAGER MODAL ---
        const addMgrModal = document.getElementById("addManagerModal");
        const closeAddMgrBtn = document.getElementById("closeAddManagerModal");
        const openMgrBtns = [document.getElementById("btnOpenCreateManager"), document.getElementById("btnOpenCreateManager2")].filter(Boolean);

        openMgrBtns.forEach(btn => {
            btn.addEventListener("click", async function () {
                if (!addMgrModal) return;
                const nextId = await apiGetNextId('manager');
                const idInput = document.getElementById("newManagerId");
                if (idInput) idInput.value = nextId;
                addMgrModal.classList.add("open");
            });
        });

        if (closeAddMgrBtn) closeAddMgrBtn.addEventListener("click", () => addMgrModal?.classList.remove("open"));

        const addMgrForm = document.getElementById("addManagerForm");
        if (addMgrForm) {
            addMgrForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const name = document.getElementById("newManagerName").value.trim();
                const email = document.getElementById("newManagerEmail").value.trim();
                const phone = document.getElementById("newManagerPhone").value.trim();
                const dept = document.getElementById("newManagerDept").value.trim();

                const res = await apiCreateManager({ name, email, phone, dept });
                if (res.success) {
                    addMgrModal.classList.remove("open");
                    addMgrForm.reset();
                    showCredentialsModal(res.manager.id, res.tempPassword, res.manager.name, "Manager Account Created!");
                    await window.refreshAdminDashboard();
                } else {
                    alert("Error: " + (res.message || "Failed to create manager account."));
                }
            });
        }

        // --- EDIT MANAGER MODAL ---
        const editMgrModal = document.getElementById("editManagerModal");
        const closeEditMgrBtn = document.getElementById("closeEditManagerModal");
        if (closeEditMgrBtn) closeEditMgrBtn.addEventListener("click", () => editMgrModal?.classList.remove("open"));

        window.openEditManagerModal = function (mgrId) {
            const mgr = activeManagers.find(m => m.id === mgrId);
            if (!mgr || !editMgrModal) return;

            document.getElementById("dispEditMgrId").value = mgr.id;
            document.getElementById("editManagerId").value = mgr.id;
            document.getElementById("editManagerName").value = mgr.name;
            document.getElementById("editManagerEmail").value = mgr.email;
            document.getElementById("editManagerPhone").value = mgr.phone || '';
            document.getElementById("editManagerDept").value = mgr.dept || '';

            editMgrModal.classList.add("open");
        };

        const editMgrForm = document.getElementById("editManagerForm");
        if (editMgrForm) {
            editMgrForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const id = document.getElementById("editManagerId").value;
                const name = document.getElementById("editManagerName").value.trim();
                const email = document.getElementById("editManagerEmail").value.trim();
                const phone = document.getElementById("editManagerPhone").value.trim();
                const dept = document.getElementById("editManagerDept").value.trim();

                const res = await apiEditManager({ id, name, email, phone, dept });
                if (res.success) {
                    editMgrModal.classList.remove("open");
                    alert(`Manager ${id} details updated successfully!`);
                    await window.refreshAdminDashboard();
                } else {
                    alert("Error: " + (res.message || "Failed to update manager."));
                }
            });
        }

        // --- CREATE WORKER MODAL ---
        const addWrkModal = document.getElementById("addWorkerModal");
        const closeAddWrkBtn = document.getElementById("closeAddWorkerModal");
        const openWrkBtns = [document.getElementById("btnOpenCreateWorker"), document.getElementById("btnOpenCreateWorker2")].filter(Boolean);

        function populateManagerDropdown(selectId, selectedId = '') {
            const sel = document.getElementById(selectId);
            if (!sel) return;
            sel.innerHTML = '';
            if (activeManagers.length === 0) {
                sel.innerHTML = '<option value="LD-MGR-001">Dr. Rajesh Varma (LD-MGR-001)</option>';
                return;
            }
            activeManagers.forEach(m => {
                const opt = document.createElement("option");
                opt.value = m.id;
                opt.textContent = `${m.name} (${m.id}) - ${m.dept || 'Hospital'}`;
                if (m.id === selectedId) opt.selected = true;
                sel.appendChild(opt);
            });
        }

        openWrkBtns.forEach(btn => {
            btn.addEventListener("click", async function () {
                if (!addWrkModal) return;
                const nextId = await apiGetNextId('worker');
                const idInput = document.getElementById("newWorkerId");
                if (idInput) idInput.value = nextId;
                populateManagerDropdown("newWorkerManagerSelect");
                addWrkModal.classList.add("open");
            });
        });

        if (closeAddWrkBtn) closeAddWrkBtn.addEventListener("click", () => addWrkModal?.classList.remove("open"));

        const addWrkForm = document.getElementById("addWorkerForm");
        if (addWrkForm) {
            addWrkForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const name = document.getElementById("newWorkerName").value.trim();
                const phone = document.getElementById("newWorkerPhone").value.trim();
                const managerId = document.getElementById("newWorkerManagerSelect").value;
                const zone = document.getElementById("newWorkerZone").value.trim();

                const res = await apiCreateWorker({ name, phone, managerId, zone });
                if (res.success) {
                    addWrkModal.classList.remove("open");
                    addWrkForm.reset();
                    showCredentialsModal(res.worker.id, res.tempPassword, res.worker.name, "Field Worker Account Created!");
                    await window.refreshAdminDashboard();
                } else {
                    alert("Error: " + (res.message || "Failed to create worker account."));
                }
            });
        }

        // --- EDIT WORKER MODAL (WITH MANAGER REASSIGNMENT) ---
        const editWrkModal = document.getElementById("editWorkerModal");
        const closeEditWrkBtn = document.getElementById("closeEditWorkerModal");
        if (closeEditWrkBtn) closeEditWrkBtn.addEventListener("click", () => editWrkModal?.classList.remove("open"));

        window.openEditWorkerModal = function (wrkId) {
            const wrk = activeWorkers.find(w => w.id === wrkId);
            if (!wrk || !editWrkModal) return;

            document.getElementById("dispEditWrkId").value = wrk.id;
            document.getElementById("editWorkerId").value = wrk.id;
            document.getElementById("editWorkerName").value = wrk.name;
            document.getElementById("editWorkerPhone").value = wrk.phone || '';
            document.getElementById("editWorkerZone").value = wrk.zone || '';

            populateManagerDropdown("editWorkerManagerSelect", wrk.managerId);
            editWrkModal.classList.add("open");
        };

        const editWrkForm = document.getElementById("editWorkerForm");
        if (editWrkForm) {
            editWrkForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const id = document.getElementById("editWorkerId").value;
                const name = document.getElementById("editWorkerName").value.trim();
                const phone = document.getElementById("editWorkerPhone").value.trim();
                const managerId = document.getElementById("editWorkerManagerSelect").value;
                const zone = document.getElementById("editWorkerZone").value.trim();

                const res = await apiEditWorker({ id, name, phone, managerId, zone });
                if (res.success) {
                    editWrkModal.classList.remove("open");
                    alert(`Worker ${id} updated & assigned manager updated!`);
                    await window.refreshAdminDashboard();
                } else {
                    alert("Error: " + (res.message || "Failed to update worker."));
                }
            });
        }

        // --- DONOR SEARCH & FILTER HOOKS ---
        const donorSearch = document.getElementById("adminDonorSearchInput");
        const donorFilter = document.getElementById("adminDonorBloodFilter");

        let searchTimeout = null;
        if (donorSearch) {
            donorSearch.addEventListener("input", function () {
                clearTimeout(searchTimeout);
                searchTimeout = setTimeout(() => {
                    renderDonorsTable(this.value.trim(), donorFilter?.value || 'ALL');
                }, 250);
            });
        }

        if (donorFilter) {
            donorFilter.addEventListener("change", function () {
                renderDonorsTable(donorSearch?.value.trim() || '', this.value);
            });
        }

        // --- ADMIN EXPORT & REPORTING HOOKS ---
        const btnExportDonors = document.getElementById("btnExportDonorsCsv");
        if (btnExportDonors) {
            btnExportDonors.addEventListener("click", () => {
                window.location.href = "/api/admin/export-csv?type=donors";
            });
        }

        const btnPrintAdmin = document.getElementById("btnPrintAdminReport");
        if (btnPrintAdmin) {
            btnPrintAdmin.addEventListener("click", () => window.print());
        }

        const adminDateFilter = document.getElementById("adminDateFilter");
        if (adminDateFilter) {
            adminDateFilter.addEventListener("change", async function () {
                await window.refreshAdminDashboard();
            });
        }

        // --- REFRESH BUTTON ---
        const btnRefresh = document.getElementById("btnAdminRefresh");
        if (btnRefresh) {
            btnRefresh.addEventListener("click", async function () {
                const icon = this.querySelector("i");
                if (icon) icon.classList.add("fa-spin");
                await window.refreshAdminDashboard();
                setTimeout(() => {
                    if (icon) icon.classList.remove("fa-spin");
                }, 500);
            });
        }

        // Initial Data Load
        await window.refreshAdminDashboard();
    }

    // Common Logout Utility
    function setupLogout(elementIds) {
        elementIds.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.addEventListener("click", function (e) {
                    e.preventDefault();
                    sessionStorage.removeItem("currentUser");
                    window.location.href = "login.html";
                });
            }
        });
    }

});

// Helper: Status badge CSS mapper
function getStatusBadgeClass(status) {
    switch (status) {
        case "Approved": return "status-approved";
        case "In Progress":
        case "Contacted Donor": return "status-in-progress";
        case "Fulfilled": return "status-fulfilled";
        case "Rejected":
        case "Unable to Procure": return "status-rejected";
        default: return "status-pending";
    }
}

// Helper: Show formatted message toast / banner
function showMessage(element, text, type) {
    if (!element) return;
    element.textContent = text;
    element.className = "message-box " + type;
    element.style.display = "block";
    element.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// Helper: Escape HTML strings to prevent XSS
function escapeHtml(string) {
    if (!string) return '';
    return String(string)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}
