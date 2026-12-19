const http = require('http');

const BASE = 'http://localhost:3000';

function post(path, body = {}, headers = {}) {
    return new Promise((resolve, reject) => {
        const payload = JSON.stringify(body);
        const req = http.request(BASE + path, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload),
                ...headers
            }
        }, res => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                try {
                    resolve({ status: res.statusCode, body: JSON.parse(data) });
                } catch (e) {
                    resolve({ status: res.statusCode, body: data });
                }
            });
        });
        req.on('error', reject);
        req.write(payload);
        req.end();
    });
}

function get(path, headers = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request(BASE + path, {
            method: 'GET',
            headers: { ...headers }
        }, res => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                try {
                    resolve({ status: res.statusCode, body: JSON.parse(data) });
                } catch (e) {
                    resolve({ status: res.statusCode, body: data });
                }
            });
        });
        req.on('error', reject);
        req.end();
    });
}

async function runPermissionTests() {
    console.log('================================================================');
    console.log('   LIFE DROP 3.0 STRICT RBAC & PERMISSION VERIFICATION SUITE    ');
    console.log('================================================================\n');

    let allPassed = true;

    // STEP 0: Authenticate accounts and obtain real cryptographic session tokens
    console.log('[+] AUTHENTICATING TEST ROLES...');
    
    // 0.1 Admin Login
    const adminLoginRes = await post('/api/auth/login', { idOrEmail: 'LD-ADMIN-001', password: 'admin123', role: 'admin' });
    if (!adminLoginRes.body.token) throw new Error('Admin login failed: ' + JSON.stringify(adminLoginRes.body));
    const adminToken = adminLoginRes.body.token;
    console.log('    ✓ Admin authenticated. Token:', adminToken.slice(0, 16) + '...');

    // 0.2 Manager 1 Login (Dr. Rajesh Varma - Manages WRK-001 to WRK-005)
    const mgr1LoginRes = await post('/api/auth/login', { idOrEmail: 'LD-MGR-001', password: 'manager123', role: 'manager' });
    if (!mgr1LoginRes.body.token) throw new Error('Manager 1 login failed: ' + JSON.stringify(mgr1LoginRes.body));
    const mgr1Token = mgr1LoginRes.body.token;
    console.log('    ✓ Manager 1 (LD-MGR-001) authenticated. Token:', mgr1Token.slice(0, 16) + '...');

    // 0.3 Manager 2 Login (Dr. Meena Deshpande - Manages WRK-006 & WRK-007)
    const mgr2LoginRes = await post('/api/auth/login', { idOrEmail: 'LD-MGR-002', password: 'manager123', role: 'manager' });
    if (!mgr2LoginRes.body.token) throw new Error('Manager 2 login failed: ' + JSON.stringify(mgr2LoginRes.body));
    const mgr2Token = mgr2LoginRes.body.token;
    console.log('    ✓ Manager 2 (LD-MGR-002) authenticated. Token:', mgr2Token.slice(0, 16) + '...');

    // 0.4 Worker 1 Login (Anil Kumar - Reports to LD-MGR-001)
    const wrk1LoginRes = await post('/api/auth/login', { idOrEmail: 'LD-WRK-001', password: 'worker123', role: 'worker' });
    if (!wrk1LoginRes.body.token) throw new Error('Worker 1 login failed: ' + JSON.stringify(wrk1LoginRes.body));
    const wrk1Token = wrk1LoginRes.body.token;
    console.log('    ✓ Worker 1 (LD-WRK-001) authenticated. Token:', wrk1Token.slice(0, 16) + '...\n');

    // =================================================================
    // TEST 1: Admin can access all authorized modules
    // =================================================================
    console.log('--- TEST 1: Admin can access all authorized modules ---');
    const adminStats = await get('/api/admin/dashboard-stats', { Authorization: `Bearer ${adminToken}` });
    const adminManagers = await get('/api/managers', { Authorization: `Bearer ${adminToken}` });
    const adminWorkers = await get('/api/workers', { Authorization: `Bearer ${adminToken}` });
    const adminLogs = await get('/api/admin/audit-logs', { Authorization: `Bearer ${adminToken}` });

    if (adminStats.status === 200 && adminManagers.status === 200 && adminWorkers.status === 200 && adminLogs.status === 200) {
        console.log(`[PASS] Admin full access confirmed:`);
        console.log(`       - Total Managers in platform: ${adminStats.body.summary.totalManagers}`);
        console.log(`       - Total Workers in platform: ${adminStats.body.summary.totalWorkers}`);
        console.log(`       - Total Donors in platform: ${adminStats.body.summary.totalDonors}`);
        console.log(`       - Audit Log entries count: ${adminLogs.body.count}`);
    } else {
        console.error('[FAIL] Admin failed to access authorized modules:', {
            stats: adminStats.status, managers: adminManagers.status, workers: adminWorkers.status, logs: adminLogs.status
        });
        allPassed = false;
    }

    // =================================================================
    // TEST 2: Manager can access only their assigned team
    // =================================================================
    console.log('\n--- TEST 2: Manager can access only their assigned team ---');
    const mgr1Workers = await get('/api/workers', { Authorization: `Bearer ${mgr1Token}` });
    const mgr2Workers = await get('/api/workers', { Authorization: `Bearer ${mgr2Token}` });

    const mgr1WorkerIds = mgr1Workers.body.workers.map(w => w.id);
    const mgr2WorkerIds = mgr2Workers.body.workers.map(w => w.id);

    console.log(`       - Manager 1 (LD-MGR-001) Team Worker IDs:`, mgr1WorkerIds.join(', '));
    console.log(`       - Manager 2 (LD-MGR-002) Team Worker IDs:`, mgr2WorkerIds.join(', '));

    const mgr1OnlySeesOwn = mgr1Workers.body.workers.every(w => w.managerId === 'LD-MGR-001');
    const mgr2OnlySeesOwn = mgr2Workers.body.workers.every(w => w.managerId === 'LD-MGR-002');

    if (mgr1OnlySeesOwn && mgr2OnlySeesOwn && mgr1WorkerIds.length > 0 && mgr2WorkerIds.length > 0) {
        console.log('[PASS] Managers strictly retrieve only their own team at database level.');
    } else {
        console.error('[FAIL] Manager team scoping failed:', { mgr1OnlySeesOwn, mgr2OnlySeesOwn });
        allPassed = false;
    }

    // =================================================================
    // TEST 3: Manager cannot access or manage another manager's workers
    // =================================================================
    console.log('\n--- TEST 3: Manager cannot access another manager\'s workers ---');
    // LD-MGR-001 attempts to edit LD-WRK-006 (which belongs to LD-MGR-002)
    const illegalEditRes = await post('/api/workers/edit', {
        id: 'LD-WRK-006',
        name: 'Hacked By Other Manager'
    }, { Authorization: `Bearer ${mgr1Token}` });

    if (illegalEditRes.status === 403) {
        console.log(`[PASS] Server blocked Manager 1 editing Manager 2's worker (HTTP 403 Forbidden).`);
        console.log(`       Message: "${illegalEditRes.body.message}"`);
    } else {
        console.error(`[FAIL] Expected 403 Forbidden but got ${illegalEditRes.status}:`, illegalEditRes.body);
        allPassed = false;
    }

    // Manager 1 attempts to toggle status of Manager 2's worker
    const illegalToggleRes = await post('/api/accounts/toggle-status', {
        targetId: 'LD-WRK-006'
    }, { Authorization: `Bearer ${mgr1Token}` });

    if (illegalToggleRes.status === 403) {
        console.log(`[PASS] Server blocked Manager 1 deactivating Manager 2's worker (HTTP 403 Forbidden).`);
    } else {
        console.error(`[FAIL] Expected 403 Forbidden for cross-team toggle but got ${illegalToggleRes.status}`);
        allPassed = false;
    }

    // =================================================================
    // TEST 4: Worker cannot access Admin dashboard or admin endpoints
    // =================================================================
    console.log('\n--- TEST 4: Worker cannot access Admin dashboard or admin APIs ---');
    const wrkAdminStats = await get('/api/admin/dashboard-stats', { Authorization: `Bearer ${wrk1Token}` });
    const wrkAdminLogs = await get('/api/admin/audit-logs', { Authorization: `Bearer ${wrk1Token}` });

    if (wrkAdminStats.status === 403 && wrkAdminLogs.status === 403) {
        console.log(`[PASS] Worker blocked from Admin stats and audit logs (HTTP 403 Forbidden).`);
    } else {
        console.error('[FAIL] Worker breached admin endpoints:', { stats: wrkAdminStats.status, logs: wrkAdminLogs.status });
        allPassed = false;
    }

    // =================================================================
    // TEST 5: Worker cannot access Manager dashboard or manager APIs
    // =================================================================
    console.log('\n--- TEST 5: Worker cannot access Manager dashboard or manager APIs ---');
    const wrkMgrStats = await get('/api/manager/dashboard-stats', { Authorization: `Bearer ${wrk1Token}` });
    const wrkCreateWorker = await post('/api/workers/create', { name: 'Rogue Worker' }, { Authorization: `Bearer ${wrk1Token}` });

    if (wrkMgrStats.status === 403 && wrkCreateWorker.status === 403) {
        console.log(`[PASS] Worker blocked from Manager dashboard stats and worker creation (HTTP 403 Forbidden).`);
    } else {
        console.error('[FAIL] Worker breached manager endpoints:', { stats: wrkMgrStats.status, create: wrkCreateWorker.status });
        allPassed = false;
    }

    // =================================================================
    // TEST 6: Manager cannot change Admin password
    // =================================================================
    console.log('\n--- TEST 6: Manager cannot change Admin password ---');
    const illegalPwdRes = await post('/api/auth/change-password', {
        id: 'LD-ADMIN-001',
        newPassword: 'HackedAdminPassword123'
    }, { Authorization: `Bearer ${mgr1Token}` });

    if (illegalPwdRes.status === 403) {
        console.log(`[PASS] Server blocked Manager from altering Admin password (HTTP 403 Forbidden).`);
        console.log(`       Message: "${illegalPwdRes.body.message}"`);
    } else {
        console.error(`[FAIL] Manager was not blocked from changing Admin password! Status: ${illegalPwdRes.status}`);
        allPassed = false;
    }

    // =================================================================
    // TEST 7: Admin can manage all accounts (Transfer worker between managers)
    // =================================================================
    console.log('\n--- TEST 7: Admin can manage all accounts and transfer workers ---');
    // Admin transfers LD-WRK-005 to LD-MGR-002
    const transferRes = await post('/api/workers/transfer', {
        workerId: 'LD-WRK-005',
        newManagerId: 'LD-MGR-002'
    }, { Authorization: `Bearer ${adminToken}` });

    if (transferRes.status === 200 && transferRes.body.success) {
        console.log(`[PASS] Admin transferred worker LD-WRK-005 to LD-MGR-002.`);

        // Verify LD-MGR-002 now sees LD-WRK-005 in team!
        const mgr2UpdatedWorkers = await get('/api/workers', { Authorization: `Bearer ${mgr2Token}` });
        const hasWrk5 = mgr2UpdatedWorkers.body.workers.some(w => w.id === 'LD-WRK-005');
        if (hasWrk5) {
            console.log(`[PASS] Manager 2 now officially sees LD-WRK-005 in their team!`);
        } else {
            console.error('[FAIL] Worker transfer did not reflect in Manager 2 team query.');
            allPassed = false;
        }

        // Return LD-WRK-005 back to LD-MGR-001 for clean state
        await post('/api/workers/transfer', {
            workerId: 'LD-WRK-005',
            newManagerId: 'LD-MGR-001'
        }, { Authorization: `Bearer ${adminToken}` });
    } else {
        console.error('[FAIL] Admin worker transfer failed:', transferRes.body);
        allPassed = false;
    }

    // Admin approves donor verification
    const verifyRes = await post('/api/donors/verify', {
        donorId: 'LD-DNR-013',
        status: 'Verified'
    }, { Authorization: `Bearer ${adminToken}` });

    if (verifyRes.status === 200 && verifyRes.body.donor && verifyRes.body.donor.verified === true) {
        console.log(`[PASS] Admin verified donor LD-DNR-013 (Amarnath V Tondihal) successfully.`);
    } else {
        console.error('[FAIL] Donor verification failed:', verifyRes.body);
        allPassed = false;
    }

    // =================================================================
    // TEST 8: Direct URL access cannot bypass permissions
    // =================================================================
    console.log('\n--- TEST 8: Direct URL access cannot bypass permissions ---');
    // Without authentication token, protected API routes MUST return 401 Unauthorized
    const noTokenAdmin = await get('/api/admin/dashboard-stats');
    const noTokenWorkers = await get('/api/workers');
    const noTokenLogs = await get('/api/admin/audit-logs');

    if (noTokenAdmin.status === 401 && noTokenWorkers.status === 401 && noTokenLogs.status === 401) {
        console.log(`[PASS] All protected APIs reject unauthenticated requests with HTTP 401 Unauthorized.`);
    } else {
        console.error('[FAIL] Direct unauthenticated access bypassed backend protection:', {
            admin: noTokenAdmin.status, workers: noTokenWorkers.status, logs: noTokenLogs.status
        });
        allPassed = false;
    }

    // =================================================================
    // TEST 9: API requests cannot bypass permissions (Tampered Headers / Tokens)
    // =================================================================
    console.log('\n--- TEST 9: API requests cannot bypass permissions (Tampered Tokens) ---');
    const fakeTokenRes = await get('/api/admin/dashboard-stats', { Authorization: 'Bearer fake_invalid_token_xyz123' });
    const fakeRoleRes = await get('/api/admin/dashboard-stats', { Authorization: `Bearer ${mgr1Token}`, 'X-User-Role': 'admin' });

    if (fakeTokenRes.status === 401 && fakeRoleRes.status === 403) {
        console.log(`[PASS] Tampered or fake tokens rejected with HTTP 401.`);
        console.log(`[PASS] Header spoofing rejected: Manager token claiming 'X-User-Role: admin' blocked with HTTP 403.`);
    } else {
        console.error('[FAIL] Security bypass vulnerability detected:', { fakeToken: fakeTokenRes.status, fakeRole: fakeRoleRes.status });
        allPassed = false;
    }

    console.log('\n================================================================');
    if (allPassed) {
        console.log('  🌟 CONGRATULATIONS: ALL 9 STRICT RBAC TESTS PASSED (100%)');
    } else {
        console.log('  ⚠️ SOME RBAC TESTS FAILED');
    }
    console.log('================================================================\n');
}

runPermissionTests().catch(err => console.error('Test execution error:', err));
