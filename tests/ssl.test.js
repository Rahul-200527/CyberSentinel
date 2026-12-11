
const test = require("node:test");
const assert = require("node:assert/strict");
const { randomBytes, createHash } = require("node:crypto");
const { once } = require("node:events");

const { openDatabase } = require("../config/database");

const {
    createSSLMonitor,
    classifyCertificate
} = require("../services/ssl");

const {
    createMonitoringService
} = require("../services/monitoring");

const {
    createSSLMonitoringService
} = require("../services/ssl-monitoring");

const {
    BlockedTarget
} = require("../services/uptime");

const {
    startMonitoringWorker
} = require("../workers/monitoring");

const { createApp } = require("../server");

const DAY = 86400000;
const URL = "https://example.com/";

// Generate a simulated certificate
function certificate(days, now = Date.now()) {
    return {
        issuer: {
            O: "Test Certificate Authority"
        },
        valid_from: new Date(now - 100 * DAY).toISOString(),
        valid_to: new Date(now + days * DAY).toISOString()
    };
}

// Generate simulated SSL monitoring result
function sslResult(days = 90) {
    return classifyCertificate(certificate(days));
}

// Generate simulated uptime result
function uptimeResult() {
    return {
        status: "online",
        response_ms: 120,
        http_status: 200
    };
}

// Create a temporary user
function createUser(db, email) {
    const result = db.prepare(`
        INSERT INTO users (email, password_hash)
        VALUES (?, ?)
    `).run(email, "test-only-placeholder");

    return Number(result.lastInsertRowid);
}

// Create a temporary website
function createWebsite(db, userId) {
    const result = db.prepare(`
        INSERT INTO websites (user_id, name, url)
        VALUES (?, ?, ?)
    `).run(userId, "Test Website", URL);

    return Number(result.lastInsertRowid);
}

// Create authenticated session
function createSession(db, userId) {
    const token = randomBytes(32).toString("hex");

    const hash = createHash("sha256")
        .update(token)
        .digest("hex");

    db.prepare(`
        INSERT INTO sessions (
            token_hash,
            user_id,
            expires_at
        )
        VALUES (?, ?, ?)
    `).run(hash, userId, Date.now() + 60000);

    return `cs_session=${token}`;
}

// Test 1: Certificate expiration classification
test("Classifies SSL certificate expiration correctly", () => {

    const now = Date.now();

    const cases = [
        [90, "valid"],
        [31, "valid"],
        [30, "expiring"],
        [8, "expiring"],
        [7, "critical"],
        [1, "critical"],
        [0, "expired"],
        [-1, "expired"]
    ];

    for (const [days, expected] of cases) {
        const result = classifyCertificate(
            certificate(days, now),
            now
        );

        assert.equal(result.status, expected);
        assert.equal(result.days_remaining, days);

        assert.equal(
            result.authorized,
            expected !== "expired"
        );
    }
});

// Test 2: Invalid certificate dates
test("Rejects malformed and future certificate dates", () => {

    const now = Date.now();

    const invalid = classifyCertificate({
        valid_from: "invalid-date",
        valid_to: "invalid-date"
    }, now);

    assert.equal(invalid.status, "invalid");
    assert.equal(invalid.authorized, false);

    const future = classifyCertificate({
        valid_from: new Date(now + DAY).toISOString(),
        valid_to: new Date(now + 90 * DAY).toISOString()
    }, now);

    assert.equal(future.status, "invalid");
    assert.equal(future.authorized, false);
});

// Test 3: SSRF protection
test("SSL engine blocks unauthorized and private destinations", async () => {

    let connections = 0;

    const checkSSL = createSSLMonitor(
        "example.com",
        {
            resolve4: async () => ["127.0.0.1"],

            readCertificate: async () => {
                connections++;
                return certificate(90);
            }
        }
    );

    for (const url of [
        "https://unauthorized.example/",
        "https://127.0.0.1/",
        "https://169.254.169.254/",
        "https://example.com:8443/",
        "https://user:password@example.com/",
        "https://example.com/?query=1",
        "file:///etc/passwd",
        URL
    ]) {
        await assert.rejects(
            checkSSL(url),
            BlockedTarget
        );
    }

    assert.equal(connections, 0);
});

// Test 4: SSL engine success and failure handling
test("Handles trusted certificates and TLS errors", async () => {

    const validCheck = createSSLMonitor(
        "example.com",
        {
            resolve4: async () => ["8.8.8.8"],

            readCertificate: async (host, address) => {
                assert.equal(host, "example.com");
                assert.equal(address, "8.8.8.8");

                return certificate(90);
            }
        }
    );

    const valid = await validCheck(URL);

    assert.equal(valid.status, "valid");
    assert.equal(valid.authorized, true);

    const cases = [
        ["CERT_HAS_EXPIRED", "expired"],
        ["DEPTH_ZERO_SELF_SIGNED_CERT", "invalid"],
        ["ERR_TLS_CERT_ALTNAME_INVALID", "invalid"],
        ["ETIMEDOUT", "unavailable"],
        ["ECONNREFUSED", "unavailable"]
    ];

    for (const [code, expected] of cases) {

        const checkSSL = createSSLMonitor(
            "example.com",
            {
                resolve4: async () => ["8.8.8.8"],

                readCertificate: async () => {
                    const error = new Error("Test error");
                    error.code = code;
                    throw error;
                }
            }
        );

        const result = await checkSSL(URL);

        assert.equal(result.status, expected);
        assert.equal(result.authorized, false);
        assert.equal(result.error_code, code);
    }
});

// Test 5: Database storage and cooldown
test("SSL service stores and updates the latest result", async t => {

    const db = openDatabase(":memory:");
    t.after(() => db.close());

    const userId = createUser(db, "a@example.com");
    const websiteId = createWebsite(db, userId);

    const monitoring = createMonitoringService(
        db,
        async () => uptimeResult()
    );

    let days = 90;

    const ssl = createSSLMonitoringService(
        db,
        monitoring,
        async () => sslResult(days)
    );

    const first = await ssl.runCheck(websiteId, {
        userId
    });

    assert.equal(first.status, "valid");
    assert.equal(first.days_remaining, 90);
    assert.equal(first.authorized, 1);

    // Immediate duplicate check must fail
    await assert.rejects(
        ssl.runCheck(websiteId, { userId }),
        error => error.statusCode === 429
    );

    // Simulate an older stored result
    db.prepare(`
        UPDATE ssl_checks
        SET checked_at = datetime('now', '-1 day')
        WHERE website_id = ?
    `).run(websiteId);

    days = 5;

    const updated = await ssl.runCheck(
        websiteId,
        { userId }
    );

    assert.equal(updated.status, "critical");
    assert.equal(updated.days_remaining, 5);

    // Only one record per website
    assert.equal(
        db.prepare(`
            SELECT COUNT(*) AS total
            FROM ssl_checks
        `).get().total,
        1
    );
});

// Test 6: Shared monitoring concurrency
test("SSL and uptime checks share one monitoring lock", async t => {

    const db = openDatabase(":memory:");
    t.after(() => db.close());

    const userA = createUser(db, "a@example.com");
    const userB = createUser(db, "b@example.com");

    const websiteA = createWebsite(db, userA);
    const websiteB = createWebsite(db, userB);

    let release;

    const pending = new Promise(resolve => {
        release = resolve;
    });

    const monitoring = createMonitoringService(
        db,
        async () => {
            await pending;
            return uptimeResult();
        }
    );

    const ssl = createSSLMonitoringService(
        db,
        monitoring,
        async () => sslResult()
    );

    const running = monitoring.runCheck(websiteA);

    try {
        assert.equal(monitoring.isBusy(), true);

        await assert.rejects(
            ssl.runCheck(websiteB),
            error => error.statusCode === 429
        );

    } finally {
        release();
        await running;
    }

    assert.equal(monitoring.isBusy(), false);

    const result = await ssl.runCheck(websiteB);

    assert.equal(result.status, "valid");
    assert.equal(monitoring.isBusy(), false);
});

// Test 7: SSL API security
test("SSL APIs enforce authentication, ownership and CSRF protection", async t => {

    const db = openDatabase(":memory:");

    const origin = "http://localhost:3000";

    const app = createApp(db, {
        origin,
        production: false,
        allowRegistration: true,
        monitorCheck: async () => uptimeResult(),
        sslCheck: async () => sslResult()
    });

    const server = app.listen(0, "127.0.0.1");

    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        db.close();
    });

    await once(server, "listening");

    const base =
        `http://127.0.0.1:${server.address().port}`;

    const userA = createUser(db, "a@example.com");
    const userB = createUser(db, "b@example.com");

    const websiteA = createWebsite(db, userA);
    const websiteB = createWebsite(db, userB);

    const cookieA = createSession(db, userA);

    function request(endpoint, method = "GET", csrf = true) {

        const headers = {
            Cookie: cookieA
        };

        const options = { method, headers };

        if (method === "POST") {
            headers["Content-Type"] = "application/json";

            if (csrf) {
                headers.Origin = origin;
                headers["X-CS-Request"] = "1";
            }

            options.body = "{}";
        }

        return fetch(base + endpoint, options);
    }

    // Reject unauthenticated access
    let response = await fetch(base + "/api/ssl");

    assert.equal(response.status, 401);

    // Reject missing CSRF protection
    response = await request(
        `/api/ssl/${websiteA}/check`,
        "POST",
        false
    );

    assert.equal(response.status, 403);

    // Reject access to another user's website
    response = await request(
        `/api/ssl/${websiteB}/check`,
        "POST"
    );

    assert.equal(response.status, 404);

    // Allow authorized SSL check
    response = await request(
        `/api/ssl/${websiteA}/check`,
        "POST"
    );

    assert.equal(response.status, 200);

    const checked = await response.json();

    assert.equal(checked.result.status, "valid");

    // Verify user-specific certificate list
    response = await request("/api/ssl");

    assert.equal(response.status, 200);

    const list = await response.json();

    assert.equal(list.total, 1);
    assert.equal(list.websites[0].website_id, websiteA);
    assert.equal(list.websites[0].status, "valid");

    // Verify user-specific statistics
    response = await request("/api/ssl/stats");

    assert.equal(response.status, 200);

    const stats = await response.json();

    assert.equal(stats.total_websites, 1);
    assert.equal(stats.valid, 1);
    assert.equal(stats.pending, 0);
});

// Test 8: Automatic SSL monitoring
test("Scheduler checks due SSL certificates and skips recent results", {
    timeout: 10000
}, async t => {

    const db = openDatabase(":memory:");

    const userA = createUser(db, "a@example.com");
    const userB = createUser(db, "b@example.com");

    const dueWebsite = createWebsite(db, userA);
    const recentWebsite = createWebsite(db, userB);

    // Store a recent SSL result
    db.prepare(`
        INSERT INTO ssl_checks (
            website_id,
            status,
            authorized
        )
        VALUES (?, 'valid', 1)
    `).run(recentWebsite);

    const monitoring = createMonitoringService(
        db,
        async () => uptimeResult()
    );

    const ssl = createSSLMonitoringService(
        db,
        monitoring,
        async () => sslResult()
    );

    const checkedIds = [];

    let notifyCompleted;

    const completed = new Promise(resolve => {
        notifyCompleted = resolve;
    });

    const worker = startMonitoringWorker(
        db,
        monitoring,
        {
            intervalSeconds: 60,
            retentionDays: 30,
            sslIntervalSeconds: 86400,

            sslMonitoring: {
                async runCheck(id, options) {

                    const result = await ssl.runCheck(
                        id,
                        options
                    );

                    checkedIds.push(id);

                    notifyCompleted();

                    return result;
                }
            }
        }
    );

    t.after(async () => {
        await worker.stop();
        db.close();
    });

    await completed;

    await worker.stop();

    assert.deepEqual(checkedIds, [dueWebsite]);

    assert.equal(
        db.prepare(`
            SELECT status
            FROM ssl_checks
            WHERE website_id = ?
        `).get(dueWebsite).status,
        "valid"
    );
});
