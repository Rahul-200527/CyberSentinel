
const test = require("node:test");
const assert = require("node:assert/strict");

const {
    randomBytes,
    createHash
} = require("node:crypto");

const { once } = require("node:events");

const {
    openDatabase
} = require("../config/database");

const {
    createMonitoringService,
    MonitoringError
} = require("../services/monitoring");

const {
    BlockedTarget
} = require("../services/uptime");

const {
    startMonitoringWorker,
    cleanupHistory
} = require("../workers/monitoring");

const { createApp } = require("../server");

// Create temporary test users
function createUser(db, email) {
    const result = db.prepare(`
        INSERT INTO users (email, password_hash)
        VALUES (?, ?)
    `).run(email, "test-only-placeholder");

    return Number(result.lastInsertRowid);
}

// Create temporary test websites
function createWebsite(db, userId) {
    const result = db.prepare(`
        INSERT INTO websites (user_id, name, url)
        VALUES (?, ?, ?)
    `).run(
        userId,
        "Test Website",
        "https://example.com"
    );

    return Number(result.lastInsertRowid);
}

// Generate simulated monitoring result
function onlineResult() {
    return {
        status: "online",
        response_ms: 150,
        http_status: 200
    };
}

// Create temporary authenticated session
function createSession(db, userId) {
    const token = randomBytes(32).toString("hex");

    const hash = createHash("sha256")
        .update(token)
        .digest("hex");

    db.prepare(`
        INSERT INTO sessions
        (token_hash, user_id, expires_at)
        VALUES (?, ?, ?)
    `).run(
        hash,
        userId,
        Date.now() + 60000
    );

    return `cs_session=${token}`;
}

// Test 1: Monitoring storage, ownership and cooldown
test("Shared monitoring service saves results and protects access", async t => {
    const db = openDatabase(":memory:");

    t.after(() => db.close());

    const userA = createUser(db, "a@example.com");
    const userB = createUser(db, "b@example.com");

    const websiteId = createWebsite(db, userA);

    const monitoring = createMonitoringService(
        db,
        async () => onlineResult()
    );

    // Reject another user's request
    await assert.rejects(
        monitoring.runCheck(websiteId, {
            userId: userB
        }),

        error =>
            error instanceof MonitoringError &&
            error.statusCode === 404
    );

    // Allow website owner
    const result = await monitoring.runCheck(
        websiteId,
        {
            userId: userA
        }
    );

    assert.equal(result.status, "online");
    assert.equal(result.response_ms, 150);

    const saved = db.prepare(`
        SELECT status, response_ms, http_status
        FROM monitoring_checks
        WHERE website_id = ?
    `).get(websiteId);

    assert.equal(saved.status, "online");
    assert.equal(saved.response_ms, 150);
    assert.equal(saved.http_status, 200);

    // Reject immediate repeated monitoring
    await assert.rejects(
        monitoring.runCheck(websiteId, {
            userId: userA
        }),

        error => error.statusCode === 429
    );

    assert.equal(monitoring.isBusy(), false);
});

// Test 2: Single concurrent monitoring check
test("Prevents simultaneous monitoring requests", async t => {
    const db = openDatabase(":memory:");

    t.after(() => db.close());

    const userA = createUser(db, "a@example.com");
    const userB = createUser(db, "b@example.com");

    const first = createWebsite(db, userA);
    const second = createWebsite(db, userB);

    let releaseCheck;

    const pending = new Promise(resolve => {
        releaseCheck = resolve;
    });

    const monitoring = createMonitoringService(
        db,
        async () => {
            await pending;
            return onlineResult();
        }
    );

    const firstCheck = monitoring.runCheck(first);

    try {
        assert.equal(monitoring.isBusy(), true);
        assert.equal(monitoring.isChecking(first), true);

        await assert.rejects(
            monitoring.runCheck(second),
            error => error.statusCode === 429
        );

    } finally {
        releaseCheck();
        await firstCheck;
    }

    assert.equal(monitoring.isBusy(), false);

    const result = await monitoring.runCheck(second);

    assert.equal(result.status, "online");
});

// Test 3: Monitoring lock released after failure
test("Releases monitoring lock after blocked targets and errors", async t => {
    const db = openDatabase(":memory:");

    t.after(() => db.close());

    const userId = createUser(db, "a@example.com");
    const websiteId = createWebsite(db, userId);

    let attempts = 0;

    const monitoring = createMonitoringService(
        db,
        async () => {
            attempts++;

            if (attempts === 1) {
                throw new BlockedTarget(
                    "Unsafe network destination"
                );
            }

            if (attempts === 2) {
                throw new Error("Simulated failure");
            }

            return onlineResult();
        }
    );

    await assert.rejects(
        monitoring.runCheck(websiteId),
        error => error.statusCode === 400
    );

    assert.equal(monitoring.isBusy(), false);

    await assert.rejects(
        monitoring.runCheck(websiteId),
        /Simulated failure/
    );

    assert.equal(monitoring.isBusy(), false);

    const result = await monitoring.runCheck(websiteId);

    assert.equal(result.status, "online");
    assert.equal(monitoring.isBusy(), false);
});

// Test 4: Automatic history retention
test("Deletes expired records and preserves recent history", t => {
    const db = openDatabase(":memory:");

    t.after(() => db.close());

    const userId = createUser(db, "a@example.com");
    const websiteId = createWebsite(db, userId);

    // Insert an expired monitoring record
    db.prepare(`
        INSERT INTO monitoring_checks (
            website_id,
            status,
            response_ms,
            http_status,
            checked_at
        )
        VALUES (?, 'online', 200, 200,
                datetime('now', '-31 days'))
    `).run(websiteId);

    // Insert a recent monitoring record
    db.prepare(`
        INSERT INTO monitoring_checks (
            website_id,
            status,
            response_ms,
            http_status,
            checked_at
        )
        VALUES (?, 'online', 150, 200,
                datetime('now', '-1 day'))
    `).run(websiteId);

    assert.throws(() => cleanupHistory(db, 0));

    const removed = cleanupHistory(db, 30);

    assert.equal(removed, 1);

    const remaining = db.prepare(`
        SELECT response_ms
        FROM monitoring_checks
    `).all();

    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].response_ms, 150);

    // Website must not be deleted
    const website = db.prepare(`
        SELECT id FROM websites WHERE id = ?
    `).get(websiteId);

    assert.ok(website);

    // User account must not be deleted
    const user = db.prepare(`
        SELECT id FROM users WHERE id = ?
    `).get(userId);

    assert.ok(user);
});

// Test 5: Background monitoring scheduler
test("Automatic scheduler checks websites and stops safely", {
    timeout: 10000
}, async t => {
    const db = openDatabase(":memory:");

    const userId = createUser(db, "a@example.com");
    const websiteId = createWebsite(db, userId);

    let notifyStarted;

    const started = new Promise(resolve => {
        notifyStarted = resolve;
    });

    const monitoring = createMonitoringService(
        db,
        async () => {
            notifyStarted();
            return onlineResult();
        }
    );

    const worker = startMonitoringWorker(
        db,
        monitoring,
        {
            intervalSeconds: 60,
            retentionDays: 30
        }
    );

    t.after(async () => {
        await worker.stop();
        db.close();
    });

    await started;

    // Stop after the initial automatic check
    await worker.stop();

    const result = db.prepare(`
        SELECT status, response_ms
        FROM monitoring_checks
        WHERE website_id = ?
    `).get(websiteId);

    assert.equal(result.status, "online");
    assert.equal(result.response_ms, 150);
    assert.equal(monitoring.isBusy(), false);
});

// Test 6: Statistics and monitoring history APIs
test("Statistics and history APIs return user-specific results", async t => {
    const db = openDatabase(":memory:");

    const app = createApp(db, {
        origin: "http://localhost:3000",
        production: false,
        allowRegistration: true,
        monitorCheck: async () => onlineResult()
    });

    const server = app.listen(0, "127.0.0.1");

    t.after(async () => {
        await new Promise(resolve => {
            server.close(resolve);
        });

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
    const cookieB = createSession(db, userB);

    const insert = db.prepare(`
        INSERT INTO monitoring_checks (
            website_id,
            status,
            response_ms,
            http_status,
            checked_at
        )
        VALUES (?, ?, ?, ?, datetime('now', ?))
    `);

    // User A: two successful checks, one failure
    insert.run(websiteA, "online", 100, 200, "-3 minutes");
    insert.run(websiteA, "online", 200, 200, "-2 minutes");
    insert.run(websiteA, "offline", null, null, "-1 minute");

    // Old record must not affect 30-day statistics
    insert.run(websiteA, "online", 900, 200, "-31 days");

    // User B: separate monitoring history
    insert.run(websiteB, "offline", null, 503, "-1 minute");

    // Reject unauthenticated requests
    let response = await fetch(
        base + "/api/websites/stats"
    );

    assert.equal(response.status, 401);

    response = await fetch(
        base + "/api/websites/history"
    );

    assert.equal(response.status, 401);

    // Verify User A statistics
    response = await fetch(
        base + "/api/websites/stats",
        {
            headers: { Cookie: cookieA }
        }
    );

    assert.equal(response.status, 200);

    const stats = await response.json();

    assert.equal(stats.total_checks, 3);
    assert.equal(stats.successful_checks, 2);
    assert.equal(stats.failed_checks, 1);
    assert.equal(stats.uptime_percentage, 66.67);
    assert.equal(stats.average_response_ms, 150);
    assert.equal(stats.period_days, 30);

    // Verify User A monitoring history
    response = await fetch(
        base + "/api/websites/history",
        {
            headers: { Cookie: cookieA }
        }
    );

    assert.equal(response.status, 200);

    const history = await response.json();

    assert.equal(history.total, 3);
    assert.equal(history.history[0].status, "offline");

    assert.ok(
        history.history.every(
            record => record.website_id === websiteA
        )
    );

    // Verify User B statistics
    response = await fetch(
        base + "/api/websites/stats",
        {
            headers: { Cookie: cookieB }
        }
    );

    assert.equal(response.status, 200);

    const other = await response.json();

    assert.equal(other.total_checks, 1);
    assert.equal(other.failed_checks, 1);
    assert.equal(other.uptime_percentage, 0);
    assert.equal(other.average_response_ms, null);
});
