
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
    openDatabase,
    databaseHealthy
} = require("../config/database");

// Create temporary test user
function createUser(db) {
    const result = db.prepare(`
        INSERT INTO users (email, password_hash)
        VALUES (?, ?)
    `).run(
        "test@example.com",
        "test-only-placeholder"
    );

    return Number(result.lastInsertRowid);
}

// Create temporary test website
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

// Test 1: Database creation
test("Creates all ten tables and passes health check", () => {
    const db = openDatabase(":memory:");

    try {
        const rows = db.prepare(
            "SELECT name FROM sqlite_master " +
            "WHERE type = 'table' ORDER BY name"
        ).all();

        assert.deepEqual(rows.map(row => row.name), [
            "alert_context",
            "alerts",
            "incident_alert_links",
            "incidents",
            "monitoring_checks",
            "security_checks",
            "sessions",
            "ssl_checks",
            "users",
            "websites"
        ]);

        assert.equal(
            db.prepare("PRAGMA user_version")
                .get().user_version,
            5
        );

        assert.equal(databaseHealthy(db), true);

    } finally {
        db.close();
    }

    assert.equal(databaseHealthy(db), false);
});

// Test 2: Database constraints
test("Rejects duplicate emails and invalid foreign keys", () => {
    const db = openDatabase(":memory:");

    try {
        const insert = db.prepare(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)"
        );

        insert.run(
            "test@example.com",
            "test-only-placeholder"
        );

        assert.throws(() => {
            insert.run(
                "TEST@example.com",
                "test-only-placeholder"
            );
        }, /UNIQUE constraint failed/);

        assert.throws(() => {
            db.prepare(`
                INSERT INTO websites (user_id, name, url)
                VALUES (?, ?, ?)
            `).run(
                999,
                "Test",
                "https://example.com"
            );
        }, /FOREIGN KEY constraint failed/);

    } finally {
        db.close();
    }
});

// Test 3: Database persistence
test("Preserves records after closing and reopening the database", () => {
    const folder = fs.mkdtempSync(
        path.join(os.tmpdir(), "cybersentinel-")
    );

    const filename = path.join(folder, "test.db");

    let db;

    try {
        db = openDatabase(filename);

        createUser(db);

        db.close();
        db = undefined;

        db = openDatabase(filename);

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM users"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare("PRAGMA user_version")
                .get().user_version,
            5
        );

    } finally {
        if (db) db.close();

        fs.rmSync(folder, {
            recursive: true,
            force: true
        });
    }
});

// Test 4: Version 1 to version 5 migration
test("Upgrades version 1 to version 5 without losing users", () => {
    const folder = fs.mkdtempSync(
        path.join(os.tmpdir(), "cs-migration-v1-")
    );

    const filename = path.join(folder, "test.db");

    let db;

    try {
        db = openDatabase(filename);

        createUser(db);

        // Simulate version 1 database
        db.exec(`
            DROP TABLE incident_alert_links; DROP TABLE alert_context; DROP TABLE security_checks;
            DROP TABLE ssl_checks;
            DROP TABLE sessions;
            PRAGMA user_version = 1;
        `);

        db.close();
        db = undefined;

        // Upgrade to latest version
        db = openDatabase(filename);

        assert.equal(
            db.prepare("PRAGMA user_version")
                .get().user_version,
            5
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM users"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM sessions"
            ).get().total,
            0
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM ssl_checks"
            ).get().total,
            0
        );

    } finally {
        if (db) db.close();

        fs.rmSync(folder, {
            recursive: true,
            force: true
        });
    }
});

// Test 5: Version 2 to version 5 migration
test("Upgrades version 2 without losing existing records", () => {
    const folder = fs.mkdtempSync(
        path.join(os.tmpdir(), "cs-migration-v2-")
    );

    const filename = path.join(folder, "test.db");

    let db;

    try {
        db = openDatabase(filename);

        const userId = createUser(db);
        const websiteId = createWebsite(db, userId);

        // Create existing monitoring history
        db.prepare(`
            INSERT INTO monitoring_checks (
                website_id,
                status,
                response_ms,
                http_status
            )
            VALUES (?, 'online', 150, 200)
        `).run(websiteId);

        // Create existing authentication session
        db.prepare(`
            INSERT INTO sessions (
                token_hash,
                user_id,
                expires_at
            )
            VALUES (?, ?, ?)
        `).run(
            "test-session-hash",
            userId,
            Date.now() + 60000
        );

        // Simulate version 2 database
        db.exec(`
            DROP TABLE incident_alert_links; DROP TABLE alert_context; DROP TABLE security_checks;
            DROP TABLE ssl_checks;
            PRAGMA user_version = 2;
        `);

        db.close();
        db = undefined;

        // Upgrade to version 5
        db = openDatabase(filename);

        assert.equal(
            db.prepare("PRAGMA user_version")
                .get().user_version,
            5
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM users"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM websites"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM monitoring_checks"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM sessions"
            ).get().total,
            1
        );

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM ssl_checks"
            ).get().total,
            0
        );

        assert.equal(
            db.prepare(`
                SELECT response_ms
                FROM monitoring_checks
                WHERE website_id = ?
            `).get(websiteId).response_ms,
            150
        );

        assert.equal(
            db.prepare("PRAGMA integrity_check")
                .get().integrity_check,
            "ok"
        );

    } finally {
        if (db) db.close();

        fs.rmSync(folder, {
            recursive: true,
            force: true
        });
    }
});

// Test 6: SSL certificate storage
test("Stores SSL certificate monitoring results", () => {
    const db = openDatabase(":memory:");

    try {
        const userId = createUser(db);
        const websiteId = createWebsite(db, userId);

        db.prepare(`
            INSERT INTO ssl_checks (
                website_id,
                status,
                issuer,
                valid_from,
                valid_to,
                days_remaining,
                authorized,
                error_code
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
            websiteId,
            "valid",
            "Let's Encrypt",
            "2026-12-11T00:00:00.000Z",
            "2027-03-11T00:00:00.000Z",
            90,
            1,
            null
        );

        const result = db.prepare(`
            SELECT *
            FROM ssl_checks
            WHERE website_id = ?
        `).get(websiteId);

        assert.equal(result.status, "valid");
        assert.equal(result.issuer, "Let's Encrypt");
        assert.equal(result.days_remaining, 90);
        assert.equal(result.authorized, 1);
        assert.equal(result.error_code, null);
        assert.ok(result.checked_at);

        // Prevent multiple SSL rows per website
        assert.throws(() => {
            db.prepare(`
                INSERT INTO ssl_checks (
                    website_id,
                    status
                )
                VALUES (?, 'valid')
            `).run(websiteId);
        }, /UNIQUE constraint failed/);

    } finally {
        db.close();
    }
});

// Test 7: Reject invalid SSL data
test("Rejects invalid SSL statuses and foreign keys", () => {
    const db = openDatabase(":memory:");

    try {
        const userId = createUser(db);
        const websiteId = createWebsite(db, userId);

        const insert = db.prepare(`
            INSERT INTO ssl_checks (
                website_id,
                status,
                authorized
            )
            VALUES (?, ?, ?)
        `);

        // Invalid certificate status
        assert.throws(() => {
            insert.run(websiteId, "unknown", 0);
        }, /CHECK constraint failed/);

        // Invalid authorization value
        assert.throws(() => {
            insert.run(websiteId, "valid", 5);
        }, /CHECK constraint failed/);

        // Non-existent website
        assert.throws(() => {
            insert.run(999, "valid", 1);
        }, /FOREIGN KEY constraint failed/);

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM ssl_checks"
            ).get().total,
            0
        );

    } finally {
        db.close();
    }
});

// Test 8: Automatic SSL record deletion
test("Deletes SSL records when the associated website is deleted", () => {
    const db = openDatabase(":memory:");

    try {
        const userId = createUser(db);
        const websiteId = createWebsite(db, userId);

        db.prepare(`
            INSERT INTO ssl_checks (
                website_id,
                status,
                authorized
            )
            VALUES (?, 'valid', 1)
        `).run(websiteId);

        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM ssl_checks"
            ).get().total,
            1
        );

        // Delete the associated website
        db.prepare(`
            DELETE FROM websites
            WHERE id = ?
        `).run(websiteId);

        // SSL record must be deleted automatically
        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM ssl_checks"
            ).get().total,
            0
        );

        // User account must remain unaffected
        assert.equal(
            db.prepare(
                "SELECT COUNT(*) AS total FROM users"
            ).get().total,
            1
        );

    } finally {
        db.close();
    }
});

// Version 3 already contains SSL results; preserve them during migration.
test('Upgrades version 3 to version 5 and preserves SSL results', () => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-migration-v3-'));
    let db;
    try {
        const filename = path.join(folder, 'test.db');
        db = openDatabase(filename);
        const userId = createUser(db);
        const websiteId = createWebsite(db, userId);
        db.prepare("INSERT INTO ssl_checks(website_id,status,authorized) VALUES (?, 'valid',1)").run(websiteId);
        db.exec('DROP TABLE incident_alert_links; DROP TABLE alert_context; DROP TABLE security_checks; PRAGMA user_version=3;');
        db.close(); db = undefined;
        db = openDatabase(filename);
        assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
        assert.equal(db.prepare('SELECT status FROM ssl_checks WHERE website_id=?').get(websiteId).status, 'valid');
        assert.equal(db.prepare('SELECT COUNT(*) AS n FROM security_checks').get().n, 0);
        assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
        assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0);
    } finally {
        if(db) db.close();
        fs.rmSync(folder,{recursive:true,force:true});
    }
});

test('Upgrades version 4 preserving existing alerts and incidents', () => {
    const folder=fs.mkdtempSync(path.join(os.tmpdir(),'cs-migration-v4-'));
    const filename=path.join(folder,'test.db');
    let db;
    try {
        db=openDatabase(filename);
        const id=createUser(db);
        db.prepare("INSERT INTO alerts(user_id,severity,message) VALUES (?,'high','Existing alert')").run(id);
        db.prepare("INSERT INTO incidents(user_id,title,severity) VALUES (?,'Existing incident','medium')").run(id);
        db.exec('DROP TABLE incident_alert_links; DROP TABLE alert_context; PRAGMA user_version=4;');
        db.close();db=undefined;db=openDatabase(filename);
        assert.equal(db.prepare('PRAGMA user_version').get().user_version,5);
        assert.equal(db.prepare('SELECT message FROM alerts').get().message,'Existing alert');
        assert.equal(db.prepare('SELECT title FROM incidents').get().title,'Existing incident');
        assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0);
    } finally {if(db)db.close();fs.rmSync(folder,{recursive:true,force:true});}
});
