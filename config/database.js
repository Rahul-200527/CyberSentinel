const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");
const fs = require("node:fs");

const DB_PATH = path.join(__dirname, "..", "database", "cybersentinel.db");

function openDatabase(filename = DB_PATH) {
  if (filename !== ":memory:") {
    fs.mkdirSync(path.dirname(filename), {
      recursive: true,
    });
  }

  const db = new DatabaseSync(filename, {
    enableForeignKeyConstraints: true,
    allowExtension: false,
  });

  try {
    db.exec("PRAGMA busy_timeout = 3000;");
    db.exec("PRAGMA journal_mode = WAL;");

    const version = db.prepare("PRAGMA user_version").get().user_version;

    if (version === 0) {
      db.exec(`
                BEGIN;

                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) STRICT;

                CREATE TABLE websites (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL
                        REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(user_id, url)
                ) STRICT;

                CREATE TABLE monitoring_checks (
                    id INTEGER PRIMARY KEY,
                    website_id INTEGER NOT NULL
                        REFERENCES websites(id) ON DELETE CASCADE,
                    status TEXT NOT NULL
                        CHECK(status IN ('online', 'offline')),
                    response_ms INTEGER CHECK(response_ms >= 0),
                    http_status INTEGER
                        CHECK(http_status BETWEEN 100 AND 599),
                    checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) STRICT;

                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL
                        REFERENCES users(id) ON DELETE CASCADE,
                    severity TEXT NOT NULL
                        CHECK(severity IN (
                            'low', 'medium', 'high', 'critical'
                        )),
                    message TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0
                        CHECK(is_read IN (0, 1)),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) STRICT;

                CREATE TABLE incidents (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL
                        REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL
                        CHECK(severity IN (
                            'low', 'medium', 'high', 'critical'
                        )),
                    status TEXT NOT NULL DEFAULT 'open'
                        CHECK(status IN (
                            'open', 'investigating', 'resolved'
                        )),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) STRICT;

                CREATE INDEX idx_checks_website_time
                    ON monitoring_checks(website_id, checked_at);

                CREATE INDEX idx_alerts_user
                    ON alerts(user_id);

                CREATE INDEX idx_incidents_user
                    ON incidents(user_id);

                PRAGMA user_version = 1;

                COMMIT;
            `);
    } else if (
    version !== 1 &&
    version !== 2 &&
    version !== 3 &&
    version !== 4 &&
    version !== 5
) {
      throw new Error("Unsupported database schema version");
    }

    if (version < 2) {
      db.exec(`
        BEGIN;

        CREATE TABLE sessions (
            token_hash TEXT PRIMARY KEY NOT NULL,

            user_id INTEGER NOT NULL
                REFERENCES users(id) ON DELETE CASCADE,

            expires_at INTEGER NOT NULL,

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        ) STRICT;

        CREATE INDEX idx_sessions_expiry
            ON sessions(expires_at);

        CREATE INDEX idx_sessions_user
            ON sessions(user_id);

        PRAGMA user_version = 2;

        COMMIT;
    `);
    }

// Version 3: SSL certificate monitoring
if (version < 3) {
    db.exec(`
        BEGIN;

        CREATE TABLE ssl_checks (
            website_id INTEGER PRIMARY KEY
                REFERENCES websites(id) ON DELETE CASCADE,

            status TEXT NOT NULL CHECK(status IN (
                'valid',
                'expiring',
                'critical',
                'expired',
                'invalid',
                'unavailable'
            )),

            issuer TEXT,

            valid_from TEXT,

            valid_to TEXT,

            days_remaining INTEGER,

            authorized INTEGER NOT NULL DEFAULT 0
                CHECK(authorized IN (0, 1)),

            error_code TEXT,

            checked_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP

        ) STRICT;

        PRAGMA user_version = 3;

        COMMIT;
    `);
}


    if (version < 4) {
      db.exec(`BEGIN;
        CREATE TABLE security_checks (
          website_id INTEGER PRIMARY KEY REFERENCES websites(id) ON DELETE CASCADE,
          status TEXT NOT NULL CHECK(status IN ('checked','unavailable')),
          score INTEGER CHECK(score BETWEEN 0 AND 100),
          grade TEXT CHECK(grade IN ('good','moderate','weak','poor')),
          checks_json TEXT NOT NULL CHECK(json_valid(checks_json)),
          http_status INTEGER CHECK(http_status BETWEEN 100 AND 599),
          error_code TEXT,
          checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          CHECK((status='checked' AND score IS NOT NULL AND grade IS NOT NULL) OR (status='unavailable' AND score IS NULL AND grade IS NULL))
        ) STRICT;
        PRAGMA user_version = 4;
        COMMIT;`);
    }
    if (version < 5) {
      db.exec(`BEGIN;
        CREATE TABLE alert_context (
          alert_id INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          rule_key TEXT NOT NULL,
          last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          resolved_at TEXT
        ) STRICT;
        CREATE UNIQUE INDEX idx_active_alert_rule ON alert_context(user_id, rule_key) WHERE resolved_at IS NULL;
        CREATE TABLE incident_alert_links (
          incident_id INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
          alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE
        ) STRICT;
        PRAGMA user_version = 5;
        COMMIT;`);
    }
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function databaseHealthy(db) {
  try {
    db.prepare("SELECT id FROM users LIMIT 1").get();
    return true;
  } catch {
    return false;
  }
}

module.exports = {
  openDatabase,
  databaseHealthy,
};
