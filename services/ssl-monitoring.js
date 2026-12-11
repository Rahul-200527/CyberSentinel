
const { createSSLMonitor } = require("./ssl");

const {
    MonitoringError
} = require("./monitoring");

const {
    BlockedTarget
} = require("./uptime");

function createSSLMonitoringService(
    db,
    monitoring,
    checkSSL = createSSLMonitor(
        process.env.MONITOR_ALLOWED_HOSTS || ""
    )
) {
    async function runCheck(id, options = {}) {
        const {
            userId = null,
            cooldownSeconds = 30
        } = options;

        // Validate website ID
        if (!Number.isSafeInteger(id) || id <= 0) {
            throw new MonitoringError(
                "Invalid website ID",
                400
            );
        }

        // Validate monitoring cooldown
        if (
            !Number.isSafeInteger(cooldownSeconds) ||
            cooldownSeconds < 0
        ) {
            throw new MonitoringError(
                "Invalid monitoring interval",
                400
            );
        }

        // Verify website ownership
        const website = userId === null

            ? db.prepare(`
                SELECT id, user_id, url
                FROM websites
                WHERE id = ?
            `).get(id)

            : db.prepare(`
                SELECT id, user_id, url
                FROM websites
                WHERE id = ? AND user_id = ?
            `).get(id, userId);

        if (!website) {
            throw new MonitoringError(
                "Website not found",
                404
            );
        }

        // Share uptime monitoring concurrency lock
        if (monitoring.isBusy()) {
            throw new MonitoringError(
                "Monitoring is busy. Try again shortly.",
                429
            );
        }

        // Prevent repeated SSL checks
        const recent = db.prepare(`
            SELECT website_id
            FROM ssl_checks
            WHERE website_id = ?
            AND checked_at >= datetime('now', ?)
        `).get(
            id,
            `-${cooldownSeconds} seconds`
        );

        if (recent) {
            throw new MonitoringError(
                "SSL certificate was checked recently.",
                429
            );
        }

        return monitoring.runExclusive(id, async () => {
            try {
                // Execute SSL certificate monitoring
                const result = await checkSSL(
                    website.url
                );

                // Normalize certificate issuer
                const issuer = Array.isArray(result.issuer)
                    ? result.issuer.join(", ").slice(0, 500)
                    : typeof result.issuer === "string"
                        ? result.issuer.slice(0, 500)
                        : null;

                // Insert or update latest SSL result
                const saved = db.prepare(`
                    INSERT INTO ssl_checks (
                        website_id,
                        status,
                        issuer,
                        valid_from,
                        valid_to,
                        days_remaining,
                        authorized,
                        error_code,
                        checked_at
                    )

                    SELECT
                        id, ?, ?, ?, ?, ?, ?, ?,
                        CURRENT_TIMESTAMP

                    FROM websites

                    WHERE id = ?
                    AND user_id = ?
                    AND url = ?

                    ON CONFLICT(website_id)
                    DO UPDATE SET

                        status = excluded.status,

                        issuer = excluded.issuer,

                        valid_from = excluded.valid_from,

                        valid_to = excluded.valid_to,

                        days_remaining =
                            excluded.days_remaining,

                        authorized = excluded.authorized,

                        error_code = excluded.error_code,

                        checked_at = excluded.checked_at

                `).run(
                    result.status,
                    issuer,
                    result.valid_from,
                    result.valid_to,
                    result.days_remaining,
                    result.authorized ? 1 : 0,
                    result.error_code,
                    website.id,
                    website.user_id,
                    website.url
                );

                if (!saved.changes) {
                    throw new MonitoringError(
                        "Website no longer exists",
                        404
                    );
                }

                // Return saved certificate result
                return db.prepare(`
                    SELECT *
                    FROM ssl_checks
                    WHERE website_id = ?
                `).get(website.id);

            } catch (error) {

                if (error instanceof BlockedTarget) {
                    throw new MonitoringError(
                        error.message,
                        400
                    );
                }

                throw error;
            }
        });
    }

    return {
        runCheck
    };
}

module.exports = {
    createSSLMonitoringService
};
