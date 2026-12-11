
const {
    createMonitor,
    BlockedTarget
} = require("./uptime");

class MonitoringError extends Error {
    constructor(message, statusCode) {
        super(message);

        this.name = "MonitoringError";
        this.statusCode = statusCode;
    }
}

function createMonitoringService(
    db,
    checkWebsite = createMonitor(
        process.env.MONITOR_ALLOWED_HOSTS || ""
    )
) {
    let activeWebsiteId = null;

    function isBusy() {
        return activeWebsiteId !== null;
    }

    function isChecking(id) {
        return activeWebsiteId === id;
    }

    // Shared lock for uptime and SSL checks
    async function runExclusive(id, task) {
        if (isBusy()) {
            throw new MonitoringError(
                "Monitoring is busy. Try again shortly.",
                429
            );
        }

        activeWebsiteId = id;

        try {
            return await task();

        } finally {
            activeWebsiteId = null;
        }
    }

    // Perform website uptime monitoring
    async function runCheck(id, options = {}) {
        const {
            userId = null,
            cooldownSeconds = 30
        } = options;

        if (!Number.isSafeInteger(id) || id <= 0) {
            throw new MonitoringError(
                "Invalid website ID",
                400
            );
        }

        if (
            !Number.isSafeInteger(cooldownSeconds) ||
            cooldownSeconds < 0
        ) {
            throw new MonitoringError(
                "Invalid monitoring interval",
                400
            );
        }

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

        if (isBusy()) {
            throw new MonitoringError(
                "Monitoring is busy. Try again shortly.",
                429
            );
        }

        const recent = db.prepare(`
            SELECT id
            FROM monitoring_checks
            WHERE website_id = ?
            AND checked_at >= datetime('now', ?)
            LIMIT 1
        `).get(
            id,
            `-${cooldownSeconds} seconds`
        );

        if (recent) {
            throw new MonitoringError(
                "Website was checked recently.",
                429
            );
        }

        return runExclusive(id, async () => {
            try {
                const result = await checkWebsite(
                    website.url
                );

                const saved = db.prepare(`
                    INSERT INTO monitoring_checks (
                        website_id,
                        status,
                        response_ms,
                        http_status
                    )
                    SELECT id, ?, ?, ?
                    FROM websites
                    WHERE id = ?
                    AND user_id = ?
                    AND url = ?
                `).run(
                    result.status,
                    result.response_ms,
                    result.http_status,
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

                return result;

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
        runCheck,
        runExclusive,
        isBusy,
        isChecking
    };
}

module.exports = {
    createMonitoringService,
    MonitoringError
};
