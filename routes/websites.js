
const express = require("express");

const {
    MonitoringError
} = require("../services/monitoring");

function createWebsiteRoutes(
    db,
    auth,
    origin,
    monitoring
) {
    const router = express.Router();

    const MAX_WEBSITES = 10;

    router.use(auth.requireAPI);

    // CSRF protection
    router.use((req, res, next) => {
        if (
            ["POST", "PUT", "DELETE", "PATCH"]
                .includes(req.method)
        ) {
            if (
                req.get("origin") !== origin ||
                req.get("X-CS-Request") !== "1" ||
                !req.is("application/json")
            ) {
                return res.status(403).json({
                    error: "Request rejected"
                });
            }
        }

        next();
    });

    // Validate website URLs
    function normalizeURL(value) {
        if (
            typeof value !== "string" ||
            value.length > 2048
        ) {
            return null;
        }

        try {
            const url = new URL(value.trim());

            if (!["http:", "https:"].includes(url.protocol)) {
                return null;
            }

            if (
                url.username ||
                url.password ||
                url.port ||
                url.search
            ) {
                return null;
            }

            if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(url.hostname)) {
                return null;
            }

            if (/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname)) {
                return null;
            }

            url.hash = "";

            return url.href.length <= 2048
                ? url.href
                : null;

        } catch {
            return null;
        }
    }

    // Retrieve websites and latest monitoring results
    router.get("/", (req, res) => {
        const websites = db.prepare(`
            SELECT
                w.id,
                w.name,
                w.url,
                w.created_at,
                m.status,
                m.response_ms,
                m.http_status,
                m.checked_at

            FROM websites w

            LEFT JOIN monitoring_checks m
            ON m.id = (
                SELECT id
                FROM monitoring_checks
                WHERE website_id = w.id
                ORDER BY checked_at DESC, id DESC
                LIMIT 1
            )

            WHERE w.user_id = ?
            ORDER BY w.id DESC

        `).all(req.userId);

        
const sslResults = db.prepare(`
    SELECT s.website_id, s.status
    FROM ssl_checks s
    INNER JOIN websites w
        ON w.id = s.website_id
    WHERE w.user_id = ?
`).all(req.userId);

const sslStatuses = new Map(
    sslResults.map(row => [
        row.website_id,
        row.status
    ])
);

res.json({
    total: websites.length,

    monitoring_active:
        req.app.locals.monitoringActive === true,

    websites: websites.map(website => ({
        ...website,

        ssl_status:
            sslStatuses.get(website.id) || "pending"
    }))
});

    });

    // Register a website
    router.post("/", (req, res) => {
        const body = req.body || {};

        const name = typeof body.name === "string"
            ? body.name.trim()
            : "";

        const url = normalizeURL(body.url);

        if (!name || name.length > 100 || !url) {
            return res.status(400).json({
                error: "Enter a valid website name and HTTP/HTTPS domain URL without query parameters"
            });
        }

        const count = db.prepare(`
            SELECT COUNT(*) AS total
            FROM websites
        `).get().total;

        if (count >= MAX_WEBSITES) {
            return res.status(400).json({
                error: "Server limit of 10 websites reached"
            });
        }

        const result = db.prepare(`
            INSERT INTO websites (user_id, name, url)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id, url) DO NOTHING
        `).run(req.userId, name, url);

        if (result.changes === 0) {
            return res.status(409).json({
                error: "Website already exists"
            });
        }

        res.status(201).json({
            message: "Website added successfully"
        });
    });

    // Delete a registered website
    router.delete("/:id", (req, res) => {
        const id = Number(req.params.id);

        if (
            !/^[1-9]\d*$/.test(req.params.id) ||
            !Number.isSafeInteger(id)
        ) {
            return res.status(400).json({
                error: "Invalid website ID"
            });
        }

        // Verify website ownership
        const website = db.prepare(`
            SELECT id
            FROM websites
            WHERE id = ? AND user_id = ?
        `).get(id, req.userId);

        if (!website) {
            return res.status(404).json({
                error: "Website not found"
            });
        }

        // Prevent deletion during monitoring
        if (monitoring.isChecking(id)) {
            return res.status(409).json({
                error: "Website is being monitored. Try again shortly."
            });
        }

        db.prepare(`
            DELETE FROM websites
            WHERE id = ? AND user_id = ?
        `).run(id, req.userId);

        res.json({
            message: "Website removed successfully"
        });
    });

    // Manual monitoring through the shared service
    router.post("/:id/check", async (req, res) => {
        const id = Number(req.params.id);

        if (
            !/^[1-9]\d*$/.test(req.params.id) ||
            !Number.isSafeInteger(id)
        ) {
            return res.status(400).json({
                error: "Invalid website ID"
            });
        }

        try {
            const result = await monitoring.runCheck(
                id,
                {
                    userId: req.userId,
                    cooldownSeconds: 30
                }
            );

            res.json({
                message: "Monitoring check completed",
                result
            });

        } catch (error) {
            if (error instanceof MonitoringError) {
                return res.status(error.statusCode).json({
                    error: error.message
                });
            }

            throw error;
        }
    });


// Website monitoring statistics for the last 30 days
router.get("/stats", (req, res) => {
    const stats = db.prepare(`
        SELECT
            COUNT(m.id) AS total_checks,

            COUNT(
                CASE WHEN m.status = 'online'
                THEN 1 END
            ) AS successful_checks,

            COUNT(
                CASE WHEN m.status = 'offline'
                THEN 1 END
            ) AS failed_checks,

            AVG(
                CASE WHEN m.status = 'online'
                THEN m.response_ms END
            ) AS average_response

        FROM websites w

        LEFT JOIN monitoring_checks m
        ON m.website_id = w.id
        AND m.checked_at >= datetime('now', '-30 days')

        WHERE w.user_id = ?

    `).get(req.userId);

    const uptime = stats.total_checks > 0

        ? Number((
            stats.successful_checks /
            stats.total_checks * 100
        ).toFixed(2))

        : null;

    res.json({
        total_checks: stats.total_checks,

        successful_checks: stats.successful_checks,

        failed_checks: stats.failed_checks,

        uptime_percentage: uptime,

        average_response_ms:
            stats.average_response === null
                ? null
                : Math.round(stats.average_response),

        period_days: 30
    });
});


// Retrieve recent monitoring history
router.get("/history", (req, res) => {
    const history = db.prepare(`
        SELECT
            m.id,
            w.id AS website_id,
            w.name AS website_name,
            w.url,
            m.status,
            m.response_ms,
            m.http_status,
            m.checked_at

        FROM monitoring_checks m

        INNER JOIN websites w
        ON m.website_id = w.id

        WHERE w.user_id = ?
        AND m.checked_at >= datetime('now', '-30 days')

        ORDER BY m.checked_at DESC, m.id DESC

        LIMIT 50

    `).all(req.userId);

    res.json({
        total: history.length,
        history
    });
});


    return router;
}

module.exports = createWebsiteRoutes;
