
const express = require("express");

const {
    MonitoringError
} = require("../services/monitoring");

function createSSLRoutes(db, auth, origin, sslMonitoring) {

    const router = express.Router();

    // Require authentication for all SSL APIs
    router.use(auth.requireAPI);

    // Protect requests that initiate SSL checks
    router.use((req, res, next) => {

        if (req.method === "GET") {
            return next();
        }

        if (
            req.get("Origin") !== origin ||
            req.get("X-CS-Request") !== "1"
        ) {
            return res.status(403).json({
                error: "Invalid request origin"
            });
        }

        if (!req.is("application/json")) {
            return res.status(415).json({
                error: "JSON content type required"
            });
        }

        next();
    });

    // GET: Retrieve SSL monitoring results
    router.get("/", (req, res) => {

        const websites = db.prepare(`
            SELECT

                w.id AS website_id,

                w.name AS website_name,

                w.url,

                COALESCE(s.status, 'pending')
                    AS status,

                s.issuer,

                s.valid_from,

                s.valid_to,

                s.days_remaining,

                s.authorized,

                s.error_code,

                s.checked_at

            FROM websites w

            LEFT JOIN ssl_checks s
                ON s.website_id = w.id

            WHERE w.user_id = ?

            ORDER BY w.id ASC

        `).all(req.userId);

        res.json({
            total: websites.length,
            websites
        });
    });

    // GET: SSL security statistics
    router.get("/stats", (req, res) => {

        const rows = db.prepare(`
            SELECT

                COALESCE(s.status, 'pending')
                    AS status,

                COUNT(*) AS total

            FROM websites w

            LEFT JOIN ssl_checks s
                ON s.website_id = w.id

            WHERE w.user_id = ?

            GROUP BY COALESCE(s.status, 'pending')

        `).all(req.userId);

        const stats = {
            total_websites: 0,
            valid: 0,
            expiring: 0,
            critical: 0,
            expired: 0,
            invalid: 0,
            unavailable: 0,
            pending: 0
        };

        for (const row of rows) {
            stats[row.status] = row.total;
            stats.total_websites += row.total;
        }

        res.json(stats);
    });

    // POST: Perform manual SSL check
    router.post("/:id/check", async (req, res, next) => {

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

            const result = await sslMonitoring.runCheck(
                id,
                {
                    userId: req.userId,
                    cooldownSeconds: 30
                }
            );

            res.json({
                message: "SSL certificate check completed",
                result
            });

        } catch (error) {

            if (error instanceof MonitoringError) {
                return res.status(
                    error.statusCode
                ).json({
                    error: error.message
                });
            }

            next(error);
        }
    });

    return router;
}

module.exports = createSSLRoutes;
