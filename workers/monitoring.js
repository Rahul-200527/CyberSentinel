
const {
    MonitoringError
} = require("../services/monitoring");

// Validate history retention configuration
function validateRetention(days) {
    if (
        !Number.isSafeInteger(days) ||
        days < 1 ||
        days > 365
    ) {
        throw new Error(
            "Retention must be between 1 and 365 days"
        );
    }
}

// Delete expired monitoring records
function cleanupHistory(db, retentionDays = 30) {
    validateRetention(retentionDays);

    const result = db.prepare(`
        DELETE FROM monitoring_checks
        WHERE checked_at < datetime('now', ?)
    `).run(`-${retentionDays} days`);

    return result.changes;
}

// Start automatic monitoring
function startMonitoringWorker(
    db,
    monitoring,
    options = {}
) {
    const intervalSeconds =
        options.intervalSeconds ?? 300;

    const retentionDays =
        options.retentionDays ?? 30;

    const sslMonitoring =
        options.sslMonitoring ?? null;

    const sslIntervalSeconds =
        options.sslIntervalSeconds ?? 86400;

    // Validate uptime monitoring interval
    if (
        !Number.isSafeInteger(intervalSeconds) ||
        intervalSeconds < 60 ||
        intervalSeconds > 3600
    ) {
        throw new Error(
            "Monitoring interval must be between 60 and 3600 seconds"
        );
    }

    // Validate SSL monitoring interval
    if (
        !Number.isSafeInteger(sslIntervalSeconds) ||
        sslIntervalSeconds < 3600 ||
        sslIntervalSeconds > 604800
    ) {
        throw new Error(
            "Invalid SSL monitoring interval"
        );
    }

    validateRetention(retentionDays);

    const CLEANUP_INTERVAL = 24 * 60 * 60 * 1000;

    let timer = null;
    let currentCycle = null;
    let stopped = false;
    let lastCleanup = null;

    // Automatic history cleanup
    function runCleanup() {
        const now = Date.now();

        if (
            lastCleanup !== null &&
            now - lastCleanup < CLEANUP_INTERVAL
        ) {
            return;
        }

        try {
            const removed = cleanupHistory(
                db,
                retentionDays
            );

            lastCleanup = now;

            console.log(
                `[Monitoring] History cleanup: ` +
                `${removed} expired records removed`
            );

        } catch {
            console.error(
                "[Monitoring] History cleanup failed"
            );
        }
    }

    // Perform automatic uptime checks
    async function runUptimeChecks() {

        const websites = db.prepare(`
            SELECT id
            FROM websites
            ORDER BY id ASC
        `).all();

        for (const website of websites) {

            if (stopped) break;

            try {
                const result = await monitoring.runCheck(
                    website.id,
                    {
                        cooldownSeconds: 30
                    }
                );

                console.log(
                    `[Monitoring] Website ${website.id}: ` +
                    result.status.toUpperCase()
                );

            } catch (error) {

                if (error instanceof MonitoringError) {
                    console.log(
                        `[Monitoring] Website ${website.id}: ` +
                        error.message
                    );

                    continue;
                }

                console.error(
                    `[Monitoring] Check failed for website ${website.id}`
                );
            }
        }
    }

    // Perform automatic SSL checks
    async function runSSLChecks() {

        if (!sslMonitoring || stopped) {
            return;
        }

        // Select websites whose SSL check is due
        const websites = db.prepare(`
            SELECT w.id

            FROM websites w

            LEFT JOIN ssl_checks s
                ON s.website_id = w.id

            WHERE s.website_id IS NULL

                OR s.checked_at < datetime('now', ?)

            ORDER BY w.id ASC

        `).all(`-${sslIntervalSeconds} seconds`);

        for (const website of websites) {

            if (stopped) break;

            try {
                const result = await sslMonitoring.runCheck(
                    website.id,
                    {
                        cooldownSeconds:
                            sslIntervalSeconds
                    }
                );

                console.log(
                    `[SSL] Website ${website.id}: ` +
                    result.status.toUpperCase()
                );

                if (result.days_remaining !== null) {
                    console.log(
                        `[SSL] Days remaining: ` +
                        result.days_remaining
                    );
                }

            } catch (error) {

                if (error instanceof MonitoringError) {
                    console.log(
                        `[SSL] Website ${website.id}: ` +
                        error.message
                    );

                    continue;
                }

                console.error(
                    `[SSL] Check failed for website ${website.id}`
                );
            }
        }
    }

    // Security analysis uses the same daily schedule and shared lock.
    async function runSecurityChecks() {
        if (!options.securityMonitoring || stopped) return;
        const due = db.prepare(`SELECT w.id FROM websites w LEFT JOIN security_checks s ON s.website_id=w.id
            WHERE s.website_id IS NULL OR s.checked_at < datetime('now','-1 day') ORDER BY w.id`).all();
        for (const website of due) {
            if (stopped) break;
            try {
                const result = await options.securityMonitoring.runCheck(website.id,{cooldownSeconds:86400});
                console.log(`[Security] Website ${website.id}: ${result.score === null ? result.status : result.score+'/100'}`);
            } catch(error) {console.log(`[Security] Website ${website.id}: ${error instanceof MonitoringError ? error.message : 'Check failed'}`);}
        }
    }

    // Execute complete monitoring cycle
    async function runCycle() {

        if (stopped) return;

        runCleanup();

        await runUptimeChecks();

        if (!stopped) {
            await runSSLChecks();
            await runSecurityChecks();
            if (!stopped && options.scanAlerts) {
                try { const n=await options.scanAlerts(); console.log(`[Alerts] ${n} new alerts`); }
                catch { console.error("[Alerts] Evaluation failed"); }
            }
        }
    }

    // Schedule next monitoring cycle
    function schedule(delay) {

        if (stopped) return;

        timer = setTimeout(() => {

            timer = null;

            currentCycle = runCycle()

                .catch(() => {
                    console.error(
                        "[Monitoring] Monitoring cycle failed"
                    );
                })

                .finally(() => {

                    currentCycle = null;

                    if (!stopped) {
                        schedule(
                            intervalSeconds * 1000
                        );
                    }
                });

        }, delay);
    }

    // Safely stop all monitoring
    async function stop() {

        stopped = true;

        if (timer !== null) {
            clearTimeout(timer);
            timer = null;
        }

        if (currentCycle) {
            await currentCycle;
        }

        console.log(
            "[Monitoring] Scheduler stopped"
        );
    }

    console.log(
        `[Monitoring] Scheduler started — ` +
        `${intervalSeconds} seconds between cycles`
    );

    console.log(
        `[Monitoring] History retention: ` +
        `${retentionDays} days`
    );

    if (sslMonitoring) {
        console.log(
            `[SSL] Automatic monitoring enabled — ` +
            `${sslIntervalSeconds / 3600} hours between checks`
        );
    }

    // Execute first cycle immediately
    schedule(0);

    return {
        stop
    };
}

module.exports = {
    startMonitoringWorker,
    cleanupHistory
};
