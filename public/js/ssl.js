
(() => {
    "use strict";

    const certificateList = document.getElementById(
        "ssl-certificate-list"
    );

    const message = document.getElementById(
        "ssl-message"
    );

    const statistics = {
        total_websites: "ssl-total-websites",
        valid: "ssl-valid-count",
        expiring: "ssl-expiring-count",
        critical: "ssl-critical-count",
        expired: "ssl-expired-count",
        invalid: "ssl-invalid-count",
        unavailable: "ssl-unavailable-count",
        pending: "ssl-pending-count"
    };

    const statusLabels = {
        valid: "Valid",
        expiring: "Expiring Soon",
        critical: "Critical",
        expired: "Expired",
        invalid: "Invalid",
        unavailable: "Unavailable",
        pending: "Pending"
    };

    let actionBusy = false;
    let refreshPromise = null;

    // Communicate with SSL APIs
    async function sslRequest(url, method = "GET") {

        const options = {
            method,
            cache: "no-store",
            credentials: "same-origin",
            signal: AbortSignal.timeout(20000)
        };

        if (method === "POST") {
            options.headers = {
                "Content-Type": "application/json",
                "X-CS-Request": "1"
            };

            options.body = JSON.stringify({});
        }

        const response = await fetch(url, options);

        if (response.status === 401) {
            window.location.href = "/login";
            throw new Error("Session expired");
        }

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "SSL request failed"
            );
        }

        return data;
    }

    // Display messages
    function showMessage(text, type = "success") {
        message.textContent = text;
        message.className = `ssl-message ${type}`;
    }

    // Format certificate dates
    function formatDate(value) {

        if (!value) return "—";

        const normalized =
            /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/
                .test(value)
                ? value.replace(" ", "T") + "Z"
                : value;

        const date = new Date(normalized);

        if (Number.isNaN(date.getTime())) {
            return "—";
        }

        return date.toLocaleString("en-IN", {
            dateStyle: "medium",
            timeStyle: "short"
        });
    }

    // Create safe table cells
    function createCell(value) {
        const cell = document.createElement("td");

        cell.textContent = value ?? "—";

        return cell;
    }

    // Update SSL statistics cards
    function renderStatistics(data) {

        for (const [key, id] of Object.entries(statistics)) {

            const element = document.getElementById(id);

            element.textContent = data[key] ?? 0;
        }
    }

    // Create SSL status indicator
    function createStatusCell(website) {

        const cell = document.createElement("td");
        const status = document.createElement("span");

        const value = Object.hasOwn(
            statusLabels,
            website.status
        ) ? website.status : "pending";

        status.textContent = statusLabels[value];

        status.className = `ssl-status ssl-${value}`;

        if (website.error_code) {
            status.title = website.error_code;
        }

        cell.appendChild(status);

        return cell;
    }

    // Enable or disable manual check buttons
    function updateButtons() {

        certificateList
            .querySelectorAll(".ssl-check-btn")
            .forEach(button => {
                button.disabled = actionBusy;
            });
    }

    // Display certificate information
    function renderCertificates(websites) {

        certificateList.replaceChildren();

        if (websites.length === 0) {

            const row = document.createElement("tr");

            const cell = createCell(
                "No websites registered for SSL monitoring."
            );

            cell.colSpan = 9;
            cell.className = "empty-state";

            row.appendChild(cell);
            certificateList.appendChild(row);

            return;
        }

        for (const website of websites) {

            const row = document.createElement("tr");

            // Website name and URL
            const websiteCell = document.createElement("td");

            const name = document.createElement("strong");
            name.textContent = website.website_name;

            const url = document.createElement("div");
            url.textContent = website.url;
            url.className = "ssl-website-url";

            websiteCell.append(name, url);

            row.appendChild(websiteCell);

            // SSL status
            row.appendChild(createStatusCell(website));

            // Certificate issuer
            row.appendChild(
                createCell(website.issuer)
            );

            // Certificate validity
            row.appendChild(
                createCell(formatDate(website.valid_from))
            );

            row.appendChild(
                createCell(formatDate(website.valid_to))
            );

            // Days remaining
            row.appendChild(
                createCell(
                    website.days_remaining === null
                        ? "—"
                        : `${website.days_remaining} days`
                )
            );

            // Certificate trust
            const trust =
                website.authorized === 1
                    ? "Trusted"
                    : website.authorized === 0
                        ? "Not verified"
                        : "—";

            row.appendChild(createCell(trust));

            // Last checked
            row.appendChild(
                createCell(formatDate(website.checked_at))
            );

            // Manual SSL check button
            const actionCell = document.createElement("td");

            const button = document.createElement("button");

            button.type = "button";
            button.className = "ssl-check-btn";
            button.textContent = "Check SSL";
            button.disabled = actionBusy;

            button.addEventListener("click", () => {
                checkCertificate(website.website_id);
            });

            actionCell.appendChild(button);
            row.appendChild(actionCell);

            certificateList.appendChild(row);
        }
    }

    // Refresh SSL dashboard
    function refreshSSL(showStatus = true) {

        if (refreshPromise) {
            return refreshPromise;
        }

        refreshPromise = Promise.all([
            sslRequest("/api/ssl"),
            sslRequest("/api/ssl/stats")
        ])

        .then(([results, stats]) => {

            renderStatistics(stats);

            renderCertificates(results.websites);

            if (showStatus) {
                showMessage(
                    "SSL dashboard updated: " +
                    new Date().toLocaleTimeString("en-IN")
                );
            }
        })

        .catch(error => {

            showMessage(
                "SSL dashboard refresh failed. " +
                "Data may be outdated. " +
                error.message,
                "error"
            );

            throw error;
        })

        .finally(() => {
            refreshPromise = null;
        });

        return refreshPromise;
    }

    // Perform manual SSL certificate check
    async function checkCertificate(id) {

        if (actionBusy) return;

        actionBusy = true;

        updateButtons();

        showMessage(
            "Checking SSL certificate...",
            "pending"
        );

        try {

            if (refreshPromise) {
                await refreshPromise;
            }

            const data = await sslRequest(
                `/api/ssl/${id}/check`,
                "POST"
            );

            await refreshSSL(false);

            const status = data.result.status;

            showMessage(
                "SSL check completed: " +
                (statusLabels[status] || status),
                status === "valid"
                    ? "success"
                    : "warning"
            );

        } catch (error) {

            showMessage(
                error.message,
                "error"
            );

        } finally {

            actionBusy = false;

            updateButtons();
        }
    }

    // Initial dashboard loading
    refreshSSL().catch(() => {});

    // Refresh every 30 seconds
    setInterval(() => {

        if (!actionBusy && !document.hidden) {
            refreshSSL().catch(() => {});
        }

    }, 30000);

    // Refresh when returning to dashboard
    document.addEventListener(
        "visibilitychange",
        () => {

            if (!document.hidden && !actionBusy) {
                refreshSSL().catch(() => {});
            }
        }
    );

})();
