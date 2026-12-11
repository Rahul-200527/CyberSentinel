
const websiteForm = document.getElementById("website-form");
const websiteList = document.getElementById("website-list");
const websiteCount = document.getElementById("website-count");
const websiteMessage = document.getElementById("website-message");
const addWebsiteBtn = document.getElementById("add-website-btn");
const onlineCount = document.getElementById("online-count");

const uptimePercentage = document.getElementById("uptime-percentage");
const averageResponse = document.getElementById("average-response");
const totalChecks = document.getElementById("total-checks");
const failedChecks = document.getElementById("failed-checks");
const historyList = document.getElementById("monitoring-history-list");
const monitoringDataMessage = document.getElementById("monitoring-data-message");

let actionBusy = false;
let refreshPromise = null;

// Display messages
function showWebsiteMessage(message, success = false) {
    websiteMessage.textContent = message;
    websiteMessage.className = success ? "online" : "offline";
}

// Communicate with backend APIs
async function websiteRequest(url, method = "GET", body) {
    const options = {
        method,
        cache: "no-store",
        signal: AbortSignal.timeout(15000)
    };

    if (method !== "GET") {
        options.headers = {
            "Content-Type": "application/json",
            "X-CS-Request": "1"
        };

        options.body = JSON.stringify(body || {});
    }

    const response = await fetch(url, options);

    if (response.status === 401) {
        window.location.replace("/login");
        throw new Error("Session expired");
    }

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || "Request failed");
    }

    return data;
}

// Create safe table cells
function createCell(text) {
    const cell = document.createElement("td");
    cell.textContent = text;
    return cell;
}

// Display an empty table message
function showEmptyTable(table, columns, message) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = columns;
    cell.className = "empty-state";
    cell.textContent = message;

    row.appendChild(cell);
    table.replaceChildren(row);
}

// Convert SQLite UTC timestamps to local time
function formatCheckedAt(value) {
    if (!value) return "—";

    const date = new Date(
        value.replace(" ", "T") + "Z"
    );

    if (Number.isNaN(date.getTime())) {
        return "—";
    }

    return date.toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "medium"
    });
}

// Format response time
function formatResponse(value) {
    return value == null ? "—" : `${value} ms`;
}

// Create online/offline status cell
function createStatusCell(status, httpStatus) {
    const cell = createCell(
        status === "online"
            ? "● Online"
            : status === "offline"
                ? "● Offline"
                : "Pending"
    );

    cell.className = status || "pending";

    if (httpStatus) {
        cell.title = `HTTP ${httpStatus}`;
    }

    return cell;
}

// Create SSL certificate status cell
function createWebsiteSSLCell(value) {
    const labels = {
        valid: "Valid",
        expiring: "Expiring Soon",
        critical: "Critical",
        expired: "Expired",
        invalid: "Invalid",
        unavailable: "Unavailable",
        pending: "Pending"
    };

    const status = Object.hasOwn(labels, value)
        ? value
        : "pending";

    const cell = document.createElement("td");
    const badge = document.createElement("span");

    badge.textContent = labels[status];
    badge.className = `ssl-status ssl-${status}`;

    cell.appendChild(badge);

    return cell;
}

// Display registered websites
function renderWebsites(websites) {

    // Remove existing rows before refreshing
    websiteList.replaceChildren();

    if (websites.length === 0) {
        showEmptyTable(
            websiteList,
            6,
            "No websites registered yet."
        );

        return;
    }

    for (const website of websites) {
        const row = document.createElement("tr");
        const websiteCell = document.createElement("td");

        const title = document.createElement("div");
        title.className = "website-title";
        title.textContent = website.name;

        const address = document.createElement("span");
        address.className = "website-address";
        address.textContent = website.url;

        websiteCell.append(title, address);

        row.appendChild(websiteCell);

        // Website availability status
        row.appendChild(
            createStatusCell(
                website.status,
                website.http_status
            )
        );

        // Website response time
        row.appendChild(
            createCell(
                formatResponse(website.response_ms)
            )
        );

        // Display actual SSL certificate status
        row.appendChild(
            createWebsiteSSLCell(website.ssl_status)
        );

        // Last monitoring timestamp
        row.appendChild(
            createCell(
                formatCheckedAt(website.checked_at)
            )
        );

        const action = document.createElement("td");

        // Manual monitoring button
        const checkButton = document.createElement("button");

        checkButton.type = "button";
        checkButton.textContent = "Check Now";
        checkButton.className = "check-website-btn";

        checkButton.addEventListener("click", () => {
            checkWebsiteNow(website.id, checkButton);
        });

        // Delete website button
        const deleteButton = document.createElement("button");

        deleteButton.type = "button";
        deleteButton.textContent = "Delete";
        deleteButton.className = "delete-website-btn";

        deleteButton.addEventListener("click", () => {
            deleteWebsite(website.id, deleteButton);
        });

        action.append(checkButton, deleteButton);

        row.appendChild(action);
        websiteList.appendChild(row);
    }
}

// Display uptime statistics
function renderStatistics(stats) {
    uptimePercentage.textContent =
        stats.uptime_percentage == null
            ? "—"
            : `${stats.uptime_percentage.toFixed(2)}%`;

    averageResponse.textContent =
        formatResponse(stats.average_response_ms);

    totalChecks.textContent = stats.total_checks;
    failedChecks.textContent = stats.failed_checks;
}

// Display monitoring history
function renderHistory(history) {
    historyList.replaceChildren();

    if (history.length === 0) {
        showEmptyTable(
            historyList,
            5,
            "No monitoring history available."
        );

        return;
    }

    for (const record of history) {
        const row = document.createElement("tr");

        row.appendChild(
            createCell(record.website_name)
        );

        row.appendChild(
            createStatusCell(
                record.status,
                record.http_status
            )
        );

        row.appendChild(
            createCell(record.http_status ?? "—")
        );

        row.appendChild(
            createCell(
                formatResponse(record.response_ms)
            )
        );

        row.appendChild(
            createCell(
                formatCheckedAt(record.checked_at)
            )
        );

        historyList.appendChild(row);
    }
}

// Refresh all monitoring information
function refreshMonitoringDashboard() {
    if (refreshPromise) {
        return refreshPromise;
    }

    refreshPromise = Promise.all([
        websiteRequest("/api/websites"),
        websiteRequest("/api/websites/stats"),
        websiteRequest("/api/websites/history")
    ])
        .then(([websites, stats, history]) => {

            // Update registered website count
            websiteCount.textContent = websites.total;

            // Update monitoring engine status
            const engineStatus = document.getElementById(
                "monitoring-engine-status"
            );

            engineStatus.textContent =
                websites.monitoring_active
                    ? "Automatic mode"
                    : "Manual mode";

            engineStatus.className =
                websites.monitoring_active
                    ? "online"
                    : "pending";

            // Update online website count
            onlineCount.textContent =
                websites.websites.filter(
                    website => website.status === "online"
                ).length;

            // Update dashboard sections
            renderWebsites(websites.websites);
            renderStatistics(stats);
            renderHistory(history.history);

            monitoringDataMessage.className = "online";

            monitoringDataMessage.textContent =
                "Dashboard updated: " +
                new Date().toLocaleTimeString("en-IN");
        })
        .catch(error => {
            monitoringDataMessage.className = "offline";

            monitoringDataMessage.textContent =
                "Dashboard refresh failed. Data may be outdated. " +
                error.message;
        })
        .finally(() => {
            refreshPromise = null;
        });

    return refreshPromise;
}

// Register a website
websiteForm.addEventListener("submit", async event => {
    event.preventDefault();

    if (actionBusy) return;

    const name = document
        .getElementById("website-name")
        .value.trim();

    const url = document
        .getElementById("website-url")
        .value.trim();

    if (!document.getElementById("website-authorized").checked) {
        return showWebsiteMessage(
            "Confirm that you have permission to monitor this website."
        );
    }

    actionBusy = true;
    addWebsiteBtn.disabled = true;

    try {
        if (refreshPromise) await refreshPromise;

        const data = await websiteRequest(
            "/api/websites",
            "POST",
            { name, url }
        );

        websiteForm.reset();

        showWebsiteMessage(data.message, true);

        await refreshMonitoringDashboard();

    } catch (error) {
        showWebsiteMessage(error.message);

    } finally {
        actionBusy = false;
        addWebsiteBtn.disabled = false;
    }
});

// Delete a website
async function deleteWebsite(id, button) {
    if (actionBusy) return;

    if (!confirm(
        "Remove this website and its associated monitoring history?"
    )) {
        return;
    }

    actionBusy = true;
    button.disabled = true;

    try {
        if (refreshPromise) await refreshPromise;

        const data = await websiteRequest(
            `/api/websites/${id}`,
            "DELETE"
        );

        showWebsiteMessage(data.message, true);

        await refreshMonitoringDashboard();

    } catch (error) {
        showWebsiteMessage(error.message);

    } finally {
        actionBusy = false;
        button.disabled = false;
    }
}

// Perform manual website monitoring
async function checkWebsiteNow(id, button) {
    if (actionBusy) return;

    actionBusy = true;
    button.disabled = true;
    button.textContent = "Checking...";

    try {
        if (refreshPromise) await refreshPromise;

        const data = await websiteRequest(
            `/api/websites/${id}/check`,
            "POST",
            {}
        );

        showWebsiteMessage(
            data.message +
            ` — ${data.result.status.toUpperCase()}`,
            data.result.status === "online"
        );

        await refreshMonitoringDashboard();

    } catch (error) {
        showWebsiteMessage(error.message);

    } finally {
        actionBusy = false;
        button.disabled = false;
        button.textContent = "Check Now";
    }
}

// Initial dashboard loading
refreshMonitoringDashboard();

// Automatically refresh every 30 seconds
setInterval(() => {
    if (!actionBusy && !document.hidden) {
        refreshMonitoringDashboard();
    }
}, 30000);

// Refresh when the user returns to the browser tab
document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !actionBusy) {
        refreshMonitoringDashboard();
    }
});
