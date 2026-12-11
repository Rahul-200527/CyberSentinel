
const connection = document.getElementById("connection-status");
const backend = document.getElementById("backend-status");
const database = document.getElementById("database-status");
const uptime = document.getElementById("server-uptime");
const lastChecked = document.getElementById("last-checked");
const activityTitle = document.getElementById("activity-title");
const activityMessage = document.getElementById("activity-message");
const refreshBtn = document.getElementById("refresh-btn");

let checking = false;
let timer;

function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = Math.floor(seconds % 60);

    return `${days}d ${hours}h ${minutes}m ${secs}s`;
}

async function checkBackend() {
    if (checking) return;

    checking = true;
    clearTimeout(timer);
    refreshBtn.disabled = true;

    try {
        const response = await fetch("/api/health", {
            cache: "no-store",
            signal: AbortSignal.timeout(5000)
        });

        if (response.status === 401) {
            window.location.replace("/login");
        return;
    }

        if (!response.ok) {
            throw new Error("Backend unavailable");
        }

        const data = await response.json();

        if (
            data.status !== "Running" ||
            !Number.isFinite(data.uptime) ||
            data.uptime < 0
        ) {
            throw new Error("Invalid backend response");
        }

        const dbConnected = data.database === "Connected";

        connection.textContent = dbConnected
            ? "● System Online"
            : "● System Degraded";

        connection.className = dbConnected
            ? "connection-status online"
            : "connection-status yellow";

        backend.textContent = "Operational";
        backend.className = "online";

        database.textContent = dbConnected
            ? "Connected"
            : "Unavailable";

        database.className = dbConnected
            ? "online"
            : "offline";

        uptime.textContent = formatUptime(data.uptime);

        activityTitle.textContent = dbConnected
            ? "System health check successful"
            : "Database connection issue";

        activityMessage.textContent = dbConnected
            ? "Node.js backend and SQLite database are operational."
            : "Backend is running, but the database is unavailable.";

    } catch (error) {
        connection.textContent = "● System Offline";
        connection.className = "connection-status offline";

        backend.textContent = "Unavailable";
        backend.className = "offline";

        database.textContent = "Unknown";
        database.className = "pending";

        uptime.textContent = "—";

        activityTitle.textContent = "Backend connection failed";
        activityMessage.textContent =
            "Check whether the Node.js server is running.";

    } finally {
        lastChecked.textContent =
            `Last checked: ${new Date().toLocaleString()}`;

        refreshBtn.disabled = false;
        checking = false;

        timer = setTimeout(checkBackend, 10000);
    }
}

refreshBtn.addEventListener("click", checkBackend);

checkBackend();

const logoutBtn = document.getElementById("logout-btn");

logoutBtn.addEventListener("click", async () => {
    logoutBtn.disabled = true;

    try {
        const response = await fetch("/api/auth/logout", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CS-Request": "1"
            },
            body: "{}",
            signal: AbortSignal.timeout(5000)
        });

        if (!response.ok) {
            throw new Error("Logout failed");
        }

        window.location.replace("/login");

    } catch {
        alert("Unable to log out. Please try again.");
        logoutBtn.disabled = false;
    }
});