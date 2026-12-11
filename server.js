const express = require("express");
const helmet = require("helmet");
const path = require("node:path");

const { openDatabase, databaseHealthy } = require("./config/database");

const createReportsRoutes = require("./routes/reports");
const createOperationsRoutes = require("./routes/operations");
const {scanAlerts} = require("./services/operations");
const createAuth = require("./routes/auth");
const createWebsiteRoutes = require("./routes/websites");
const createServerRoutes = require("./routes/server-monitoring");
const createSecurityRoutes = require("./routes/security");
const {createSecurityMonitoringService} = require("./services/security-monitoring");
const createSSLRoutes = require("./routes/ssl");

const {
    createSSLMonitoringService
} = require("./services/ssl-monitoring");

const { createMonitoringService } = require("./services/monitoring");

function createApp(db, options) {
  const app = express();

  const publicPath = path.join(__dirname, "public");

  const auth = createAuth(db, options);

  app.disable("x-powered-by");

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          upgradeInsecureRequests: options.production ? [] : null,
        },
      },
      strictTransportSecurity: options.production,
    }),
  );

  app.use(express.json({ limit: "16kb" }));

  app.use("/api", (req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });

  // Public CSS, JavaScript and assets
  app.use("/css", express.static(path.join(publicPath, "css")));

  app.use("/js", express.static(path.join(publicPath, "js")));

  app.use("/assets", express.static(path.join(publicPath, "assets")));

  // Authentication APIs
  app.use("/api/auth", auth.router);

  // Initialize shared monitoring service
  const monitoring = createMonitoringService(db, options.monitorCheck);

  // Make the service available to the background worker
  app.locals.monitoring = monitoring;

  app.locals.monitoringActive = false;
  const sslMonitoring = createSSLMonitoringService(
    db,
    monitoring,
    options.sslCheck
);

app.locals.sslMonitoring = sslMonitoring;

app.use(
    "/api/ssl",
    createSSLRoutes(
        db,
        auth,
        options.origin,
        sslMonitoring
    )
);

  const securityMonitoring = createSecurityMonitoringService(db, monitoring, options.securityCheck);
  app.locals.securityMonitoring = securityMonitoring;
  app.use("/api/security", createSecurityRoutes(db, auth, options.origin, securityMonitoring));

  app.use("/api/server-monitoring", createServerRoutes(db, auth, {
    ownerEmail: options.serverOwnerEmail,
    filename: options.serverSnapshotPath || path.join(__dirname, "database", "server-snapshot.json")
  }));

  app.use("/api/reports", createReportsRoutes(db, auth, {
    ownerEmail: options.serverOwnerEmail,
    filename: options.serverSnapshotPath || path.join(__dirname, "database", "server-snapshot.json")
  }));

  app.use("/api/operations", createOperationsRoutes(db,auth,options.origin));

  // Register website management routes
  app.use(
    "/api/websites",
    createWebsiteRoutes(db, auth, options.origin, monitoring),
  );

  // Login page
  app.get(["/login", "/login.html"], (req, res) => {
    res.set("Cache-Control", "no-store");

    if (auth.getSession(req)) {
      return res.redirect("/");
    }

    res.sendFile(path.join(publicPath, "login.html"));
  });

  // Protected dashboard
  app.get(["/", "/index.html"], auth.requirePage, (req, res) => {
    res.sendFile(path.join(publicPath, "index.html"));
  });

  // Protected health API
  app.get("/api/health", auth.requireAPI, (req, res) => {
    res.json({
      application: "CyberSentinel",
      status: "Running",
      database: databaseHealthy(db) ? "Connected" : "Unavailable",
      uptime: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  });

  app.use((req, res) => {
    res.status(404).json({
      error: "Route not found",
    });
  });

  // Central error handling
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);

    if (error.type === "entity.parse.failed") {
      return res.status(400).json({
        error: "Invalid request",
      });
    }

    if (error.type === "entity.too.large") {
      return res.status(413).json({
        error: "Request too large",
      });
    }

    console.error("Application error:", error.code || error.name);

    res.status(500).json({
      error: "Internal server error",
    });
  });

  return app;
}

if (require.main === module) {
  require("dotenv").config();

  const { startMonitoringWorker } = require("./workers/monitoring");

  const PORT = Number(process.env.PORT || 3000);

  const production = process.env.NODE_ENV === "production";

  const origin = process.env.APP_ORIGIN || `http://localhost:${PORT}`;

  const monitoringEnabled = process.env.MONITOR_ENABLED === "true";

  const intervalSeconds = Number(process.env.MONITOR_INTERVAL_SECONDS || 300);

  const retentionDays = Number(process.env.MONITOR_RETENTION_DAYS || 30);
  const sslIntervalSeconds = Number(
    process.env.SSL_INTERVAL_SECONDS || 86400
);

if (
    !Number.isSafeInteger(sslIntervalSeconds) ||
    sslIntervalSeconds < 3600 ||
    sslIntervalSeconds > 604800
) {
    throw new Error("Invalid SSL monitoring interval");
}

  if (
    !Number.isSafeInteger(retentionDays) ||
    retentionDays < 1 ||
    retentionDays > 365
  ) {
    throw new Error("Invalid history retention");
  }

  if (
    new URL(origin).origin !== origin ||
    (production && !origin.startsWith("https://"))
  ) {
    throw new Error("Invalid APP_ORIGIN configuration");
  }

  if (
    !Number.isSafeInteger(intervalSeconds) ||
    intervalSeconds < 60 ||
    intervalSeconds > 3600
  ) {
    throw new Error("Invalid monitoring interval");
  }

  const db = openDatabase();

  const app = createApp(db, {
    origin,
    production,
    allowRegistration: process.env.ALLOW_REGISTRATION === "true",
    serverOwnerEmail: process.env.SERVER_MONITOR_OWNER_EMAIL,
    serverSnapshotPath: process.env.SERVER_SNAPSHOT_PATH || undefined,
  });

  let worker = null;
  let shuttingDown = false;

  console.log("SQLite Database Connected");

  
const server = app.listen(PORT, "127.0.0.1", () => {

    console.log("CyberSentinel Server Started");
    console.log(`URL: ${origin}`);

    if (monitoringEnabled && !shuttingDown) {

        worker = startMonitoringWorker(
            db,
            app.locals.monitoring,
            {
                intervalSeconds,
                retentionDays,
                sslMonitoring: app.locals.sslMonitoring,
                sslIntervalSeconds,
                securityMonitoring: app.locals.securityMonitoring,
                scanAlerts: () => scanAlerts(db, {ownerEmail:process.env.SERVER_MONITOR_OWNER_EMAIL, filename:process.env.SERVER_SNAPSHOT_PATH || path.join(__dirname,"database","server-snapshot.json")})
            }
        );

        app.locals.monitoringActive = true;

    } else {

        console.log("Automatic monitoring disabled");

    }

});



  // Safely stop server and monitoring worker
  async function shutdown() {
    if (shuttingDown) return;

    shuttingDown = true;

    app.locals.monitoringActive = false;

    console.log("Shutting down CyberSentinel...");

    const serverClosed = new Promise((resolve) => {
      server.close(resolve);
    });

    if (worker) {
      await worker.stop();
    }

    await serverClosed;

    db.close();

    console.log("SQLite Database Closed");

    process.exit(0);
  }

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

module.exports = { createApp };
