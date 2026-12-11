
const tls = require("node:tls");
const net = require("node:net");

const {
    isPublicIPv4,
    resolveIPv4,
    BlockedTarget
} = require("./uptime");

const DAY_MS = 24 * 60 * 60 * 1000;

// Generate a failed SSL monitoring result
function failedResult(status, errorCode) {
    return {
        status,
        issuer: null,
        valid_from: null,
        valid_to: null,
        days_remaining: null,
        authorized: false,
        error_code: errorCode
    };
}

// Calculate certificate validity
function classifyCertificate(certificate, now = Date.now()) {
    const validFrom = Date.parse(certificate.valid_from);
    const validTo = Date.parse(certificate.valid_to);

    if (
        !Number.isFinite(validFrom) ||
        !Number.isFinite(validTo) ||
        validTo < validFrom
    ) {
        return failedResult(
            "invalid",
            "INVALID_CERTIFICATE_DATES"
        );
    }

    const daysRemaining = Math.ceil(
        (validTo - now) / DAY_MS
    );

    let status = "valid";

    if (validTo <= now) {
        status = "expired";
    } else if (validFrom > now) {
        status = "invalid";
    } else if (daysRemaining <= 7) {
        status = "critical";
    } else if (daysRemaining <= 30) {
        status = "expiring";
    }

    return {
        status,

        issuer: certificate.issuer?.O ||
            certificate.issuer?.CN ||
            "Unknown",

        valid_from: new Date(validFrom).toISOString(),

        valid_to: new Date(validTo).toISOString(),

        days_remaining: daysRemaining,

        authorized:
            status !== "expired" &&
            status !== "invalid",

        error_code: null
    };
}

// Establish a secure TLS connection
function readCertificate(hostname, address) {
    return new Promise((resolve, reject) => {
        let settled = false;
        let timer;

        const socket = tls.connect({
            host: address,
            port: 443,
            family: 4,
            servername: hostname,
            rejectUnauthorized: true,
            minVersion: "TLSv1.2"
        });

        function finish(error, certificate) {
            if (settled) return;

            settled = true;

            clearTimeout(timer);
            socket.destroy();

            if (error) {
                reject(error);
            } else {
                resolve(certificate);
            }
        }

        // Maximum TLS connection time
        timer = setTimeout(() => {
            const error = new Error("TLS timeout");
            error.code = "ETIMEDOUT";

            finish(error);
        }, 5000);

        socket.once("secureConnect", () => {
            if (!socket.authorized) {
                const error = new Error(
                    "Certificate validation failed"
                );

                error.code = "CERT_UNAUTHORIZED";

                return finish(error);
            }

            try {
                const certificate =
                    socket.getPeerCertificate();

                if (!certificate.valid_to) {
                    const error = new Error(
                        "Certificate unavailable"
                    );

                    error.code = "CERT_MISSING";

                    return finish(error);
                }

                finish(null, certificate);

            } catch (error) {
                finish(error);
            }
        });

        socket.on("error", error => {
            finish(error);
        });

        socket.once("close", () => {
            if (!settled) {
                const error = new Error(
                    "TLS connection closed"
                );

                error.code = "ECONNRESET";

                finish(error);
            }
        });
    });
}

// Create the SSL monitoring engine
function createSSLMonitor(
    allowedHosts = "",
    dependencies = {}
) {
    const allowed = new Set(
        allowedHosts.split(",")
            .map(host => host.trim().toLowerCase())
            .filter(Boolean)
    );

    const resolve4 =
        dependencies.resolve4 || resolveIPv4;

    const certificateReader =
        dependencies.readCertificate || readCertificate;

    return async function checkSSL(value) {
        let url;

        try {
            url = new URL(value);
        } catch {
            throw new BlockedTarget(
                "Invalid SSL monitoring URL"
            );
        }

        // Validate authorized monitoring destination
        if (
            !["http:", "https:"].includes(url.protocol) ||
            url.username ||
            url.password ||
            url.port ||
            url.search ||
            net.isIP(url.hostname) ||
            !allowed.has(url.hostname)
        ) {
            throw new BlockedTarget(
                "This SSL monitoring destination is not approved"
            );
        }

        let addresses;

        // Resolve the website hostname
        try {
            addresses = await resolve4(url.hostname);
        } catch {
            return failedResult(
                "unavailable",
                "DNS_FAILED"
            );
        }

        // Reject unsafe network addresses
        if (
            !addresses.length ||
            !addresses.every(isPublicIPv4)
        ) {
            throw new BlockedTarget(
                "Unsafe or unsupported network destination"
            );
        }

        try {
            const certificate = await certificateReader(
                url.hostname,
                addresses[0]
            );

            return classifyCertificate(certificate);

        } catch (error) {
            const code = error.code || "TLS_FAILED";

            if (code === "CERT_HAS_EXPIRED") {
                return failedResult(
                    "expired",
                    code
                );
            }

            const certificateErrors = [
                "DEPTH_ZERO_SELF_SIGNED_CERT",
                "SELF_SIGNED_CERT_IN_CHAIN",
                "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
                "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
                "UNABLE_TO_GET_ISSUER_CERT",
                "ERR_TLS_CERT_ALTNAME_INVALID",
                "INVALID_CA",
                "INVALID_PURPOSE",
                "PATH_LENGTH_EXCEEDED"
            ];

            if (
                code.startsWith("CERT_") ||
                certificateErrors.includes(code)
            ) {
                return failedResult(
                    "invalid",
                    code
                );
            }

            return failedResult(
                "unavailable",
                code
            );
        }
    };
}

module.exports = {
    createSSLMonitor,
    classifyCertificate
};
