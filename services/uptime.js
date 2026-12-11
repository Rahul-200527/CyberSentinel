
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const { Resolver } = require("node:dns/promises");
const { performance } = require("node:perf_hooks");

class BlockedTarget extends Error {}

function isPublicIPv4(ip) {
    if (net.isIP(ip) !== 4) return false;

    const [a, b, c] = ip.split(".").map(Number);

    return !(
        a === 0 ||
        a === 10 ||
        a === 127 ||
        a >= 224 ||
        (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 192 && b === 0 && (c === 0 || c === 2)) ||
        (a === 192 && b === 88 && c === 99) ||
        (a === 198 && (b === 18 || b === 19)) ||
        (a === 198 && b === 51 && c === 100) ||
        (a === 203 && b === 0 && c === 113)
    );
}

async function resolveIPv4(hostname) {
    const resolver = new Resolver({
        timeout: 2000,
        tries: 1
    });

    const timer = setTimeout(
        () => resolver.cancel(), 3000
    );

    try {
        return await resolver.resolve4(hostname);
    } finally {
        clearTimeout(timer);
    }
}

function requestHead(url, address) {
    return new Promise((resolve, reject) => {
        const client = url.protocol === "https:"
            ? https
            : http;

        const request = client.request(url, {
            method: "HEAD",
            agent: false,
            family: 4,
            autoSelectFamily: false,
            rejectUnauthorized: true,
            signal: AbortSignal.timeout(5000),

            lookup(hostname, options, callback) {
                if (options.all) {
                    return callback(null, [
                        { address, family: 4 }
                    ]);
                }

                callback(null, address, 4);
            },

            headers: {
                "User-Agent": "CyberSentinel/1.0"
            }

        }, response => {
            resolve(response.statusCode);
            response.destroy();
        });

        request.on("error", reject);
        request.end();
    });
}

function createMonitor(allowedHosts = "", dependencies = {}) {
    const allowed = new Set(
        allowedHosts.split(",")
            .map(host => host.trim().toLowerCase())
            .filter(Boolean)
    );

    const resolve4 = dependencies.resolve4 || resolveIPv4;
    const head = dependencies.head || requestHead;

    const offline = () => ({
        status: "offline",
        response_ms: null,
        http_status: null
    });

    return async function checkWebsite(value) {
        let url;

        try {
            url = new URL(value);
        } catch {
            throw new BlockedTarget("Invalid monitoring URL");
        }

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
                "This monitoring destination is not approved"
            );
        }

        const start = performance.now();

        let addresses;

        try {
            addresses = await resolve4(url.hostname);
        } catch {
            return offline();
        }

        if (
            !addresses.length ||
            !addresses.every(isPublicIPv4)
        ) {
            throw new BlockedTarget(
                "Unsafe or unsupported network destination"
            );
        }

        try {
            const statusCode = await head(url, addresses[0]);

            return {
                status: statusCode >= 200 && statusCode < 400
                    ? "online"
                    : "offline",

                response_ms: Math.round(
                    performance.now() - start
                ),

                http_status: statusCode
            };

        } catch {
            return offline();
        }
    };
}

module.exports = {
    createMonitor,
    isPublicIPv4,
    resolveIPv4,
    BlockedTarget
};
