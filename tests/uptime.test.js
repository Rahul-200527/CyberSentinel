
const test = require("node:test");
const assert = require("node:assert/strict");

const {
    createMonitor,
    isPublicIPv4,
    BlockedTarget
} = require("../services/uptime");

test("Blocks private and reserved IP addresses", () => {
    const unsafe = [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "224.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1"
    ];

    for (const ip of unsafe) {
        assert.equal(isPublicIPv4(ip), false);
    }

    assert.equal(isPublicIPv4("8.8.8.8"), true);
});

test("Rejects unapproved hosts and unsafe DNS results", async () => {
    let requests = 0;

    const monitor = createMonitor("example.com", {
        resolve4: async () => ["127.0.0.1"],

        head: async () => {
            requests++;
            return 200;
        }
    });

    await assert.rejects(
        monitor("https://other.example"),
        BlockedTarget
    );

    await assert.rejects(
        monitor("https://example.com"),
        BlockedTarget
    );

    assert.equal(requests, 0);
});

test("Classifies website availability correctly", async () => {
    const online = createMonitor("example.com", {
        resolve4: async () => ["8.8.8.8"],

        head: async (url, address) => {
            assert.equal(address, "8.8.8.8");
            return 200;
        }
    });

    const result = await online("https://example.com");

    assert.equal(result.status, "online");
    assert.equal(result.http_status, 200);
    assert.ok(result.response_ms >= 0);

    const offline = createMonitor("example.com", {
        resolve4: async () => ["8.8.8.8"],
        head: async () => 503
    });

    const failure = await offline("https://example.com");

    assert.equal(failure.status, "offline");
    assert.equal(failure.http_status, 503);

    const timeout = createMonitor("example.com", {
        resolve4: async () => ["8.8.8.8"],

        head: async () => {
            throw new Error("Timeout");
        }
    });

    assert.equal(
        (await timeout("https://example.com")).status,
        "offline"
    );
});
