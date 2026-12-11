
const test = require("node:test");
const assert = require("node:assert/strict");

const {
    randomBytes,
    createHash
} = require("node:crypto");

const { openDatabase } = require("../config/database");
const { createApp } = require("../server");

test("Website management and user isolation", async t => {
    const db = openDatabase(":memory:");

    const origin = "http://localhost:3000";

    const app = createApp(db, {
        origin,
        production: false,
        allowRegistration: true,

monitorCheck: async () => ({
    status: "online",
    response_ms: 125,
    http_status: 200
})
    });

    const server = app.listen(0, "127.0.0.1");

    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        db.close();
    });

    await new Promise(resolve => {
        if (server.listening) resolve();
        else server.once("listening", resolve);
    });

    const base =
        `http://127.0.0.1:${server.address().port}`;

    function createTestUser(email) {
        const user = db.prepare(`
            INSERT INTO users (email, password_hash)
            VALUES (?, ?)
        `).run(email, "test-only-placeholder");

        const token = randomBytes(32).toString("hex");

        const hash = createHash("sha256")
            .update(token)
            .digest("hex");

        db.prepare(`
            INSERT INTO sessions
            (token_hash, user_id, expires_at)
            VALUES (?, ?, ?)
        `).run(
            hash,
            user.lastInsertRowid,
            Date.now() + 60000
        );

        return `cs_session=${token}`;
    }

    const userA = createTestUser("a@example.com");
    const userB = createTestUser("b@example.com");

    async function request(
        route,
        method = "GET",
        cookie,
        body
    ) {
        const headers = {};

        if (cookie) headers.Cookie = cookie;

        const options = { method, headers };

        if (method !== "GET") {
            headers.Origin = origin;
            headers["Content-Type"] = "application/json";
            headers["X-CS-Request"] = "1";

            options.body = JSON.stringify(body || {});
        }

        return fetch(base + route, options);
    }

    const website = {
        name: "Example Website",
        url: "https://example.com"
    };

    // Block unauthenticated users
    let response = await request("/api/websites");

    assert.equal(response.status, 401);

    // Block invalid URLs
    response = await request(
        "/api/websites", "POST", userA,
        { name: "Invalid", url: "file:///etc/passwd" }
    );

    assert.equal(response.status, 400);

    // Block requests without CSRF protection
    response = await fetch(base + "/api/websites", {
        method: "POST",
        headers: {
            Cookie: userA,
            "Content-Type": "application/json"
        },
        body: JSON.stringify(website)
    });

    assert.equal(response.status, 403);

    // Add website
    response = await request(
        "/api/websites", "POST", userA, website
    );

    assert.equal(response.status, 201);

    // Reject duplicate websites
    response = await request(
        "/api/websites", "POST", userA, website
    );

    assert.equal(response.status, 409);

    // List registered websites
    response = await request(
        "/api/websites", "GET", userA
    );

    const data = await response.json();

    assert.equal(data.total, 1);

    const id = data.websites[0].id;

// Block monitoring requests from another user
response = await request(
    `/api/websites/${id}/check`, "POST", userB
);

assert.equal(response.status, 404);

// Owner can initiate monitoring
response = await request(
    `/api/websites/${id}/check`, "POST", userA
);

assert.equal(response.status, 200);

const monitoring = await response.json();

assert.equal(monitoring.result.status, "online");

// Verify saved monitoring result
const saved = db.prepare(`
    SELECT status, response_ms, http_status
    FROM monitoring_checks
    WHERE website_id = ?
`).get(id);

assert.equal(saved.status, "online");
assert.equal(saved.response_ms, 125);
assert.equal(saved.http_status, 200);

// Verify latest monitoring result in website list
response = await request(
    "/api/websites", "GET", userA
);

const updated = await response.json();

assert.equal(updated.websites[0].status, "online");
assert.equal(updated.websites[0].response_ms, 125);

// Reject immediate repeated monitoring
response = await request(
    `/api/websites/${id}/check`, "POST", userA
);

assert.equal(response.status, 429);


    // User B cannot view User A's websites
    response = await request(
        "/api/websites", "GET", userB
    );

    assert.equal((await response.json()).total, 0);

    // User B cannot delete User A's website
    response = await request(
        `/api/websites/${id}`, "DELETE", userB
    );

    assert.equal(response.status, 404);

    // Website owner can delete it
    response = await request(
        `/api/websites/${id}`, "DELETE", userA
    );

    assert.equal(response.status, 200);

    response = await request(
        "/api/websites", "GET", userA
    );

    assert.equal((await response.json()).total, 0);
});
