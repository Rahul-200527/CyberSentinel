
const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");

const { openDatabase } = require("../config/database");
const { createApp } = require("../server");

test("Registration, login, session security and logout", async t => {
    const db = openDatabase(":memory:");

    const origin = "http://localhost:3000";

    const app = createApp(db, {
        origin,
        production: false,
        allowRegistration: true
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

    const base = `http://127.0.0.1:${server.address().port}`;

    const credentials = {
        email: "test@example.com",
        password: "A secure test password!"
    };

    async function post(route, body, cookie) {
        const headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-CS-Request": "1"
        };

        if (cookie) headers.Cookie = cookie;

        return fetch(base + route, {
            method: "POST",
            headers,
            body: JSON.stringify(body)
        });
    }

    // Dashboard must require authentication
    for (const route of ["/", "/index.html"]) {
        const result = await fetch(base + route, {
            redirect: "manual"
        });

        assert.equal(result.status, 302);
        assert.equal(result.headers.get("location"), "/login");
    }

    let result = await fetch(base + "/api/health");

    assert.equal(result.status, 401);

    // Block requests without CSRF protection
    result = await fetch(base + "/api/auth/register", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(credentials)
    });

    assert.equal(result.status, 403);

    // Register account
    result = await post(
        "/api/auth/register",
        credentials
    );

    assert.equal(result.status, 200);

    const user = db.prepare(`
        SELECT password_hash FROM users WHERE email = ?
    `).get(credentials.email);

    assert.notEqual(user.password_hash, credentials.password);

    // Reject incorrect password
    result = await post("/api/auth/login", {
        ...credentials,
        password: "Incorrect test password!"
    });

    assert.equal(result.status, 401);

    // Successful login
    result = await post("/api/auth/login", credentials);

    assert.equal(result.status, 200);

    const setCookie = result.headers.get("set-cookie");

    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);

    const cookie = setCookie.split(";")[0];
    const token = cookie.split("=")[1];

    // Only a hash of the session token is stored
    const session = db.prepare(`
        SELECT token_hash FROM sessions
    `).get();

    assert.equal(
        session.token_hash,
        createHash("sha256").update(token).digest("hex")
    );

    // Access protected API
    result = await fetch(base + "/api/health", {
        headers: { Cookie: cookie }
    });

    assert.equal(result.status, 200);

    // Logout
    result = await post("/api/auth/logout", {}, cookie);

    assert.equal(result.status, 200);

    // Old session must no longer work
    result = await fetch(base + "/api/health", {
        headers: { Cookie: cookie }
    });

    assert.equal(result.status, 401);

    // Verify expired sessions are rejected
    result = await post("/api/auth/login", credentials);

    const newCookie = result.headers
        .get("set-cookie").split(";")[0];

    db.prepare(
        "UPDATE sessions SET expires_at = ?"
    ).run(Date.now() - 1000);

    result = await fetch(base + "/api/health", {
        headers: { Cookie: newCookie }
    });

    assert.equal(result.status, 401);
});
