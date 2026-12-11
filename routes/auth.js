
const express = require("express");
const { randomBytes, createHash } = require("node:crypto");

const {
    isValidPassword,
    hashPassword,
    verifyPassword
} = require("../utils/password");

function createAuth(db, options) {
    const router = express.Router();

    const cookieName = options.production
        ? "__Host-cs_session"
        : "cs_session";

    const sessionDuration = 8 * 60 * 60 * 1000;

    const cookieOptions = {
        httpOnly: true,
        secure: options.production,
        sameSite: "strict",
        path: "/"
    };

    const dummyHash =
        "scrypt-v1$" + "0".repeat(32) +
        "$" + "0".repeat(128);

    function digest(token) {
        return createHash("sha256")
            .update(token)
            .digest("hex");
    }

    function readToken(req) {
        const cookies = (req.headers.cookie || "").split(";");

        const entry = cookies
            .map(value => value.trim())
            .find(value => value.startsWith(cookieName + "="));

        if (!entry) return null;

        const token = entry.slice(cookieName.length + 1);

        return /^[a-f0-9]{64}$/.test(token)
            ? token
            : null;
    }

    function getSession(req) {
        const token = readToken(req);

        if (!token) return null;

        return db.prepare(`
            SELECT user_id FROM sessions
            WHERE token_hash = ?
            AND expires_at > ?
        `).get(digest(token), Date.now());
    }

    function requirePage(req, res, next) {
        res.set("Cache-Control", "no-store");

        const session = getSession(req);

        if (!session) return res.redirect("/login");

        req.userId = session.user_id;
        next();
    }

    function requireAPI(req, res, next) {
        const session = getSession(req);

        if (!session) {
            return res.status(401).json({
                error: "Authentication required"
            });
        }

        req.userId = session.user_id;
        next();
    }

    // Reject cross-origin authentication requests
    router.use((req, res, next) => {
        if (req.method === "POST") {
            if (
                req.get("origin") !== options.origin ||
                req.get("X-CS-Request") !== "1" ||
                !req.is("application/json")
            ) {
                return res.status(403).json({
                    error: "Request rejected"
                });
            }
        }

        next();
    });

    // Basic authentication rate limiting
    const attempts = new Map();
    const windowMs = 10 * 60 * 1000;

    let windowStart = Date.now();
    let totalAttempts = 0;
    let activeRequests = 0;

    function limited(handler) {
        return async (req, res) => {
            const now = Date.now();

            if (now - windowStart >= windowMs) {
                attempts.clear();
                totalAttempts = 0;
                windowStart = now;
            }

            const ip = req.ip;
            const count = attempts.get(ip) || 0;

            if (
                count >= 10 ||
                totalAttempts >= 100 ||
                activeRequests >= 2
            ) {
                return res.status(429).json({
                    error: "Too many requests. Try again later."
                });
            }

            attempts.set(ip, count + 1);
            totalAttempts++;
            activeRequests++;

            try {
                await handler(req, res);
            } finally {
                activeRequests--;
            }
        };
    }

    function getCredentials(req) {
        const body = req.body || {};

        const email = typeof body.email === "string"
            ? body.email.trim().toLowerCase()
            : "";

        return {
            email,
            password: body.password
        };
    }

    function validEmail(email) {
        return email.length <= 254 &&
            /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    }

    // Registration
    router.post("/register", limited(async (req, res) => {
        if (!options.allowRegistration) {
            return res.status(403).json({
                error: "Registration is disabled"
            });
        }

        const { email, password } = getCredentials(req);

        if (!validEmail(email) || !isValidPassword(password)) {
            return res.status(400).json({
                error: "Enter a valid email and a password of at least 15 characters"
            });
        }

        const passwordHash = await hashPassword(password);

        db.prepare(`
            INSERT INTO users (email, password_hash)
            VALUES (?, ?)
            ON CONFLICT(email) DO NOTHING
        `).run(email, passwordHash);

        res.json({
            message: "Registration request completed. Try signing in."
        });
    }));

    // Login
    router.post("/login", limited(async (req, res) => {
        const { email, password } = getCredentials(req);

        if (!validEmail(email) || !isValidPassword(password)) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        const user = db.prepare(`
            SELECT id, password_hash FROM users
            WHERE email = ?
        `).get(email);

        const valid = await verifyPassword(
            password,
            user ? user.password_hash : dummyHash
        );

        if (!user || !valid) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        db.prepare(`
            DELETE FROM sessions WHERE expires_at <= ?
        `).run(Date.now());

        const oldToken = readToken(req);

        if (oldToken) {
            db.prepare(`
                DELETE FROM sessions WHERE token_hash = ?
            `).run(digest(oldToken));
        }

        const token = randomBytes(32).toString("hex");

        db.prepare(`
            INSERT INTO sessions
            (token_hash, user_id, expires_at)
            VALUES (?, ?, ?)
        `).run(
            digest(token),
            user.id,
            Date.now() + sessionDuration
        );

        res.cookie(cookieName, token, {
            ...cookieOptions,
            maxAge: sessionDuration
        });

        res.json({
            message: "Login successful"
        });
    }));

    // Logout
    router.post("/logout", (req, res) => {
        const token = readToken(req);

        if (token) {
            db.prepare(`
                DELETE FROM sessions WHERE token_hash = ?
            `).run(digest(token));
        }

        res.clearCookie(cookieName, cookieOptions);

        res.json({
            message: "Logged out successfully"
        });
    });

    return {
        router,
        requirePage,
        requireAPI,
        getSession
    };
}

module.exports = createAuth;
