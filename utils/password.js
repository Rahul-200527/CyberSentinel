
const {
    randomBytes,
    scrypt,
    timingSafeEqual
} = require("node:crypto");

const { promisify } = require("node:util");

const derive = promisify(scrypt);

const options = {
    N: 32768,
    r: 8,
    p: 3,
    maxmem: 64 * 1024 * 1024
};

function isValidPassword(password) {
    return typeof password === "string" &&
        Buffer.byteLength(password, "utf8") <= 256 &&
        [...password].length >= 15 &&
        [...password].length <= 128;
}

async function hashPassword(password) {
    if (!isValidPassword(password)) {
        throw new Error(
            "Password must contain 15–128 characters and at most 256 UTF-8 bytes"
        );
    }

    const salt = randomBytes(16);

    const key = await derive(
        password, salt, 64, options
    );

    return `scrypt-v1$${salt.toString("hex")}$${key.toString("hex")}`;
}

async function verifyPassword(password, stored) {
    if (
        !isValidPassword(password) ||
        typeof stored !== "string"
    ) {
        return false;
    }

    const match =
        /^scrypt-v1\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(stored);

    if (!match) return false;

    const key = await derive(
        password,
        Buffer.from(match[1], "hex"),
        64,
        options
    );

    return timingSafeEqual(
        key,
        Buffer.from(match[2], "hex")
    );
}

module.exports = {
    isValidPassword,
    hashPassword,
    verifyPassword
};
