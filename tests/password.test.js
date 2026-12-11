
const test = require("node:test");
const assert = require("node:assert/strict");

const {
    hashPassword,
    verifyPassword
} = require("../utils/password");

const password = "A long test password!";

test("Correct password passes; wrong password fails", async () => {
    const hash = await hashPassword(password);

    assert.notEqual(hash, password);

    assert.equal(
        await verifyPassword(password, hash),
        true
    );

    assert.equal(
        await verifyPassword("A different password!", hash),
        false
    );
});

test("Identical passwords receive different salts", async () => {
    const hash1 = await hashPassword(password);
    const hash2 = await hashPassword(password);

    assert.notEqual(hash1, hash2);
});

test("Rejects short passwords and invalid hashes", async () => {
    await assert.rejects(hashPassword("short"));

    assert.equal(
        await verifyPassword(password, "invalid"),
        false
    );
});
