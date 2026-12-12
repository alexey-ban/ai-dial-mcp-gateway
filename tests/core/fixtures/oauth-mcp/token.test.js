"use strict";
// Run with `node --test tests/core/fixtures/oauth-mcp/`; needs no stack and no network.

const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const { verifyToken } = require("./token.js");

const ISSUER = "http://keycloak:8900/realms/upstream";
const NOW = 1_000_000;

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function keyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { privateKey, jwk: { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256" } };
}

function sign(privateKey, claims, kid = "k1") {
  const head = b64url(JSON.stringify({ alg: "RS256", kid }));
  const body = b64url(JSON.stringify(claims));
  const sig = crypto.sign("RSA-SHA256", Buffer.from(`${head}.${body}`), privateKey);
  return `${head}.${body}.${b64url(sig)}`;
}

const good = { iss: ISSUER, exp: NOW + 60 };

test("accepts a valid token", () => {
  const { privateKey, jwk } = keyPair();
  const claims = verifyToken(sign(privateKey, good), { keys: [jwk] }, ISSUER, NOW);
  assert.strictEqual(claims.iss, ISSUER);
});

test("rejects a token signed by another key", () => {
  const a = keyPair();
  const b = keyPair();
  assert.throws(() => verifyToken(sign(b.privateKey, good), { keys: [a.jwk] }, ISSUER, NOW),
    /bad signature/);
});

test("rejects a foreign issuer", () => {
  const { privateKey, jwk } = keyPair();
  const token = sign(privateKey, { ...good, iss: "http://keycloak:8900/realms/dial" });
  assert.throws(() => verifyToken(token, { keys: [jwk] }, ISSUER, NOW), /wrong issuer/);
});

test("rejects an expired token", () => {
  const { privateKey, jwk } = keyPair();
  const token = sign(privateKey, { ...good, exp: NOW - 1 });
  assert.throws(() => verifyToken(token, { keys: [jwk] }, ISSUER, NOW), /expired/);
});

test("rejects an unknown key id and a malformed token", () => {
  const { privateKey, jwk } = keyPair();
  assert.throws(() => verifyToken(sign(privateKey, good, "other"), { keys: [jwk] }, ISSUER, NOW),
    /unknown key/);
  assert.throws(() => verifyToken("not-a-token", { keys: [jwk] }, ISSUER, NOW), /malformed/);
});
