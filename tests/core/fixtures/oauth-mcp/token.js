"use strict";
// Bearer-token verification for the OAuth-protected MCP fixture. Dependency-free: Node's
// own crypto verifies an RS256 signature against a JWKS, then the issuer and expiry are
// checked. A token is accepted only if all three hold.

const crypto = require("node:crypto");

function b64urlToBuffer(value) {
  return Buffer.from(value.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function decodePart(part) {
  return JSON.parse(b64urlToBuffer(part).toString("utf8"));
}

// `jwks` is a JWKS document, `issuer` the exact issuer string required, `now` seconds.
// Returns the claims on success and throws an Error naming the reason otherwise.
function verifyToken(token, jwks, issuer, now) {
  const parts = String(token).split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  let header;
  let claims;
  try {
    header = decodePart(parts[0]);
    claims = decodePart(parts[1]);
  } catch (e) {
    throw new Error("malformed token");
  }
  if (header.alg !== "RS256") throw new Error("unsupported algorithm");
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) throw new Error("unknown key");
  const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const ok = crypto.verify(
    "RSA-SHA256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    key,
    b64urlToBuffer(parts[2]),
  );
  if (!ok) throw new Error("bad signature");
  if (claims.iss !== issuer) throw new Error("wrong issuer");
  if (typeof claims.exp !== "number" || claims.exp <= now) throw new Error("expired");
  return claims;
}

module.exports = { verifyToken };
