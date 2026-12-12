"use strict";
// A minimal OAuth-protected MCP upstream for the core test stack. Without a valid bearer
// token it answers 401 with a challenge naming its protected-resource metadata (RFC 9728),
// which points at the `upstream` Keycloak realm. With one it serves `initialize` and
// `tools/list`. Test-only: plain http, no persistence.

const http = require("node:http");
const { verifyToken } = require("./token.js");

const PORT = Number(process.env.PORT || 9100);
const SELF = process.env.SELF_ORIGIN || "http://mcp-oauth-fixture:9100";
const ISSUER = process.env.UPSTREAM_ISSUER || "http://keycloak:8900/realms/upstream";
const JWKS_URL = `${ISSUER}/protocol/openid-connect/certs`;
const RESOURCE = `${SELF}/mcp`;
const METADATA_PATH = "/.well-known/oauth-protected-resource";

let jwks = { keys: [] };

async function refreshKeys() {
  const response = await fetch(JWKS_URL);
  if (!response.ok) throw new Error(`jwks fetch ${response.status}`);
  jwks = await response.json();
}

async function authorize(header) {
  const match = /^Bearer (.+)$/.exec(header || "");
  if (!match) return false;
  const attempt = () => verifyToken(match[1], jwks, ISSUER, Math.floor(Date.now() / 1000));
  try {
    attempt();
    return true;
  } catch (first) {
    // A key the cache lacks may be a rotated one: refetch once, then decide.
    if (first.message !== "unknown key") return false;
    try {
      await refreshKeys();
      attempt();
      return true;
    } catch (second) {
      return false;
    }
  }
}

function send(res, status, body, headers) {
  res.writeHead(status, { "Content-Type": "application/json", ...(headers || {}) });
  res.end(body === undefined ? "" : JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  const path = req.url.split("?")[0];
  if (req.method === "GET" && (path === METADATA_PATH || path === `${METADATA_PATH}/mcp`)) {
    return send(res, 200, {
      resource: RESOURCE,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ["header"],
    });
  }
  if (path !== "/mcp") return send(res, 404, { error: "not found" });
  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", async () => {
    if (!(await authorize(req.headers.authorization))) {
      return send(res, 401, { error: "unauthorized" }, {
        "WWW-Authenticate": `Bearer resource_metadata="${SELF}${METADATA_PATH}/mcp"`,
      });
    }
    let p = {};
    try { p = JSON.parse(body || "{}"); } catch (e) { p = {}; }
    if (p.id === undefined) return send(res, 202);
    let result = {};
    if (p.method === "initialize") {
      result = {
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "mcp-oauth-fixture", version: "0.1.0" },
      };
    } else if (p.method === "tools/list") {
      result = {
        tools: [{ name: "echo", description: "Echo a value back",
          inputSchema: { type: "object" } }],
      };
    }
    return send(res, 200, { jsonrpc: "2.0", id: p.id, result });
  });
});

// The realm may still be starting when this container is: keep trying until the first key
// fetch succeeds, then listen.
(async function start() {
  for (;;) {
    try { await refreshKeys(); break; } catch (e) { await new Promise((r) => setTimeout(r, 2000)); }
  }
  server.listen(PORT, "0.0.0.0");
})();
