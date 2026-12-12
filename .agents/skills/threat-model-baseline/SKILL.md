---
name: threat-model-baseline
description: Author or fully re-judge the repository's threat model (docs/threat-model.md) — the as-built baseline or a later full re-judge. Use only for a whole-system threat-model run; for a single change's security analysis use security-analysis instead.
metadata:
  author: ai-dial-mcp-gateway
  version: "1.0"
---

# Threat model — full run

A whole-system run: the baseline and any full re-judge. It reuses the per-change
checklist in the `security-analysis` skill (steps 1–10) and adds the inputs and required
content below. Read `docs/security-analysis.md` first. Taxonomy and control categories
are vendored verbatim under `docs/background/instructions/`; reproduce them exactly.

## Inputs — the strict allowlist

The `security-analysis` per-change list, minus the change folder, plus:

- `openspec/changes/archive/2026-10-20-build-mcp-sign-in-gateway-poc/design.md` — the
  **whole document**, decision sections included; the other sections only make sense by
  reference to them. It carries the disclosed residuals the baseline must record: memory
  zeroization, the token-use rule, the E7 callback-interception variant, the worker-pool
  flood queue, the store's host/volume boundary.
- The same change's `evidence/` folder — the PoC C acceptance-gate outcome; a disclosed
  residual's re-open condition depends on it.
- The synced capability specs under `openspec/specs/` (at least `mcp-signin/spec.md`), so
  a "placed in the gateway spec" claim is verifiable.
- The as-built deployment shape: `docker-compose.yml`, `router/nginx.conf`, and
  `.env.example` — published ports, plain-http front door, file-based signing key, single
  instance. Verify today's deployment facts against these, not the archived design.
- `docs/background/design.md`'s Appendix ("what is deliberately NOT solved"): per-toolset
  audience binding, live-token revocation, role staleness, GLOBAL gating, non-OAUTH
  exclusion, consent attribution.

Nothing else. A point the list cannot settle is a gap (step 10), not a reason to look
elsewhere.

## Required content

1. **Assemble the disclosed-residual register first**, at the start of the run, from the
   locations above plus `background/design.md` §6.5 (role staleness). Every residual
   enters the threat model with its acceptance record — the accepting condition, the
   compensating or bounding control where one exists, and what re-opens it
   (`docs/security-analysis.md` §1). **Place the register early in the document, before
   assets and threats**, so dispositions cite backward to it. The baseline records the
   system **as built**; the re-judge against the finished production shape is a separate
   pass (`docs/production-roadmap.md`) and is neither anticipated here nor a re-open
   trigger.
2. **The attacker inventory** — potential attackers including legitimate business users
   and high-privileged users such as technical support or administrators, per Step 1 of
   the vendored threat-modeling instruction.
3. **The compromise-point tables** — what an attacker gains by compromising each
   component, key-compromise blast radius included (`background/design.md` §6.4 is the
   current shape, carried forward to the system as it stands).
4. **The grouped final mitigation list** (checklist step 8) — the reviewed result, not a
   summary.
5. **The full per-threat control grid, in the document itself** — all eight categories
   for every threat (checklist step 6). It is required content: a later review falsifies
   a "no security impact" claim against this grid.

## Entry-point inventory

The baseline's surface is the system as built, not `design-review.md` §5.1's six entry
points alone. Any entry point the running system presents is enumerated, even where §5.1
does not name it (the count is not fixed at six), each completely, per checklist step 2's
"adds a surface" shape.
