---
name: security-analysis
description: Author the security impact analysis (SIA) for one change using the repo's standing method — threat tables per touched attack-surface entry point and mitigations in the fixed control-category order. Use when authoring an OpenSpec change's design.md security section, or when a change touches a trust boundary, attack surface, or secret material. For the full threat-model baseline or a full re-judge, use threat-model-baseline instead.
metadata:
  author: ai-dial-mcp-gateway
  version: "2.0"
---

# Security analysis — per-change checklist

A checklist a session runs while authoring; it is not a CI step. The method and its
rationale live in `docs/security-analysis.md` — read it first; this file is the checklist,
not the method. The attack-type taxonomy and the control categories are vendored verbatim
at `docs/background/instructions/threat-modeling.md` and
`docs/background/instructions/security-impact-analysis.md`: reproduce them exactly,
never paraphrase them.

## Inputs — the strict allowlist

Read these and nothing else:

- `docs/security-analysis.md` — the method.
- `docs/background/instructions/threat-modeling.md` — taxonomy and control categories.
- `docs/background/instructions/security-impact-analysis.md` — the SIA's source shape.
- `ROADMAP.md` — the never-cut list, the standing control inventory the SIA starts from.
- `docs/threat-model.md` — the current threat model, once it exists. Until then the
  change's own threat material is the baseline's input.
- The change folder being authored — proposal, design so far, delta specs so far.
- `docs/background/design.md` §6 and `docs/background/design-review.md` §5.1 — assets,
  trust boundaries, the attack-surface inventory, compromise points.

No sibling repositories, no prior-session context. If the analysis cannot be completed
from this list, that is a gap — record it in step 10; do not go looking elsewhere.

## Checklist

1. **State the change** — the business description and the implementation shape.
2. **Fix the surface scope** — list the attack-surface entry points the change touches
   or creates, from the `design-review.md` §5.1 inventory and the threat model. A change
   on existing surfaces enumerates the delta threats (what it newly enables or alters)
   per touched entry point; a change that adds a surface enumerates that entry point
   completely — every leaf-level attack-type category, the component's nature, hosting,
   stack, and language taken into account. Untouched surfaces are not re-enumerated.
3. **Impact level, with reasons** — no / low / medium / high, judged on which sensitive
   assets are involved and how exposed they become. Always recorded. It sets the depth of
   the security review; it never skips the exercise.
4. **Invariant ruling table** — one row per never-cut invariant in `ROADMAP.md`, each
   ruled Preserved or Preserved with a disclosed bound, with the reason. A row that
   cannot be ruled either way stops the change with the violation stated.
5. **Threat tables, per touched entry point** — the vendored structure, exactly:
   *attack surface entry point for the component, attack type category (use only
   leaf-level categories, show a full path to the category), attack type name, target
   sensitive footprint of the asset, what is being compromised (Confidentiality,
   Integrity or Availability), attack type description*. Attack vectors start from a
   trust boundary or another component and target a sensitive asset's footprint via the
   entry point. Include **mis-use cases** — a legitimate or privileged user using the new
   behavior exactly as permitted, in a way the system should not reward. Flow and logic
   flaws (confused deputy, SSRF, mix-up) classify under Use Control Misconfiguration; the
   leaf is what the attacker gains (identity → Spoofing of caller's identity, access →
   Bypass Authorization), and the flaw is named in the description. The leaf follows the
   attacker's *gain*, not the mechanism; never invent a leaf. A shape with no fitting
   leaf is a gap (step 10), not a new category (`docs/security-analysis.md` §5.4).
6. **Mitigations, per threat, in this exact order** — every category appears for every
   threat, "not applicable, because …" where it is:
   1. Reduce Attack Surface
   2. Isolation
   3. Authentication
   4. Authorization
   5. Data Protection
   6. Anti-Injection
   7. Anti-DoS
   8. Detective controls

   Every "not applicable" names the threat-specific property that defeats the category,
   never a generic dismissal. The per-threat grid is working paper; the reviewed result
   is the grouped list (step 8).
7. **Name every mitigation's home** — delta spec (the requirement must actually be in the
   delta spec, not only in this analysis), Core configuration, the deployment, or an
   upstream, with its owner. A threat with no mitigation is a **disclosed residual**,
   landing in the threat model with its acceptance record — the accepting condition, the
   compensating or bounding control where one exists, and what change or deployment fact
   re-opens it (`docs/security-analysis.md` §1).
8. **Group the mitigations** — one mitigation often addresses several threats; group them
   into the final list, each associated with the threats it addresses. This is the SIA's
   result.
9. **Update the threat model** — new threats, changed dispositions, re-judged residuals:
   the affected entries of `docs/threat-model.md` (or, before the baseline exists, the
   change's design.md section that the baseline will absorb).
10. **Record open questions and the strict gap list** — unresolved questions for review,
    and every point where the allowed inputs did not suffice, severity-tagged (Blocking /
    Major / Minor). A Blocking or repeated gap is a defect in the method docs — fix
    `docs/security-analysis.md` (and this skill) before trusting the analysis.

## Conformance

The SIA is done when a fresh reviewer can review the implementation diff using only the
change's SIA and the threat model, falsifying any "no security impact" claim included. If
the review cannot be run from what this checklist produced, the SIA is not done.
