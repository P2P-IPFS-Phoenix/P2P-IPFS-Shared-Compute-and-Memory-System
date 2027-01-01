# `operator-ui-ts` — TypeScript Operator UI Skeleton

Minimal React/TypeScript skeleton typed against the redacted public RVP v1.0 & PAP v1.0 contracts (`src/types/contracts.ts`):
- Displays Tier 1 → Tier 2 → Tier 3 redacted discovery queue
- Provisional confidence badges (`x_conf`, `n_eff`, `config_status: "provisional"`)
- HDEC 5-tier override controls (`EMERGENCY > PINNED > PREFERRED > TASK_POLICY > AUTOMATIC`)
- Explicit zero payment/compute influence notice

> **Environment status:** `node`/`npm` are present in the packaging VM, while `tsc` and React packages are not pre-installed offline. Run `npm install && npm run typecheck` locally once connected to a registry.
