/**
 * TypeScript mirrors of redacted public RVP v1.0 & PAP v1.0 Control Plane contracts.
 * Hard Wall B: No private recipient identities or LLM/model/agent/prompt inventory fields.
 */

export type HdecMode =
  | "EMERGENCY"
  | "PINNED"
  | "PREFERRED"
  | "TASK_POLICY"
  | "AUTOMATIC";

export type ArtifactType = "research" | "software" | "mixed";

export type AccessTier = 1 | 2 | 3;

export interface TaskSummary {
  task_id: string;
  task_type: string;
  state: "PENDING" | "SCHEDULED" | "RUNNING" | "PAUSED" | "INFEASIBLE" | "COMPLETED" | "FAILED";
  hdec_mode: HdecMode;
  target_node_id?: string;
  fencing_token?: number;
  infeasible_reason?: string;
}

export interface RedactedPublicScoreView {
  artifact_id: string;
  artifact_version: string;
  rubric_version: string;
  config_status: "provisional" | "calibrated";
  artifact_type: ArtifactType;
  access_tier: AccessTier;
  rvp_p_raw: number;
  rvp_p: number;
  oa_factor: number;
  fairness_factor: number;
  q_research: number;
  q_code_applicable: boolean;
  q_code: number;
  rvp_q_raw: number;
  n_eff: number;
  x_conf: number;
  rvp_q: number;
  is_provisional_newcomer: boolean;
  attribution: Record<string, number>;
  explanation_codes: string[];
  payment_or_compute_influenced: false;
}
