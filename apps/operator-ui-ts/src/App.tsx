import { useCallback, useEffect, useMemo, useState } from "react";
import { OperatorApiClient, type OperatorTaskSummary } from "./api/client";
import type { HdecMode, RedactedPublicScoreView } from "./types/contracts";

/**
 * Operator Console (v0.2) wired to live REST endpoints:
 * - Tier 1 / 2 / 3 Research-First discovery feed with explainable reason codes
 * - Provisional confidence badges (k=5 shrinkage, OA, F bounds provisional)
 * - Task DAG dependencies, fencing token, & Level 1 checkpoint status
 * - HDEC 5-tier override controls (Emergency > Pinned > Preferred > TaskPolicy > Automatic)
 *
 * All data shown here is strictly redacted (no private recipient identities or LLM/prompt inventory).
 */

const HDEC_ORDER: HdecMode[] = [
  "EMERGENCY",
  "PINNED",
  "PREFERRED",
  "TASK_POLICY",
  "AUTOMATIC",
];

export interface AppProps {
  apiBaseUrl?: string;
  initialDiscoveryQueue?: RedactedPublicScoreView[];
  initialTasks?: OperatorTaskSummary[];
}

export function App({
  apiBaseUrl = "http://127.0.0.1:8080",
  initialDiscoveryQueue = [],
  initialTasks = [],
}: AppProps) {
  const client = useMemo(() => new OperatorApiClient(apiBaseUrl), [apiBaseUrl]);
  const [discoveryQueue, setDiscoveryQueue] = useState<
    Array<RedactedPublicScoreView & { reason_codes?: string[]; discovery_score?: number }>
  >(initialDiscoveryQueue);
  const [tasks, setTasks] = useState<OperatorTaskSummary[]>(initialTasks);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [errorMessage, setErrorMessage] = useState<string>("");

  const refresh = useCallback(async () => {
    try {
      setErrorMessage("");
      const [feed, taskList] = await Promise.all([client.getDiscoveryFeed(), client.listTasks()]);
      setDiscoveryQueue(feed.items);
      setTasks(taskList);
      setStatusMessage(`Connected to ${apiBaseUrl}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to load node API");
    }
  }, [apiBaseUrl, client]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleOverride = async (taskId: string, mode: HdecMode, targetNodeId?: string) => {
    try {
      setErrorMessage("");
      const updated = await client.overrideTaskHdec(taskId, mode, targetNodeId);
      setTasks((prev) => prev.map((t) => (t.task_id === taskId ? updated : t)));
      setStatusMessage(`Updated ${taskId} to ${mode}${updated.infeasible_reason ? ` (infeasible: ${updated.infeasible_reason})` : ""}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "HDEC override failed");
    }
  };

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", maxWidth: 980, margin: "2rem auto", padding: "0 1rem" }}>
      <header>
        <h1>P2P-IPFS RVP/PAP Operator Console (v0.2)</h1>
        <p role="note">
          <strong>Isolation notice:</strong> RVP scores and Tier 1 pro bono routing have{" "}
          <strong>zero payment, donation, subscription, compute, or Root Kit telemetry influence</strong>.
          All numeric weights (including <code>k=5</code> and <code>F ∈ [0.90, 1.10]</code>) are{" "}
          <strong>provisional</strong> pending pilot calibration.
        </p>
        <p>
          <button type="button" onClick={() => void refresh()}>
            Refresh Live Node
          </button>{" "}
          {statusMessage ? <span>{statusMessage}</span> : null}
          {errorMessage ? <span style={{ color: "#b42318", marginLeft: "0.75rem" }}>{errorMessage}</span> : null}
        </p>
      </header>

      <section aria-labelledby="discovery-heading">
        <h2 id="discovery-heading">Discovery Feed (Tier 1 → Tier 2 → Tier 3, Redacted)</h2>
        {discoveryQueue.map((item) => (
          <article key={item.artifact_id} style={{ border: "1px solid #d0d7de", padding: "0.75rem", marginBottom: "0.75rem" }}>
            <h3>
              {item.artifact_id} — Tier {item.access_tier}{" "}
              {item.is_provisional_newcomer ? <span>[Provisional Newcomer]</span> : null}
              <span style={{ marginLeft: "0.5rem", fontSize: "0.85em", color: "#57606a" }}>
                [Provisional Confidence: x_conf={item.x_conf.toFixed(3)}]
              </span>
            </h3>
            <p>
              Type: <code>{item.artifact_type}</code> | RVP-P: {item.rvp_p.toFixed(3)} | RVP-Q:{" "}
              {item.rvp_q.toFixed(3)} (n_eff={item.n_eff.toFixed(2)})
            </p>
            <p>
              Rubric: <code>{item.rubric_version}</code> ({item.config_status}) | Code rubric applied:{" "}
              {item.q_code_applicable ? "yes" : "no (zero code penalty)"}
            </p>
            {item.reason_codes && item.reason_codes.length > 0 ? (
              <p>
                Reasons: <code>{item.reason_codes.join(", ")}</code>
              </p>
            ) : null}
          </article>
        ))}
      </section>

      <section aria-labelledby="hdec-heading">
        <h2 id="hdec-heading">Task DAG, Checkpoints &amp; HDEC Override Controls</h2>
        <p>Precedence: {HDEC_ORDER.join(" > ")}</p>
        {tasks.map((task) => (
          <div key={task.task_id} style={{ border: "1px solid #d0d7de", padding: "0.75rem", marginBottom: "0.5rem" }}>
            <strong>{task.task_id}</strong> ({task.task_type}) — State: <code>{task.state}</code> | Mode:{" "}
            <code>{task.hdec_mode}</code> | Fencing: <code>{task.current_fencing_token ?? 0}</code> | Checkpoint:{" "}
            <code>{task.checkpoint_id ?? "none"}</code>
            {task.depends_on_task_ids && task.depends_on_task_ids.length > 0 ? (
              <p>Depends on: <code>{task.depends_on_task_ids.join(", ")}</code></p>
            ) : null}
            {task.infeasible_reason ? <p style={{ color: "#b42318" }}>Infeasible reason: {task.infeasible_reason}</p> : null}
            <div>
              {HDEC_ORDER.map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => void handleOverride(task.task_id, mode, task.target_node_id)}
                  style={{ marginRight: "0.4rem" }}
                >
                  Set {mode}
                </button>
              ))}
            </div>
          </div>
        ))}
      </section>
    </main>
  );
}
