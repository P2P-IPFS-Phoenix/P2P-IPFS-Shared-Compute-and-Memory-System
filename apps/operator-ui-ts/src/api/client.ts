import type { HdecMode, RedactedPublicScoreView, TaskSummary } from "../types/contracts";

export interface DiscoveryFeedResponse {
  items: Array<
    RedactedPublicScoreView & {
      discovery_tier?: number;
      discovery_score?: number;
      reason_codes?: string[];
      cold_start_novelty_boost?: boolean;
    }
  >;
  payment_or_compute_influenced: boolean;
  redaction_enforced: boolean;
  config_status: string;
}

export interface NodeSummary {
  node_id: string;
  agent_id: string;
  runtime_kind: string;
  capabilities: string[];
  tags: string[];
  available_memory_mb: number;
  available_cpu_cores: number;
  healthy: boolean;
}

export interface OperatorTaskSummary extends TaskSummary {
  memory_category?: "working" | "episodic" | "semantic" | "procedural" | "research";
  depends_on_task_ids?: string[];
  current_fencing_token?: number;
  checkpoint_id?: string | null;
}

export class OperatorApiClient {
  constructor(private readonly baseUrl: string = "http://127.0.0.1:8080") {}

  private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await fetch(`${this.baseUrl.replace(/\/$/, "")}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    });
    if (!resp.ok) {
      const detail = await resp.text();
      throw new Error(`API ${resp.status} ${path}: ${detail}`);
    }
    return (await resp.json()) as T;
  }

  getDiscoveryFeed(): Promise<DiscoveryFeedResponse> {
    return this.requestJson<DiscoveryFeedResponse>("/discovery");
  }

  async listTasks(): Promise<OperatorTaskSummary[]> {
    const res = await this.requestJson<{ tasks: OperatorTaskSummary[] }>("/tasks");
    return res.tasks;
  }

  async listNodes(): Promise<NodeSummary[]> {
    const res = await this.requestJson<{ nodes: NodeSummary[] }>("/nodes");
    return res.nodes;
  }

  overrideTaskHdec(
    taskId: string,
    mode: HdecMode,
    targetNodeId?: string,
    reason: string = "operator_ui_override"
  ): Promise<OperatorTaskSummary> {
    return this.requestJson<OperatorTaskSummary>(`/tasks/${encodeURIComponent(taskId)}/override`, {
      method: "POST",
      body: JSON.stringify({ mode, target_node_id: targetNodeId, reason }),
    });
  }

  submitAppeal(payload: {
    appeal_id: string;
    artifact_id: string;
    appellant_id: string;
    reason: string;
  }): Promise<{ appeal_id: string; recomputed_scores: RedactedPublicScoreView | null }> {
    return this.requestJson("/appeals", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
}
