/// HDEC 5-tier precedence:
/// Emergency (5) > Pinned (4) > Preferred (3) > TaskPolicy (2) > Automatic (1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HdecMode {
    Automatic = 1,
    TaskPolicy = 2,
    Preferred = 3,
    Pinned = 4,
    Emergency = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Pending,
    Scheduled,
    Running,
    Paused,
    Infeasible,
    Completed,
    Failed,
    Cancelled,
}

/// External deterministic execution budgets (enforced outside LLM prompts, PAP-B04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetLimit {
    pub max_wall_time_ms: u64,
    pub max_memory_mb: u64,
    pub max_steps: u64,
    pub max_output_bytes: u64,
}

impl Default for BudgetLimit {
    fn default() -> Self {
        Self {
            max_wall_time_ms: 60_000,
            max_memory_mb: 2_048,
            max_steps: 100,
            max_output_bytes: 1_048_576,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdecDirective {
    pub mode: HdecMode,
    pub target_node_id: Option<String>,
    pub allowed_tags: Vec<String>,
    pub reason: String,
    pub approved_by: Option<String>,
    pub issued_at_unix_ms: i64,
}

/// Five memory categories aligned with v0.2 control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryCategory {
    Working,
    Episodic,
    Semantic,
    Procedural,
    Research,
}

/// Minimum Task Contract from PAP v1.0 addendum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskContract {
    pub task_id: String,
    pub idempotency_key: Option<String>,
    pub memory_category: MemoryCategory,
    pub correlation_id: String,
    pub task_type: String,
    pub schema_version: u32,
    pub input_ref: String,
    pub input_is_encrypted: bool,
    pub required_capabilities: Vec<String>,
    pub depends_on_task_ids: Vec<String>,
    pub hdec: HdecDirective,
    pub budget: BudgetLimit,
    pub max_retries: u32,
    pub checkpoint_id: Option<String>,
    pub state: TaskState,
    pub created_at_unix_ms: i64,
}

/// Agent Capability Contract registered into the resource registry (PAP-B06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCapabilityContract {
    pub agent_id: String,
    pub node_id: String,
    pub runtime_kind: String,
    pub capabilities: Vec<String>,
    pub tags: Vec<String>,
    pub available_memory_mb: u64,
    pub available_cpu_cores: u32,
    pub healthy: bool,
    pub last_heartbeat_unix_ms: i64,
}

/// Monotonic fencing token guarding against stale-worker writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingToken(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub lease_id: String,
    pub task_id: String,
    pub agent_id: String,
    pub node_id: String,
    pub fencing_token: FencingToken,
    pub acquired_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
}

/// Level 1 portable workflow checkpoint (runtime-independent serializable state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowCheckpoint {
    pub checkpoint_id: String,
    pub task_id: String,
    pub fencing_token: FencingToken,
    pub step_index: u64,
    pub step_name: String,
    pub dag_state_json: String,
    pub payload_json: String,
    pub saved_at_unix_ms: i64,
}
