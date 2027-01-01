use pap_control_plane::{
    AgentCapabilityContract, BudgetLimit, HdecDirective, HdecMode, ScheduleOutcome, Scheduler,
    TaskContract, TaskState,
};

fn main() {
    let mut scheduler = Scheduler::new(30_000);
    scheduler.register_agent(AgentCapabilityContract {
        agent_id: "worker-py-1".to_string(),
        node_id: "node-alpha".to_string(),
        runtime_kind: "python".to_string(),
        capabilities: vec!["rvp_score".to_string()],
        tags: vec!["edge".to_string()],
        available_memory_mb: 8_192,
        available_cpu_cores: 4,
        healthy: true,
        last_heartbeat_unix_ms: 0,
    });

    let task = TaskContract {
        task_id: "task-demo-001".to_string(),
        correlation_id: "corr-001".to_string(),
        task_type: "rvp_score".to_string(),
        schema_version: 1,
        input_ref: "cid:encrypted-demo".to_string(),
        input_is_encrypted: true,
        required_capabilities: vec!["rvp_score".to_string()],
        depends_on_task_ids: vec![],
        hdec: HdecDirective {
            mode: HdecMode::Pinned,
            target_node_id: Some("node-alpha".to_string()),
            allowed_tags: vec![],
            reason: "reproducibility_pin".to_string(),
            approved_by: Some("operator-1".to_string()),
            issued_at_unix_ms: 0,
        },
        budget: BudgetLimit::default(),
        max_retries: 2,
        checkpoint_id: None,
        state: TaskState::Pending,
        created_at_unix_ms: 0,
    };

    match scheduler.schedule_task(&task, &[], 1_000) {
        ScheduleOutcome::Scheduled { lease, applied_mode, reason } => {
            println!(
                "Scheduled {} on {} (mode={:?}, token={}, reason={})",
                lease.task_id, lease.node_id, applied_mode, lease.fencing_token.0, reason
            );
        }
        ScheduleOutcome::Infeasible { applied_mode, reason } => {
            println!("Infeasible (mode={:?}): {}", applied_mode, reason);
        }
    }
}
