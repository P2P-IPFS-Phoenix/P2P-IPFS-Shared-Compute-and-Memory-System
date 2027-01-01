use pap_control_plane::{
    AgentCapabilityContract, BudgetLimit, CheckpointError, CheckpointManager, FencingToken,
    HdecDirective, HdecEvaluator, HdecMode, InMemoryStorage, ScheduleOutcome, Scheduler,
    TaskContract, TaskState, WorkflowCheckpoint,
};

fn sample_agent(agent_id: &str, node_id: &str, healthy: bool) -> AgentCapabilityContract {
    AgentCapabilityContract {
        agent_id: agent_id.to_string(),
        node_id: node_id.to_string(),
        runtime_kind: "python".to_string(),
        capabilities: vec!["rvp_score".to_string()],
        tags: vec!["edge".to_string()],
        available_memory_mb: 8_192,
        available_cpu_cores: 4,
        healthy,
        last_heartbeat_unix_ms: 0,
    }
}

fn sample_task(mode: HdecMode, target_node: Option<&str>) -> TaskContract {
    TaskContract {
        task_id: "t-1".to_string(),
        correlation_id: "c-1".to_string(),
        task_type: "rvp_score".to_string(),
        schema_version: 1,
        input_ref: "cid:enc-1".to_string(),
        input_is_encrypted: true,
        required_capabilities: vec!["rvp_score".to_string()],
        depends_on_task_ids: vec![],
        hdec: HdecDirective {
            mode,
            target_node_id: target_node.map(str::to_string),
            allowed_tags: vec![],
            reason: "test".to_string(),
            approved_by: None,
            issued_at_unix_ms: 0,
        },
        budget: BudgetLimit::default(),
        max_retries: 1,
        checkpoint_id: None,
        state: TaskState::Pending,
        created_at_unix_ms: 0,
    }
}

#[test]
fn hdec_five_tier_precedence_order() {
    let directives = vec![
        HdecDirective {
            mode: HdecMode::Automatic,
            target_node_id: None,
            allowed_tags: vec![],
            reason: "auto".to_string(),
            approved_by: None,
            issued_at_unix_ms: 1,
        },
        HdecDirective {
            mode: HdecMode::TaskPolicy,
            target_node_id: None,
            allowed_tags: vec![],
            reason: "policy".to_string(),
            approved_by: None,
            issued_at_unix_ms: 2,
        },
        HdecDirective {
            mode: HdecMode::Preferred,
            target_node_id: None,
            allowed_tags: vec![],
            reason: "pref".to_string(),
            approved_by: None,
            issued_at_unix_ms: 3,
        },
        HdecDirective {
            mode: HdecMode::Pinned,
            target_node_id: Some("node-a".to_string()),
            allowed_tags: vec![],
            reason: "pin".to_string(),
            approved_by: Some("op".to_string()),
            issued_at_unix_ms: 4,
        },
        HdecDirective {
            mode: HdecMode::Emergency,
            target_node_id: Some("node-b".to_string()),
            allowed_tags: vec![],
            reason: "emg".to_string(),
            approved_by: Some("op".to_string()),
            issued_at_unix_ms: 5,
        },
    ];
    let winner = HdecEvaluator::resolve_precedence(&directives).unwrap();
    assert_eq!(winner.mode, HdecMode::Emergency);
}

#[test]
fn pinned_task_never_silently_migrates_when_target_unhealthy() {
    let mut scheduler = Scheduler::new(10_000);
    scheduler.register_agent(sample_agent("a1", "node-pinned", false));
    scheduler.register_agent(sample_agent("a2", "node-other-healthy", true));

    let task = sample_task(HdecMode::Pinned, Some("node-pinned"));
    let outcome = scheduler.schedule_task(&task, &[], 1_000);
    match outcome {
        ScheduleOutcome::Infeasible { applied_mode, reason } => {
            assert_eq!(applied_mode, HdecMode::Pinned);
            assert!(reason.contains("no_silent_migration"));
        }
        other => panic!("Expected Infeasible for unhealthy pinned node, got {:?}", other),
    }
}

#[test]
fn stale_worker_fencing_token_rejected_on_checkpoint_and_heartbeat() {
    let mut scheduler = Scheduler::new(10_000);
    scheduler.register_agent(sample_agent("a1", "node-1", true));
    let task = sample_task(HdecMode::Automatic, None);

    let first = match scheduler.schedule_task(&task, &[], 1_000) {
        ScheduleOutcome::Scheduled { lease, .. } => lease,
        _ => panic!("expected scheduled"),
    };
    let second = match scheduler.schedule_task(&task, &[], 2_000) {
        ScheduleOutcome::Scheduled { lease, .. } => lease,
        _ => panic!("expected scheduled"),
    };
    assert!(second.fencing_token > first.fencing_token);

    // Stale heartbeat rejected
    assert!(scheduler.heartbeat("t-1", first.fencing_token, 2_500).is_err());
    assert!(scheduler.heartbeat("t-1", second.fencing_token, 2_500).is_ok());

    // Stale checkpoint write rejected
    let mut store = InMemoryStorage::default();
    let mut mgr = CheckpointManager::new(&mut store);
    let stale_cp = WorkflowCheckpoint {
        checkpoint_id: "cp-stale".to_string(),
        task_id: "t-1".to_string(),
        fencing_token: FencingToken(first.fencing_token.0),
        step_index: 1,
        step_name: "score".to_string(),
        payload_json: "{}".to_string(),
        saved_at_unix_ms: 2_600,
    };
    let err = mgr.commit(stale_cp, second.fencing_token).unwrap_err();
    assert_eq!(
        err,
        CheckpointError::StaleFencingToken {
            presented: first.fencing_token.0,
            active: second.fencing_token.0,
        }
    );

    // Current token checkpoint accepted
    let good_cp = WorkflowCheckpoint {
        checkpoint_id: "cp-ok".to_string(),
        task_id: "t-1".to_string(),
        fencing_token: second.fencing_token,
        step_index: 2,
        step_name: "score_done".to_string(),
        payload_json: "{\"ok\":true}".to_string(),
        saved_at_unix_ms: 2_700,
    };
    assert!(mgr.commit(good_cp, second.fencing_token).is_ok());
}
