use std::collections::HashMap;

use crate::hdec::{HdecDecision, HdecEvaluator};
use crate::models::{
    AgentCapabilityContract, FencingToken, HdecDirective, HdecMode, Lease, TaskContract,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleOutcome {
    Scheduled { lease: Lease, applied_mode: HdecMode, reason: String },
    Infeasible { applied_mode: HdecMode, reason: String },
}

/// Manages agent registration, HDEC placement, time-bounded leases, and monotonic fencing tokens.
pub struct Scheduler {
    agents: Vec<AgentCapabilityContract>,
    active_leases: HashMap<String, Lease>,
    next_token: u64,
    next_lease_seq: u64,
    lease_duration_ms: i64,
}

impl Scheduler {
    pub fn new(lease_duration_ms: i64) -> Self {
        Self {
            agents: Vec::new(),
            active_leases: HashMap::new(),
            next_token: 1,
            next_lease_seq: 1,
            lease_duration_ms,
        }
    }

    pub fn register_agent(&mut self, agent: AgentCapabilityContract) {
        if let Some(existing) = self.agents.iter_mut().find(|a| a.agent_id == agent.agent_id) {
            *existing = agent;
        } else {
            self.agents.push(agent);
        }
    }

    pub fn current_fencing_token(&self, task_id: &str) -> Option<FencingToken> {
        self.active_leases.get(task_id).map(|l| l.fencing_token)
    }

    pub fn schedule_task(
        &mut self,
        task: &TaskContract,
        override_directives: &[HdecDirective],
        now_unix_ms: i64,
    ) -> ScheduleOutcome {
        let mut candidates: Vec<HdecDirective> = vec![task.hdec.clone()];
        candidates.extend_from_slice(override_directives);
        let effective = HdecEvaluator::resolve_precedence(&candidates)
            .expect("candidates always contains task.hdec");

        match HdecEvaluator::evaluate_placement(task, effective, &self.agents) {
            HdecDecision::Selected { node_id, agent_id, applied_mode, reason } => {
                let token = FencingToken(self.next_token);
                self.next_token += 1;
                let lease_id = format!("lease-{}", self.next_lease_seq);
                self.next_lease_seq += 1;
                let lease = Lease {
                    lease_id,
                    task_id: task.task_id.clone(),
                    agent_id,
                    node_id,
                    fencing_token: token,
                    acquired_at_unix_ms: now_unix_ms,
                    expires_at_unix_ms: now_unix_ms + self.lease_duration_ms,
                };
                self.active_leases.insert(task.task_id.clone(), lease.clone());
                ScheduleOutcome::Scheduled { lease, applied_mode, reason }
            }
            HdecDecision::Infeasible { applied_mode, reason } => {
                ScheduleOutcome::Infeasible { applied_mode, reason }
            }
        }
    }

    pub fn heartbeat(&mut self, task_id: &str, token: FencingToken, now_unix_ms: i64) -> Result<i64, String> {
        let Some(active) = self.active_leases.get_mut(task_id) else {
            return Err("no_active_lease".to_string());
        };
        if token < active.fencing_token {
            return Err(format!(
                "stale_fencing_token:got={} active={}",
                token.0, active.fencing_token.0
            ));
        }
        if now_unix_ms > active.expires_at_unix_ms {
            return Err("lease_expired".to_string());
        }
        active.expires_at_unix_ms = now_unix_ms + self.lease_duration_ms;
        Ok(active.expires_at_unix_ms)
    }
}
