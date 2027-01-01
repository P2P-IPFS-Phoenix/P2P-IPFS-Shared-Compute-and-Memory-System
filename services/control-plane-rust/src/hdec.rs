use crate::models::{AgentCapabilityContract, HdecDirective, HdecMode, TaskContract};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HdecDecision {
    Selected {
        node_id: String,
        agent_id: String,
        applied_mode: HdecMode,
        reason: String,
    },
    Infeasible {
        applied_mode: HdecMode,
        reason: String,
    },
}

/// Evaluates HDEC 5-tier precedence strictly:
/// Emergency > Pinned > Preferred > TaskPolicy > Automatic.
///
/// INVARIANT: A Pinned task NEVER silently migrates to another node.
pub struct HdecEvaluator;

impl HdecEvaluator {
    /// Picks the highest-precedence directive from a non-empty slice of directives.
    pub fn resolve_precedence<'a>(directives: &'a [HdecDirective]) -> Option<&'a HdecDirective> {
        directives.iter().max_by_key(|d| d.mode)
    }

    fn node_satisfies_task(node: &AgentCapabilityContract, task: &TaskContract) -> bool {
        if !node.healthy {
            return false;
        }
        if node.available_memory_mb < task.budget.max_memory_mb {
            return false;
        }
        task.required_capabilities
            .iter()
            .all(|req| node.capabilities.iter().any(|cap| cap == req))
    }

    fn node_matches_tags(node: &AgentCapabilityContract, tags: &[String]) -> bool {
        if tags.is_empty() {
            return true;
        }
        tags.iter().all(|t| node.tags.iter().any(|nt| nt == t))
    }

    pub fn evaluate_placement(
        task: &TaskContract,
        effective_directive: &HdecDirective,
        agents: &[AgentCapabilityContract],
    ) -> HdecDecision {
        match effective_directive.mode {
            HdecMode::Emergency => {
                // Emergency requires an explicit target node and operator approval.
                if let Some(target) = &effective_directive.target_node_id {
                    if let Some(agent) = agents
                        .iter()
                        .find(|a| &a.node_id == target && Self::node_satisfies_task(a, task))
                    {
                        return HdecDecision::Selected {
                            node_id: agent.node_id.clone(),
                            agent_id: agent.agent_id.clone(),
                            applied_mode: HdecMode::Emergency,
                            reason: format!(
                                "emergency_override:{}",
                                effective_directive.reason
                            ),
                        };
                    }
                    return HdecDecision::Infeasible {
                        applied_mode: HdecMode::Emergency,
                        reason: format!(
                            "emergency_target_unavailable_or_incapable:{}",
                            target
                        ),
                    };
                }
                if let Some(agent) = agents.iter().find(|a| Self::node_satisfies_task(a, task)) {
                    HdecDecision::Selected {
                        node_id: agent.node_id.clone(),
                        agent_id: agent.agent_id.clone(),
                        applied_mode: HdecMode::Emergency,
                        reason: format!("emergency_fallback:{}", effective_directive.reason),
                    }
                } else {
                    HdecDecision::Infeasible {
                        applied_mode: HdecMode::Emergency,
                        reason: "emergency_no_healthy_capable_node".to_string(),
                    }
                }
            }
            HdecMode::Pinned => {
                // HARD INVARIANT: Pinned tasks NEVER silently migrate.
                let Some(target) = &effective_directive.target_node_id else {
                    return HdecDecision::Infeasible {
                        applied_mode: HdecMode::Pinned,
                        reason: "pinned_missing_target_node_id".to_string(),
                    };
                };
                match agents.iter().find(|a| &a.node_id == target) {
                    None => HdecDecision::Infeasible {
                        applied_mode: HdecMode::Pinned,
                        reason: format!("pinned_node_not_registered:{}", target),
                    },
                    Some(agent) if !Self::node_satisfies_task(agent, task) => {
                        HdecDecision::Infeasible {
                            applied_mode: HdecMode::Pinned,
                            reason: format!(
                                "pinned_node_unhealthy_or_incapable_no_silent_migration:{}",
                                target
                            ),
                        }
                    }
                    Some(agent) => HdecDecision::Selected {
                        node_id: agent.node_id.clone(),
                        agent_id: agent.agent_id.clone(),
                        applied_mode: HdecMode::Pinned,
                        reason: format!("pinned_matched:{}", target),
                    },
                }
            }
            HdecMode::Preferred => {
                if let Some(target) = &effective_directive.target_node_id {
                    if let Some(agent) = agents
                        .iter()
                        .find(|a| &a.node_id == target && Self::node_satisfies_task(a, task))
                    {
                        return HdecDecision::Selected {
                            node_id: agent.node_id.clone(),
                            agent_id: agent.agent_id.clone(),
                            applied_mode: HdecMode::Preferred,
                            reason: format!("preferred_matched:{}", target),
                        };
                    }
                }
                match agents
                    .iter()
                    .find(|a| Self::node_satisfies_task(a, task) && Self::node_matches_tags(a, &effective_directive.allowed_tags))
                {
                    Some(agent) => HdecDecision::Selected {
                        node_id: agent.node_id.clone(),
                        agent_id: agent.agent_id.clone(),
                        applied_mode: HdecMode::Preferred,
                        reason: "preferred_fallback_to_capable_node".to_string(),
                    },
                    None => HdecDecision::Infeasible {
                        applied_mode: HdecMode::Preferred,
                        reason: "preferred_no_capable_node".to_string(),
                    },
                }
            }
            HdecMode::TaskPolicy => {
                match agents.iter().find(|a| {
                    Self::node_satisfies_task(a, task)
                        && Self::node_matches_tags(a, &effective_directive.allowed_tags)
                }) {
                    Some(agent) => HdecDecision::Selected {
                        node_id: agent.node_id.clone(),
                        agent_id: agent.agent_id.clone(),
                        applied_mode: HdecMode::TaskPolicy,
                        reason: "task_policy_matched".to_string(),
                    },
                    None => HdecDecision::Infeasible {
                        applied_mode: HdecMode::TaskPolicy,
                        reason: "task_policy_no_matching_node".to_string(),
                    },
                }
            }
            HdecMode::Automatic => {
                match agents.iter().find(|a| Self::node_satisfies_task(a, task)) {
                    Some(agent) => HdecDecision::Selected {
                        node_id: agent.node_id.clone(),
                        agent_id: agent.agent_id.clone(),
                        applied_mode: HdecMode::Automatic,
                        reason: "automatic_placement".to_string(),
                    },
                    None => HdecDecision::Infeasible {
                        applied_mode: HdecMode::Automatic,
                        reason: "automatic_no_capable_node".to_string(),
                    },
                }
            }
        }
    }
}
