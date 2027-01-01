use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::models::{FencingToken, WorkflowCheckpoint};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageError {
    pub message: String,
}

/// Repository abstraction reconciling SQLite (edge/local, default in v0.1)
/// and optional PostgreSQL (dedicated coordinator deployments).
/// See docs/ADR_REGISTER.md ADR-002.
pub trait StorageBackend {
    fn save_checkpoint(&mut self, checkpoint: WorkflowCheckpoint) -> Result<(), StorageError>;
    fn get_latest_checkpoint(&self, task_id: &str) -> Result<Option<WorkflowCheckpoint>, StorageError>;
    fn append_audit_event(&mut self, event_line: String) -> Result<(), StorageError>;
    fn audit_events(&self) -> &[String];
}

#[derive(Default)]
pub struct InMemoryStorage {
    checkpoints: HashMap<String, WorkflowCheckpoint>,
    audit: Vec<String>,
}

impl StorageBackend for InMemoryStorage {
    fn save_checkpoint(&mut self, checkpoint: WorkflowCheckpoint) -> Result<(), StorageError> {
        self.checkpoints.insert(checkpoint.task_id.clone(), checkpoint);
        Ok(())
    }

    fn get_latest_checkpoint(&self, task_id: &str) -> Result<Option<WorkflowCheckpoint>, StorageError> {
        Ok(self.checkpoints.get(task_id).cloned())
    }

    fn append_audit_event(&mut self, event_line: String) -> Result<(), StorageError> {
        self.audit.push(event_line);
        Ok(())
    }

    fn audit_events(&self) -> &[String] {
        &self.audit
    }
}

/// Minimal zero-dependency file-backed persistence stub (stand-in until Slice 1 rusqlite adapter).
pub struct JsonFileStorage {
    path: PathBuf,
    inner: InMemoryStorage,
}

impl JsonFileStorage {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let path = path.into();
        let mut inner = InMemoryStorage::default();
        if path.exists() {
            let content = fs::read_to_string(&path).map_err(|e| StorageError { message: e.to_string() })?;
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("CHECKPOINT|") {
                    let parts: Vec<&str> = rest.splitn(6, '|').collect();
                    if parts.len() == 6 {
                        if let (Ok(token), Ok(step), Ok(ts)) = (
                            parts[2].parse::<u64>(),
                            parts[3].parse::<u64>(),
                            parts[5].parse::<i64>(),
                        ) {
                            inner.checkpoints.insert(
                                parts[1].to_string(),
                                WorkflowCheckpoint {
                                    checkpoint_id: parts[0].to_string(),
                                    task_id: parts[1].to_string(),
                                    fencing_token: FencingToken(token),
                                    step_index: step,
                                    step_name: parts[4].to_string(),
                                    payload_json: "{}".to_string(),
                                    saved_at_unix_ms: ts,
                                },
                            );
                        }
                    }
                } else if !line.is_empty() {
                    inner.audit.push(line.to_string());
                }
            }
        }
        Ok(Self { path, inner })
    }

    fn flush_line(&self, line: &str) -> Result<(), StorageError> {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| StorageError { message: e.to_string() })?;
        writeln!(file, "{}", line).map_err(|e| StorageError { message: e.to_string() })
    }
}

impl StorageBackend for JsonFileStorage {
    fn save_checkpoint(&mut self, checkpoint: WorkflowCheckpoint) -> Result<(), StorageError> {
        let line = format!(
            "CHECKPOINT|{}|{}|{}|{}|{}|{}",
            checkpoint.checkpoint_id,
            checkpoint.task_id,
            checkpoint.fencing_token.0,
            checkpoint.step_index,
            checkpoint.step_name,
            checkpoint.saved_at_unix_ms
        );
        self.flush_line(&line)?;
        self.inner.save_checkpoint(checkpoint)
    }

    fn get_latest_checkpoint(&self, task_id: &str) -> Result<Option<WorkflowCheckpoint>, StorageError> {
        self.inner.get_latest_checkpoint(task_id)
    }

    fn append_audit_event(&mut self, event_line: String) -> Result<(), StorageError> {
        self.flush_line(&event_line)?;
        self.inner.append_audit_event(event_line)
    }

    fn audit_events(&self) -> &[String] {
        self.inner.audit_events()
    }
}
