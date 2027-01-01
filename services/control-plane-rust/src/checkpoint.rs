use crate::models::{FencingToken, WorkflowCheckpoint};
use crate::storage::{StorageBackend, StorageError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    StaleFencingToken { presented: u64, active: u64 },
    Storage(String),
}

impl From<StorageError> for CheckpointError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value.message)
    }
}

/// Level 1 portable workflow checkpoint manager enforcing monotonic fencing tokens.
pub struct CheckpointManager<'a, S: StorageBackend> {
    store: &'a mut S,
}

impl<'a, S: StorageBackend> CheckpointManager<'a, S> {
    pub fn new(store: &'a mut S) -> Self {
        Self { store }
    }

    pub fn commit(
        &mut self,
        checkpoint: WorkflowCheckpoint,
        active_token: FencingToken,
    ) -> Result<(), CheckpointError> {
        if checkpoint.fencing_token < active_token {
            return Err(CheckpointError::StaleFencingToken {
                presented: checkpoint.fencing_token.0,
                active: active_token.0,
            });
        }
        if let Some(prev) = self.store.get_latest_checkpoint(&checkpoint.task_id)? {
            if checkpoint.fencing_token < prev.fencing_token {
                return Err(CheckpointError::StaleFencingToken {
                    presented: checkpoint.fencing_token.0,
                    active: prev.fencing_token.0,
                });
            }
        }
        self.store.save_checkpoint(checkpoint)?;
        Ok(())
    }

    pub fn latest(&self, task_id: &str) -> Result<Option<WorkflowCheckpoint>, CheckpointError> {
        Ok(self.store.get_latest_checkpoint(task_id)?)
    }
}
