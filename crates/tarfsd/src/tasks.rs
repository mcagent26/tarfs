//! In-memory async task manager, per-view mutation gating, progress tracking,
//! and cooperative cancellation tokens for `tarfsd`.

use tarfs_crypto::sync::MutexExt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_MAX_HISTORY: usize = 50;
const DEFAULT_FINISHED_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Mount,
    Unmount,
    Sync,
    Snapshot,
    Compact,
    DeleteView,
    Merge,
    ResyncHead,
    RecoverAs,
    Backup,
    Restore,
    CacheClean,
    Unlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskExecStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl TaskExecStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskStatus {
    pub task_id: String,
    pub kind: TaskKind,
    pub vault_id: Option<String>,
    pub view_name: Option<String>,
    pub status: TaskExecStatus,
    pub progress_pct: u8,
    pub stage: String,
    pub bytes_done: Option<u64>,
    pub bytes_total: Option<u64>,
    pub started_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

struct ActiveTaskEntry {
    status: TaskStatus,
    cancel: Arc<AtomicBool>,
}

struct TaskStoreInner {
    active: HashMap<String, ActiveTaskEntry>,
    gates: HashMap<(String, String), String>,
    history: VecDeque<(TaskStatus, Instant)>,
    max_history: usize,
    finished_ttl: Duration,
}

impl TaskStoreInner {
    fn new(max_history: usize, finished_ttl: Duration) -> Self {
        Self {
            active: HashMap::new(),
            gates: HashMap::new(),
            history: VecDeque::new(),
            max_history: max_history.max(1),
            finished_ttl,
        }
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        while let Some((_, finished_instant)) = self.history.front() {
            if now.duration_since(*finished_instant) > self.finished_ttl {
                self.history.pop_front();
            } else {
                break;
            }
        }
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }

    fn finish_task(
        &mut self,
        task_id: &str,
        gate_key: Option<&(String, String)>,
        exec_status: TaskExecStatus,
        stage: String,
        progress_pct: u8,
        result: Option<serde_json::Value>,
        error: Option<String>,
    ) -> Option<TaskStatus> {
        if let Some(gk) = gate_key {
            if self.gates.get(gk).map(|id| id.as_str()) == Some(task_id) {
                self.gates.remove(gk);
            }
        }
        let mut entry = self.active.remove(task_id)?;
        let ts = now_rfc3339();
        entry.status.status = exec_status;
        entry.status.progress_pct = progress_pct.min(100);
        entry.status.stage = stage;
        entry.status.updated_at = ts.clone();
        entry.status.finished_at = Some(ts);
        entry.status.result = result;
        entry.status.error = error;

        let final_status = entry.status.clone();
        self.history.push_back((final_status.clone(), Instant::now()));
        self.prune_expired();
        Some(final_status)
    }
}

/// Manages active async/sync daemon tasks, per-`(vault_id, view_name)` mutation locks,
/// and a bounded ring buffer of recently finished tasks.
pub struct TaskManager {
    inner: Mutex<TaskStoreInner>,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskManager {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_HISTORY, DEFAULT_FINISHED_TTL)
    }

    pub fn with_limits(max_history: usize, finished_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(TaskStoreInner::new(max_history, finished_ttl)),
        }
    }

    /// Acquire an exclusive mutation gate (if provided) and register a new task.
    /// Returns `Err(active_task_id)` if another mutating task is already active for `gate_key`.
    pub fn try_start_task(
        self: &Arc<Self>,
        kind: TaskKind,
        vault_id: Option<String>,
        view_name: Option<String>,
        gate_key: Option<(String, String)>,
        initial_stage: impl Into<String>,
    ) -> Result<TaskHandle, String> {
        let mut inner = self.inner.lock_or_recover();
        if let Some(ref gk) = gate_key {
            if let Some(active_id) = inner.gates.get(gk) {
                return Err(active_id.clone());
            }
        }

        let task_id = format!("task_{}", uuid::Uuid::new_v4());
        let ts = now_rfc3339();
        let cancel = Arc::new(AtomicBool::new(false));
        let status = TaskStatus {
            task_id: task_id.clone(),
            kind,
            vault_id,
            view_name,
            status: TaskExecStatus::Queued,
            progress_pct: 0,
            stage: initial_stage.into(),
            bytes_done: None,
            bytes_total: None,
            started_at: ts.clone(),
            updated_at: ts,
            finished_at: None,
            result: None,
            error: None,
        };

        if let Some(ref gk) = gate_key {
            inner.gates.insert(gk.clone(), task_id.clone());
        }
        inner.active.insert(
            task_id.clone(),
            ActiveTaskEntry {
                status,
                cancel: cancel.clone(),
            },
        );

        Ok(TaskHandle {
            manager: Arc::clone(self),
            task_id,
            gate_key,
            cancel,
            finished: false,
        })
    }

    pub fn update_progress(&self, task_id: &str, pct: u8, stage: impl Into<String>) {
        let mut inner = self.inner.lock_or_recover();
        if let Some(entry) = inner.active.get_mut(task_id) {
            entry.status.status = TaskExecStatus::Running;
            entry.status.progress_pct = entry.status.progress_pct.max(pct.min(100));
            entry.status.stage = stage.into();
            entry.status.updated_at = now_rfc3339();
        }
    }

    pub fn list_tasks(&self) -> Vec<TaskStatus> {
        let mut inner = self.inner.lock_or_recover();
        inner.prune_expired();
        let mut out: Vec<TaskStatus> = inner
            .active
            .values()
            .map(|e| e.status.clone())
            .chain(inner.history.iter().map(|(s, _)| s.clone()))
            .collect();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out
    }

    pub fn get_task(&self, task_id: &str) -> Option<TaskStatus> {
        let mut inner = self.inner.lock_or_recover();
        inner.prune_expired();
        if let Some(entry) = inner.active.get(task_id) {
            return Some(entry.status.clone());
        }
        inner
            .history
            .iter()
            .rev()
            .find(|(s, _)| s.task_id == task_id)
            .map(|(s, _)| s.clone())
    }

    /// Request cooperative cancellation for `task_id`. Returns `None` if unknown/evicted.
    pub fn cancel_task(&self, task_id: &str) -> Option<TaskStatus> {
        let mut inner = self.inner.lock_or_recover();
        inner.prune_expired();
        if let Some(entry) = inner.active.get_mut(task_id) {
            entry.cancel.store(true, Ordering::SeqCst);
            if !entry.status.status.is_terminal() {
                entry.status.stage = "Cancelling…".to_string();
                entry.status.updated_at = now_rfc3339();
            }
            return Some(entry.status.clone());
        }
        inner
            .history
            .iter()
            .rev()
            .find(|(s, _)| s.task_id == task_id)
            .map(|(s, _)| s.clone())
    }
}

/// RAII handle owning an active task's lifecycle and mutation gate.
/// Releases the gate and marks the task failed if dropped before explicit completion.
pub struct TaskHandle {
    manager: Arc<TaskManager>,
    task_id: String,
    gate_key: Option<(String, String)>,
    cancel: Arc<AtomicBool>,
    finished: bool,
}

impl TaskHandle {
    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    pub fn snapshot(&self) -> TaskStatus {
        self.manager
            .get_task(&self.task_id)
            .expect("Active task must exist while TaskHandle is alive")
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn set_running(&self, pct: u8, stage: impl Into<String>) {
        self.manager.update_progress(&self.task_id, pct, stage);
    }

    pub fn vfs_progress(&self) -> tarfs_vfs::TaskProgress {
        let mgr = Arc::clone(&self.manager);
        let tid = self.task_id.clone();
        tarfs_vfs::TaskProgress::with_callbacks(
            Some(Arc::clone(&self.cancel)),
            Some(Arc::new(move |pct, phase| {
                mgr.update_progress(&tid, pct, phase);
            })),
        )
    }

    pub fn succeed(mut self, result: serde_json::Value) -> TaskStatus {
        self.finished = true;
        let mut inner = self.manager.inner.lock_or_recover();
        inner
            .finish_task(
                &self.task_id,
                self.gate_key.as_ref(),
                TaskExecStatus::Succeeded,
                "Completed".to_string(),
                100,
                Some(result),
                None,
            )
            .expect("Active task missing on succeed")
    }

    pub fn fail(mut self, error: impl ToString) -> TaskStatus {
        self.finished = true;
        let msg = error.to_string();
        let pct = self
            .manager
            .get_task(&self.task_id)
            .map(|s| s.progress_pct)
            .unwrap_or(0);
        let mut inner = self.manager.inner.lock_or_recover();
        inner
            .finish_task(
                &self.task_id,
                self.gate_key.as_ref(),
                TaskExecStatus::Failed,
                "Failed".to_string(),
                pct,
                None,
                Some(msg),
            )
            .expect("Active task missing on fail")
    }

    pub fn cancel(mut self, reason: impl ToString) -> TaskStatus {
        self.finished = true;
        let msg = reason.to_string();
        let pct = self
            .manager
            .get_task(&self.task_id)
            .map(|s| s.progress_pct)
            .unwrap_or(0);
        let mut inner = self.manager.inner.lock_or_recover();
        inner
            .finish_task(
                &self.task_id,
                self.gate_key.as_ref(),
                TaskExecStatus::Cancelled,
                "Cancelled".to_string(),
                pct,
                None,
                Some(msg),
            )
            .expect("Active task missing on cancel")
    }

    /// Complete the task from an `anyhow::Result<serde_json::Value>`, automatically
    /// classifying `tarfs_vfs::is_operation_cancelled` errors as `Cancelled`.
    pub fn finish_result(self, res: anyhow::Result<serde_json::Value>) -> TaskStatus {
        match res {
            Ok(val) => self.succeed(val),
            Err(e) if tarfs_vfs::is_operation_cancelled(&e) => self.cancel(format!("{e:#}")),
            Err(e) => self.fail(format!("{e:#}")),
        }
    }
}

impl Drop for TaskHandle {
    fn drop(&mut self) {
        if !self.finished {
            let mut inner = self.manager.inner.lock_or_recover();
            let _ = inner.finish_task(
                &self.task_id,
                self.gate_key.as_ref(),
                TaskExecStatus::Failed,
                "Aborted".to_string(),
                0,
                None,
                Some("Task aborted unexpectedly".to_string()),
            );
        }
    }
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}
