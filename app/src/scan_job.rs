//! A single scan and its optional save. Polling reads a small, retained state
//! independent of the tree, including when the window missed a transition.
use super::ScanSummary;
use serde::Serialize;
use sift_core::{cache::SaveReceipt, Progress};
use std::sync::{atomic::Ordering, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Scanning,
    Apps,
    Suggestions,
    Preparing,
    Saving,
    Committing,
    Saved,
    LatestOnly,
    SaveFailed,
    Stopped,
    Empty,
}

struct State {
    phase: Phase,
    percent: u8,
    summary: Option<ScanSummary>,
}

pub struct ScanJob {
    pub id: u64,
    pub root: String,
    pub progress: Progress,
    started: Instant,
    state: Mutex<State>,
}

#[derive(Serialize)]
pub struct Update {
    pub phase: Phase,
    pub percent: u8,
    pub stopping: bool,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub current: String,
    pub summary: Option<ScanSummary>,
}

impl ScanJob {
    pub fn new(id: u64, root: String) -> Self {
        Self {
            id,
            root,
            progress: Progress::default(),
            started: Instant::now(),
            state: Mutex::new(State {
                phase: Phase::Scanning,
                percent: 0,
                summary: None,
            }),
        }
    }

    pub fn scanning(&self) -> bool {
        self.state.lock().unwrap().summary.is_none()
    }

    pub fn active(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.summary.is_none() || matches!(state.phase, Phase::Saving | Phase::Committing)
    }

    pub fn update(&self) -> Update {
        let state = self.state.lock().unwrap();
        Update {
            phase: state.phase,
            percent: state.percent,
            stopping: self.progress.is_cancelled()
                && (state.summary.is_none() || state.phase == Phase::Saving),
            files: self.progress.files.load(Ordering::Relaxed),
            dirs: self.progress.dirs.load(Ordering::Relaxed),
            bytes: self.progress.bytes.load(Ordering::Relaxed),
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            current: if state.phase == Phase::Scanning {
                self.progress.current.lock().unwrap().clone()
            } else {
                String::new()
            },
            summary: state.summary.clone(),
        }
    }

    pub fn stop(&self) {
        let state = self.state.lock().unwrap();
        if state.summary.is_none() || state.phase == Phase::Saving {
            self.progress.cancel();
        }
    }

    pub fn begin(&self, phase: Phase) -> bool {
        self.state.lock().unwrap().phase = phase;
        !self.progress.is_cancelled()
    }

    /// Results become available before the first cache write.
    pub fn publish(&self, summary: ScanSummary) -> bool {
        let mut state = self.state.lock().unwrap();
        state.phase = if summary.cancelled || self.progress.is_cancelled() {
            Phase::Stopped
        } else if summary.files == 0 {
            Phase::Empty
        } else {
            Phase::Saving
        };
        state.summary = Some(summary);
        state.phase == Phase::Saving
    }

    /// Stop and the last checkpoint use the same lock. Once we commit, the
    /// complete files must finish replacing their predecessors together.
    pub fn checkpoint(&self, done: u64, total: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        if self.progress.is_cancelled() {
            return false;
        }
        if done == total {
            state.phase = Phase::Committing;
        }
        state.percent = (done * 100 / total.max(1)) as u8;
        true
    }

    pub fn finish_save(&self, result: &std::io::Result<SaveReceipt>) {
        let mut state = self.state.lock().unwrap();
        state.phase = match result {
            Ok(receipt) => {
                if let Some(s) = &mut state.summary {
                    s.saved_at = Some(receipt.saved_at);
                }
                if receipt.history_saved {
                    Phase::Saved
                } else {
                    Phase::LatestOnly
                }
            }
            Err(_) if self.progress.is_cancelled() => Phase::Stopped,
            Err(_) => Phase::SaveFailed,
        };
    }
}
