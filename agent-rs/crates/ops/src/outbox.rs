//! Python `outbox_pass()`: publishes the events other processes (reboot-if-safe, helm-hook) queued in
//! `STATE/outbox.jsonl`. The file is first renamed to `outbox.jsonl.read`; a `.read` file left by an interrupted pass
//! is sent first and the new queue waits for the next pass. Lines that are not JSON objects are skipped.

use helm_core::prelude::*;
use std::io::Read;

/// Bytes read from one queue file at most (the writers are root processes appending a few events).
pub const MAX_OUTBOX: u64 = 16 << 20;

/// One pass.
pub async fn outbox_pass(state: AppState) -> ApiResult<()> {
    let dir = state.config.paths.state.clone();
    let src = dir.join("outbox.jsonl");
    let pending = dir.join("outbox.jsonl.read");
    if !pending.exists() && std::fs::rename(&src, &pending).is_err() {
        return Ok(());
    }
    let mut raw = Vec::new();
    std::fs::File::open(&pending)?.take(MAX_OUTBOX).read_to_end(&mut raw)?;
    for line in String::from_utf8_lossy(&raw).split_inclusive('\n') {
        if let Ok(Value::Object(event)) = serde_json::from_str::<Value>(line) {
            state.publish("system", event, false);
        }
    }
    std::fs::remove_file(&pending)?;
    Ok(())
}
