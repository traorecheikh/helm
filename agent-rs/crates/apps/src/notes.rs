//! Notes on services (Python `notes_list`, `notes_set`).

use crate::dto::Note;
use crate::util::service_id_ok;
use helm_core::prelude::*;

/// Longest note, in characters.
pub const MAX_NOTE: usize = 500;

/// Python `notes_list()`: every note, newest first.
pub async fn notes_list(state: &AppState) -> ApiResult<Vec<Note>> {
    state
        .db
        .call(|con| {
            let mut stmt = con.prepare("SELECT service_id serviceId, text, author, at FROM notes ORDER BY at DESC")?;
            let rows = stmt.query_map([], |r| {
                Ok(Note {
                    service_id: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    text: r.get(1)?,
                    author: r.get(2)?,
                    at: r.get(3)?,
                })
            })?;
            rows.collect()
        })
        .await
}

/// Python `notes_set(service_id, text, author)`: an empty text (after stripping) deletes the note.
pub async fn notes_set(state: &AppState, service_id: &str, text: &str, author: &str) -> ApiResult<()> {
    if !service_id_ok(service_id) {
        return Err(ApiError::bad("Bad service id"));
    }
    let text = crate::util::py_strip(text);
    if text.chars().count() > MAX_NOTE {
        return Err(ApiError::bad("Notes are limited to 500 characters"));
    }
    let (id, text, author, at) = (service_id.to_owned(), text.to_owned(), author.to_owned(), state.unix());
    state
        .db
        .call(move |con| {
            if text.is_empty() {
                con.execute("DELETE FROM notes WHERE service_id=?", [&id])?;
            } else {
                con.execute("INSERT OR REPLACE INTO notes VALUES(?,?,?,?)", rusqlite::params![id, text, author, at])?;
            }
            Ok(())
        })
        .await
}
