//! Transaction-bound event commit extension point.

use std::future::Future;
use std::pin::Pin;

use buzz_core::StoredEvent;
use sqlx::{Postgres, Transaction};

use crate::Result;

/// Boxed future returned by an [`EventCommitHook`].
pub type EventCommitFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// Optional behavior executed after a new event is written and before commit.
///
/// Hooks run inside the exact PostgreSQL transaction that owns the event write.
/// Returning an error rolls back the event and every related mutation. Hooks
/// are never called for duplicates, stale replacements, or rejected writes.
/// Implementations must not retain the transaction or event after the returned
/// future completes.
pub trait EventCommitHook: Send + Sync {
    /// Perform transaction-bound work for a newly stored event.
    fn before_commit<'a>(
        &'a self,
        tx: &'a mut Transaction<'_, Postgres>,
        event: &'a StoredEvent,
    ) -> EventCommitFuture<'a>;
}

pub(crate) async fn run_event_commit_hook(
    hook: Option<&dyn EventCommitHook>,
    tx: &mut Transaction<'_, Postgres>,
    event: &StoredEvent,
    was_inserted: bool,
) -> Result<()> {
    if was_inserted {
        if let Some(hook) = hook {
            hook.before_commit(tx, event).await?;
        }
    }
    Ok(())
}
