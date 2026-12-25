//! Turso store synchronization entrypoints.

#[cfg(feature = "turso-native-sync")]
use super::{LOCAL_STORE_IO, map_turso_error};
use super::{MailJniError, StoreSyncStats, active_turso_store};

pub(crate) async fn store_sync_push() -> Result<StoreSyncStats, MailJniError> {
    #[cfg(not(feature = "turso-native-sync"))]
    {
        let _store = active_turso_store().await?;
        Ok(sync_unavailable_stats())
    }

    #[cfg(feature = "turso-native-sync")]
    {
        let store = active_turso_store().await?;
        let Some(sync) = &store.sync else {
            return Ok(sync_unavailable_stats());
        };
        let _store_guard = LOCAL_STORE_IO.lock().await;
        sync.push().await.map_err(map_turso_error)?;
        Ok(StoreSyncStats {
            available: true,
            pushed: Some(true),
            pulled: None,
            checkpointed: None,
            message: None,
        })
    }
}

pub(crate) async fn store_sync_pull() -> Result<StoreSyncStats, MailJniError> {
    #[cfg(not(feature = "turso-native-sync"))]
    {
        let _store = active_turso_store().await?;
        Ok(sync_unavailable_stats())
    }

    #[cfg(feature = "turso-native-sync")]
    {
        let store = active_turso_store().await?;
        let Some(sync) = &store.sync else {
            return Ok(sync_unavailable_stats());
        };
        let _store_guard = LOCAL_STORE_IO.lock().await;
        let pulled = sync.pull().await.map_err(map_turso_error)?;
        Ok(StoreSyncStats {
            available: true,
            pushed: None,
            pulled: Some(pulled),
            checkpointed: None,
            message: None,
        })
    }
}

pub(crate) async fn store_sync_checkpoint() -> Result<StoreSyncStats, MailJniError> {
    #[cfg(not(feature = "turso-native-sync"))]
    {
        let _store = active_turso_store().await?;
        Ok(sync_unavailable_stats())
    }

    #[cfg(feature = "turso-native-sync")]
    {
        let store = active_turso_store().await?;
        let Some(sync) = &store.sync else {
            return Ok(sync_unavailable_stats());
        };
        let _store_guard = LOCAL_STORE_IO.lock().await;
        sync.checkpoint().await.map_err(map_turso_error)?;
        Ok(StoreSyncStats {
            available: true,
            pushed: None,
            pulled: None,
            checkpointed: Some(true),
            message: None,
        })
    }
}

fn sync_unavailable_stats() -> StoreSyncStats {
    StoreSyncStats {
        available: false,
        pushed: None,
        pulled: None,
        checkpointed: None,
        message: Some("sync is not configured for this store".to_string()),
    }
}
