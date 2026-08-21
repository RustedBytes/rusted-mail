//! Secure JSON snapshot file handling.

use super::{
    MailJniError, NEXT_TEMP_FILE_ID, OpenOptions, Ordering, Path, PathBuf, StoreSnapshot,
    SystemTime, UNIX_EPOCH, Write, warn,
};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub(super) fn ensure_store_file(path: &Path) -> Result<(), MailJniError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| MailJniError::Internal(format!("failed to create local store: {e}")))?;
    }
    reject_symlink(path, "local store")?;
    if path.exists() {
        ensure_private_file_permissions(path)?;
    } else {
        write_snapshot_at(path, &StoreSnapshot::default())?;
    }
    Ok(())
}

pub(super) fn read_snapshot_at(path: &Path) -> Result<StoreSnapshot, MailJniError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| MailJniError::Internal(format!("failed to read local store: {e}")))?;
    if content.trim().is_empty() {
        return Ok(StoreSnapshot::default());
    }
    serde_json::from_str(&content)
        .map_err(|e| MailJniError::Internal(format!("failed to parse local store: {e}")))
}

pub(super) fn write_snapshot_at(path: &Path, snapshot: &StoreSnapshot) -> Result<(), MailJniError> {
    let mut snapshot = StoreSnapshot {
        version: 1,
        messages: snapshot.messages.clone(),
        mailbox_states: snapshot.mailbox_states.clone(),
        operations: snapshot.operations.clone(),
        crypto_trust_records: snapshot.crypto_trust_records.clone(),
        crypto_trust_policies: snapshot.crypto_trust_policies.clone(),
    };
    snapshot.messages.sort_by(|left, right| {
        left.account_id
            .cmp(&right.account_id)
            .then_with(|| left.mailbox.cmp(&right.mailbox))
            .then_with(|| left.uid.cmp(&right.uid))
    });
    snapshot.mailbox_states.sort_by(|left, right| {
        left.account_id
            .cmp(&right.account_id)
            .then_with(|| left.mailbox.cmp(&right.mailbox))
    });
    snapshot.operations.sort_by_key(|operation| operation.id);
    snapshot.crypto_trust_records.sort_by(|left, right| {
        left.account_id
            .cmp(&right.account_id)
            .then_with(|| left.scope_value.cmp(&right.scope_value))
            .then_with(|| left.id.cmp(&right.id))
    });
    snapshot
        .crypto_trust_policies
        .sort_by(|left, right| left.account_id.cmp(&right.account_id));

    let content = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| MailJniError::Internal(format!("failed to serialize local store: {e}")))?;
    let (tmp, mut file) = create_store_temp_file(path)?;
    {
        ensure_private_file_permissions(&tmp)?;
        file.write_all(&content)
            .map_err(|e| MailJniError::Internal(format!("failed to write local store: {e}")))?;
        file.sync_all()
            .map_err(|e| MailJniError::Internal(format!("failed to sync local store: {e}")))?;
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        if let Err(cleanup_error) = std::fs::remove_file(&tmp) {
            warn!(
                path = %tmp.display(),
                error = %cleanup_error,
                "failed to remove temporary local store after rename failure"
            );
        }
        return Err(MailJniError::Internal(format!(
            "failed to replace local store: {error}"
        )));
    }
    ensure_private_file_permissions(path)?;
    Ok(())
}

pub(super) fn create_store_temp_file(
    path: &Path,
) -> Result<(PathBuf, std::fs::File), MailJniError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("mail-store");
    let mut last_error = None;
    for _ in 0..16 {
        let temp_id = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{file_name}.tmp.{}.{}.{}",
            std::process::id(),
            now_ms(),
            temp_id
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW);
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
            }
            Err(error) => {
                return Err(MailJniError::Internal(format!(
                    "failed to create temporary local store: {error}"
                )));
            }
        }
    }
    Err(MailJniError::Internal(format!(
        "failed to create unique temporary local store: {}",
        last_error.map_or_else(|| "name collision".to_string(), |error| error.to_string())
    )))
}

pub(super) fn reject_symlink(path: &Path, name: &str) -> Result<(), MailJniError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(MailJniError::InvalidRequest(
            format!("{name} path must not be a symbolic link"),
        )),
        Ok(_) | Err(_) => Ok(()),
    }
}

pub(super) fn ensure_private_file_permissions(path: &Path) -> Result<(), MailJniError> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| MailJniError::Internal(format!("failed to inspect local store: {e}")))?;
    if !metadata.is_file() {
        return Err(MailJniError::InvalidRequest(
            "local store path must be a regular file".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = metadata.permissions();
        let mode = permissions.mode();
        if mode & 0o077 != 0 || mode & 0o600 != 0o600 {
            permissions.set_mode((mode | 0o600) & !0o077);
            std::fs::set_permissions(path, permissions).map_err(|e| {
                MailJniError::Internal(format!("failed to secure local store permissions: {e}"))
            })?;
        }
    }
    Ok(())
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
