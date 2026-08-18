# Security

[← Kotlin API guide](../API.md)

Review these requirements before persisting mail or credentials in an Android application.

## Security Notes

- The legacy `Json` local-store backend is plaintext. Prefer encrypted Turso for
  persisted mail content, and never place JSON store files on shared/external
  storage.
- Store local Turso `hexKey` and cloud encryption keys with Android Keystore or another app-controlled secure mechanism.
- Do not hard-code Turso auth tokens or encryption keys in source code.
- Credentials sync to Turso Cloud only when remote encryption is configured.
- `TursoCloudSync` is local-first and explicit; call `syncPush()` and `syncPull()` when your app wants to synchronize.
- The legacy JSON store is not encrypted by this library. Use Turso local encrypted storage for account credentials.
- Existing JSON local-store files are not auto-migrated into Turso.
