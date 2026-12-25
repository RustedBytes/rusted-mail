# Security

[← Kotlin API guide](../API.md)

Review these requirements before connecting to servers, persisting mail, or
handling credentials in an Android application.

## Storage and secrets

- The legacy `Json` backend stores cached messages, state, offline payloads, and
  trust metadata as plaintext. Keep it under app-private storage or prefer
  `TursoEncrypted`; never place either store on shared/external storage.
- Store the local Turso `hexKey`, remote encryption keys, mail credentials, and
  management tokens with Android Keystore or another app-controlled secure
  mechanism. Do not hard-code them or log them.
- Cloud store modes require remote encryption before account credentials can be
  synchronized. `TursoCloudSync` is local-first and explicit: the app decides
  when to call `syncPush()` and `syncPull()` and how to resolve failures.
- Existing JSON files are not automatically migrated to Turso. Plan an explicit
  read, validated write, and deletion workflow if migrating sensitive data.

## Network boundaries

- Mail, JMAP, discovery, and HTTP clients reject restricted private/local
  targets by default. Prefer exact entries in `privateNetworkAllowlist` for
  intentional enterprise endpoints; avoid the global private-target opt-in.
- Keep certificate verification enabled. `allowInvalidCertificatesForTesting`
  is for controlled tests only and must not be enabled in production builds.
- Attachment file paths should be disabled when unnecessary. If enabled for an
  untrusted calling surface, constrain them with `sending.attachmentRoot` under
  app-private storage.
- Bound request, response, message, attachment, and chunk sizes for the app's
  threat model. Native defaults are safeguards, not substitutes for UI/IPC
  input validation.

## Cryptography

- Message-level OpenPGP and S/MIME are preview features. Review the pinned
  dependency advisories and use `CryptoVerificationOptions.secure(...)` where a
  valid, trusted signature is required.
- Private signing/decryption material is request-scoped and is not persisted by
  the native library. Keep it out of logs, caches, saved state, and long-lived
  Kotlin objects.
- Persist only public trust material. Treat TOFU, Autocrypt, WKD, and imported
  CA candidates as untrusted until application policy explicitly accepts them.
- `signatureStatus = VALID` alone does not mean that the displayed message is
  authentic. Check `trustStatus` or `policyStatus`: a signature may cover only
  one attached part, or belong to someone other than the displayed sender.
- Revocation checking understands only plain-text status responses. It does not
  parse real OCSP responses or CRLs, so do not rely on it for public CAs; with
  `HARD_FAIL` such responses fail the policy.
- S/MIME `enveloped-data` (AES-CBC) is decrypted for compatibility but has no
  integrity protection, and `errors` says so. Do not load remote content from
  such messages, because modified ciphertext can leak the decrypted text.
