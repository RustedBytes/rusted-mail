package dev.mailjni

import android.util.Base64

object MailStoreClient {
    suspend fun upsertAccount(requestJson: String) {
        nativeCall(
            start = { continuation -> MailNative.storeUpsertAccount(requestJson, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun listAccountsJson(): String =
        nativeCall(
            start = { continuation -> MailNative.storeListAccounts(continuation) },
            parse = MailJson::rawArray
        )

    suspend fun getAccountJson(accountId: String): String =
        nativeCall(
            start = { continuation -> MailNative.storeGetAccount(accountId, continuation) },
            parse = MailJson::rawValue
        )

    suspend fun deleteAccount(accountId: String) {
        nativeCall(
            start = { continuation -> MailNative.storeDeleteAccount(accountId, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun credentialJson(accountId: String): String =
        nativeCall(
            start = { continuation -> MailNative.storeGetCredential(accountId, continuation) },
            parse = MailJson::rawValue
        )

    suspend fun updateCredential(accountId: String, credentialJson: String) {
        nativeCall(
            start = { continuation ->
                MailNative.storeUpdateCredential(accountId, credentialJson, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun localUpsertMessages(accountId: String, messages: List<LocalMessageRecord>) {
        nativeCall(
            start = { continuation ->
                MailNative.localUpsertMessages(MailJson.localMessageUpsert(accountId, messages), continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun localSearchMessages(request: LocalSearchRequest): List<LocalMessageRecord> =
        nativeCall(
            start = { continuation ->
                MailNative.localSearchMessages(MailJson.localSearchRequest(request), continuation)
            },
            parse = MailJson::localMessages
        )

    suspend fun localGetMessage(accountId: String, mailbox: String, uid: Long): LocalMessageRecord =
        nativeCall(
            start = { continuation ->
                MailNative.localGetMessage(accountId, mailbox, uid, continuation)
            },
            parse = MailJson::localMessage
        )

    suspend fun localDeleteMessage(accountId: String, mailbox: String, uid: Long) {
        nativeCall(
            start = { continuation ->
                MailNative.localDeleteMessage(accountId, mailbox, uid, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun localSaveMailboxState(state: LocalMailboxState) {
        nativeCall(
            start = { continuation ->
                MailNative.localSaveMailboxState(MailJson.localMailboxState(state), continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun localGetMailboxState(accountId: String, mailbox: String = "INBOX"): LocalMailboxState =
        nativeCall(
            start = { continuation ->
                MailNative.localGetMailboxState(accountId, mailbox, continuation)
            },
            parse = MailJson::localMailboxState
        )

    suspend fun enqueueOfflineOperation(request: OfflineOperationRequest): OfflineOperation =
        nativeCall(
            start = { continuation ->
                MailNative.offlineEnqueueOperation(MailJson.offlineOperationRequest(request), continuation)
            },
            parse = MailJson::offlineOperation
        )

    suspend fun enqueueOfflineSend(
        accountId: String,
        request: SendRequest,
        baseUidValidity: Long? = null,
        baseModSeq: Long? = null
    ): OfflineOperation = enqueueOfflineOperation(
        OfflineOperationRequest(
            accountId = accountId,
            kind = OfflineOperationKind.SEND,
            payloadJson = MailJson.sendRequest(request),
            baseUidValidity = baseUidValidity,
            baseModSeq = baseModSeq
        )
    )

    suspend fun enqueueOfflineDraft(
        accountId: String,
        request: SendRequest,
        baseUidValidity: Long? = null,
        baseModSeq: Long? = null
    ): OfflineOperation = enqueueOfflineOperation(
        OfflineOperationRequest(
            accountId = accountId,
            kind = OfflineOperationKind.SAVE_DRAFT,
            payloadJson = MailJson.sendRequest(request),
            baseUidValidity = baseUidValidity,
            baseModSeq = baseModSeq
        )
    )

    suspend fun offlineOperations(
        accountId: String,
        status: OfflineOperationStatus? = null
    ): List<OfflineOperation> =
        nativeCall(
            start = { continuation ->
                MailNative.offlineListOperations(accountId, status?.name.orEmpty(), continuation)
            },
            parse = MailJson::offlineOperations
        )

    suspend fun upsertCryptoTrustRecord(record: CryptoTrustRecord) {
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustUpsert(MailJson.cryptoTrustRecordUpsert(record), continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun listCryptoTrustRecords(
        request: CryptoTrustRecordListRequest
    ): List<CryptoTrustRecord> =
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustList(MailJson.cryptoTrustRecordListRequest(request), continuation)
            },
            parse = MailJson::cryptoTrustRecords
        )

    suspend fun deleteCryptoTrustRecord(accountId: String, recordId: String) {
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustDelete(accountId, recordId, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun upsertCryptoTrustPolicy(policy: CryptoTrustPolicy) {
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustPolicyUpsert(MailJson.cryptoTrustPolicyUpsert(policy), continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun getCryptoTrustPolicy(accountId: String): CryptoTrustPolicy =
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustPolicyGet(accountId, continuation)
            },
            parse = MailJson::cryptoTrustPolicy
        )

    suspend fun importCryptoTrustAnchors(request: CryptoTrustAnchorImportRequest): List<CryptoTrustRecord> =
        nativeCall(
            start = { continuation ->
                MailNative.cryptoTrustAnchorsImport(MailJson.cryptoTrustAnchorImportRequest(request), continuation)
            },
            parse = MailJson::cryptoTrustRecords
        )

    suspend fun importAndroidOsTrustAnchors(request: AndroidOsCaImportRequest): AndroidOsCaImportResult =
        importAndroidOsTrustAnchors(
            request = request,
            certificateStore = AndroidPlatformCertificateStore(),
            base64Encoder = { bytes -> Base64.encodeToString(bytes, Base64.NO_WRAP) },
            importer = ::importCryptoTrustAnchors
        )

    internal suspend fun importAndroidOsTrustAnchors(
        request: AndroidOsCaImportRequest,
        certificateStore: AndroidCertificateStore,
        base64Encoder: (ByteArray) -> String,
        importer: suspend (CryptoTrustAnchorImportRequest) -> List<CryptoTrustRecord>
    ): AndroidOsCaImportResult {
        val prepared = prepareAndroidOsCaImport(request, certificateStore, base64Encoder)
        val importRequest = prepared.importRequest
            ?: return prepared.toResult(records = emptyList())
        val records = importer(importRequest)
        return prepared.toResult(records)
    }

    suspend fun syncPush(): StoreSyncStats =
        nativeCall(
            start = { continuation -> MailNative.storeSyncPush(continuation) },
            parse = MailJson::storeSyncStats
        )

    suspend fun syncPull(): StoreSyncStats =
        nativeCall(
            start = { continuation -> MailNative.storeSyncPull(continuation) },
            parse = MailJson::storeSyncStats
        )

    suspend fun syncCheckpoint(): StoreSyncStats =
        nativeCall(
            start = { continuation -> MailNative.storeSyncCheckpoint(continuation) },
            parse = MailJson::storeSyncStats
        )
}
