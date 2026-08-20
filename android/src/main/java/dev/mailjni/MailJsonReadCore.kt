package dev.mailjni

internal object MailJsonReadCore {
    fun openSessionId(envelopeJson: String): Long =
        envelopeValue(envelopeJson).getLong("sessionId")

    fun jmapOpenSession(envelopeJson: String): JmapOpenSessionResult =
        MailJsonJmapCodec.jmapOpenSession(envelopeJson)

    fun jmapSessionInfo(envelopeJson: String): JmapSessionInfo =
        MailJsonJmapCodec.jmapSessionInfo(envelopeJson)

    fun jmapMailboxes(envelopeJson: String): List<JmapMailbox> =
        MailJsonJmapCodec.jmapMailboxes(envelopeJson)

    fun jmapMailbox(envelopeJson: String): JmapMailbox =
        MailJsonJmapCodec.jmapMailbox(envelopeJson)

    fun jmapMailboxOrNull(envelopeJson: String): JmapMailbox? =
        MailJsonJmapCodec.jmapMailboxOrNull(envelopeJson)

    fun jmapQueryResult(envelopeJson: String): JmapQueryResult =
        MailJsonJmapCodec.jmapQueryResult(envelopeJson)

    fun jmapEmail(envelopeJson: String): JmapEmail =
        MailJsonJmapCodec.jmapEmail(envelopeJson)

    fun jmapEmailOrNull(envelopeJson: String): JmapEmail? =
        MailJsonJmapCodec.jmapEmailOrNull(envelopeJson)

    fun pop3Capabilities(envelopeJson: String): Pop3Capabilities =
        MailJsonPop3Codec.capabilities(envelopeJson)

    fun pop3Status(envelopeJson: String): Pop3MailboxStatus =
        MailJsonPop3Codec.status(envelopeJson)

    fun pop3Messages(envelopeJson: String): List<Pop3MessageInfo> =
        MailJsonPop3Codec.messages(envelopeJson)

    fun pop3Message(envelopeJson: String): Pop3Message =
        MailJsonPop3Codec.message(envelopeJson)

    fun pop3Raw(envelopeJson: String): ByteArray =
        MailJsonPop3Codec.raw(envelopeJson)

    fun providerPreset(envelopeJson: String): ProviderPreset =
        MailJsonRuntimeAccountCodec.providerPreset(envelopeJson)

    fun providerDiscovery(envelopeJson: String): ProviderDiscovery =
        MailJsonRuntimeAccountCodec.providerDiscovery(envelopeJson)

    fun mailboxes(envelopeJson: String): List<Mailbox> =
        MailJsonImapMessageCodec.mailboxes(envelopeJson)

    fun specialFolders(envelopeJson: String): SpecialFolders =
        MailJsonImapMessageCodec.specialFolders(envelopeJson)

    fun capabilities(envelopeJson: String): ImapCapabilities =
        MailJsonImapMessageCodec.capabilities(envelopeJson)

    fun namespace(envelopeJson: String): ImapNamespace =
        MailJsonImapMessageCodec.namespace(envelopeJson)

    fun mailboxStatus(envelopeJson: String): MailboxStatus =
        MailJsonImapMessageCodec.mailboxStatus(envelopeJson)

    fun mailboxStats(envelopeJson: String): MailboxStats =
        MailJsonImapMessageCodec.mailboxStats(envelopeJson)

    fun syncResult(envelopeJson: String): SyncResult =
        MailJsonImapMessageCodec.syncResult(envelopeJson)

    fun localMessages(envelopeJson: String): List<LocalMessageRecord> =
        MailJsonStoreOfflineCodec.localMessages(envelopeJson)

    fun localMessage(envelopeJson: String): LocalMessageRecord =
        MailJsonStoreOfflineCodec.localMessage(envelopeJson)

    fun localMailboxState(envelopeJson: String): LocalMailboxState =
        MailJsonStoreOfflineCodec.localMailboxState(envelopeJson)

    fun offlineOperation(envelopeJson: String): OfflineOperation =
        MailJsonStoreOfflineCodec.offlineOperation(envelopeJson)

    fun offlineOperations(envelopeJson: String): List<OfflineOperation> =
        MailJsonStoreOfflineCodec.offlineOperations(envelopeJson)

    fun offlineReplayResult(envelopeJson: String): OfflineReplayResult =
        MailJsonStoreOfflineCodec.offlineReplayResult(envelopeJson)

    fun storeSyncStats(envelopeJson: String): StoreSyncStats =
        MailJsonStoreOfflineCodec.storeSyncStats(envelopeJson)

    fun cryptoTrustRecords(envelopeJson: String): List<CryptoTrustRecord> =
        MailJsonSendCryptoCodec.cryptoTrustRecords(envelopeJson)

    fun cryptoTrustPolicy(envelopeJson: String): CryptoTrustPolicy =
        MailJsonSendCryptoCodec.cryptoTrustPolicy(envelopeJson)

    fun mailboxQuota(envelopeJson: String): MailboxQuota =
        MailJsonImapMessageCodec.mailboxQuota(envelopeJson)

    fun summaries(envelopeJson: String): List<MessageSummary> =
        MailJsonImapMessageCodec.summaries(envelopeJson)

    fun uidList(envelopeJson: String): List<Long> =
        MailJsonImapMessageCodec.uidList(envelopeJson)

    fun threads(envelopeJson: String): List<MessageThread> =
        MailJsonImapMessageCodec.threads(envelopeJson)

    fun body(envelopeJson: String): MessageBody =
        MailJsonImapMessageCodec.body(envelopeJson)

    fun attachmentData(envelopeJson: String): AttachmentData =
        MailJsonImapMessageCodec.attachmentData(envelopeJson)

    fun attachmentChunk(envelopeJson: String): AttachmentChunk =
        MailJsonImapMessageCodec.attachmentChunk(envelopeJson)

    fun mailboxChanges(envelopeJson: String): MailboxChanges =
        MailJsonImapMessageCodec.mailboxChanges(envelopeJson)

    fun copyResult(envelopeJson: String): CopyResult =
        MailJsonImapMessageCodec.copyResult(envelopeJson)

    fun sendResult(envelopeJson: String): SendResult =
        MailJsonSendCryptoCodec.sendResult(envelopeJson)

    fun sendAndSaveResult(envelopeJson: String): SendAndSaveResult =
        MailJsonSendCryptoCodec.sendAndSaveResult(envelopeJson)

    fun saveDraftResult(envelopeJson: String): SaveDraftResult =
        MailJsonSendCryptoCodec.saveDraftResult(envelopeJson)

    fun unit(envelopeJson: String) {
        envelopeValue(envelopeJson)
    }

    fun rawValue(envelopeJson: String): String =
        envelopeValue(envelopeJson).toString()

    fun rawArray(envelopeJson: String): String =
        envelopeValueArray(envelopeJson).toString()
}
