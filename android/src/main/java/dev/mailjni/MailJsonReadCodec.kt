package dev.mailjni

internal object MailJsonReadCodec {
    fun openSessionId(envelopeJson: String): Long = MailJsonReadCore.openSessionId(envelopeJson)

    fun jmapOpenSession(envelopeJson: String): JmapOpenSessionResult = MailJsonReadCore.jmapOpenSession(envelopeJson)

    fun jmapSessionInfo(envelopeJson: String): JmapSessionInfo = MailJsonReadCore.jmapSessionInfo(envelopeJson)

    fun jmapMailboxes(envelopeJson: String): List<JmapMailbox> = MailJsonReadCore.jmapMailboxes(envelopeJson)

    fun jmapMailbox(envelopeJson: String): JmapMailbox = MailJsonReadCore.jmapMailbox(envelopeJson)

    fun jmapMailboxOrNull(envelopeJson: String): JmapMailbox? = MailJsonReadCore.jmapMailboxOrNull(envelopeJson)

    fun jmapQueryResult(envelopeJson: String): JmapQueryResult = MailJsonReadCore.jmapQueryResult(envelopeJson)

    fun jmapEmail(envelopeJson: String): JmapEmail = MailJsonReadCore.jmapEmail(envelopeJson)

    fun jmapEmailOrNull(envelopeJson: String): JmapEmail? = MailJsonReadCore.jmapEmailOrNull(envelopeJson)

    fun pop3Capabilities(envelopeJson: String): Pop3Capabilities = MailJsonReadCore.pop3Capabilities(envelopeJson)

    fun pop3Status(envelopeJson: String): Pop3MailboxStatus = MailJsonReadCore.pop3Status(envelopeJson)

    fun pop3Messages(envelopeJson: String): List<Pop3MessageInfo> = MailJsonReadCore.pop3Messages(envelopeJson)

    fun pop3Message(envelopeJson: String): Pop3Message = MailJsonReadCore.pop3Message(envelopeJson)

    fun pop3Raw(envelopeJson: String): ByteArray = MailJsonReadCore.pop3Raw(envelopeJson)

    fun providerPreset(envelopeJson: String): ProviderPreset = MailJsonReadCore.providerPreset(envelopeJson)

    fun providerDiscovery(envelopeJson: String): ProviderDiscovery = MailJsonReadCore.providerDiscovery(envelopeJson)

    fun mailboxes(envelopeJson: String): List<Mailbox> = MailJsonReadCore.mailboxes(envelopeJson)

    fun specialFolders(envelopeJson: String): SpecialFolders = MailJsonReadCore.specialFolders(envelopeJson)

    fun capabilities(envelopeJson: String): ImapCapabilities = MailJsonReadCore.capabilities(envelopeJson)

    fun namespace(envelopeJson: String): ImapNamespace = MailJsonReadCore.namespace(envelopeJson)

    fun mailboxStatus(envelopeJson: String): MailboxStatus = MailJsonReadCore.mailboxStatus(envelopeJson)

    fun mailboxStats(envelopeJson: String): MailboxStats = MailJsonReadCore.mailboxStats(envelopeJson)

    fun syncResult(envelopeJson: String): SyncResult = MailJsonReadCore.syncResult(envelopeJson)

    fun localMessages(envelopeJson: String): List<LocalMessageRecord> = MailJsonReadCore.localMessages(envelopeJson)

    fun localMessage(envelopeJson: String): LocalMessageRecord = MailJsonReadCore.localMessage(envelopeJson)

    fun localMailboxState(envelopeJson: String): LocalMailboxState = MailJsonReadCore.localMailboxState(envelopeJson)

    fun offlineOperation(envelopeJson: String): OfflineOperation = MailJsonReadCore.offlineOperation(envelopeJson)

    fun offlineOperations(envelopeJson: String): List<OfflineOperation> = MailJsonReadCore.offlineOperations(envelopeJson)

    fun offlineReplayResult(envelopeJson: String): OfflineReplayResult = MailJsonReadCore.offlineReplayResult(envelopeJson)

    fun storeSyncStats(envelopeJson: String): StoreSyncStats = MailJsonReadCore.storeSyncStats(envelopeJson)

    fun cryptoTrustRecords(envelopeJson: String): List<CryptoTrustRecord> = MailJsonReadCore.cryptoTrustRecords(envelopeJson)

    fun cryptoTrustPolicy(envelopeJson: String): CryptoTrustPolicy = MailJsonReadCore.cryptoTrustPolicy(envelopeJson)

    fun mailboxQuota(envelopeJson: String): MailboxQuota = MailJsonReadCore.mailboxQuota(envelopeJson)

    fun summaries(envelopeJson: String): List<MessageSummary> = MailJsonReadCore.summaries(envelopeJson)

    fun uidList(envelopeJson: String): List<Long> = MailJsonReadCore.uidList(envelopeJson)

    fun threads(envelopeJson: String): List<MessageThread> = MailJsonReadCore.threads(envelopeJson)

    fun body(envelopeJson: String): MessageBody = MailJsonReadCore.body(envelopeJson)

    fun attachmentData(envelopeJson: String): AttachmentData = MailJsonReadCore.attachmentData(envelopeJson)

    fun attachmentChunk(envelopeJson: String): AttachmentChunk = MailJsonReadCore.attachmentChunk(envelopeJson)

    fun mailboxChanges(envelopeJson: String): MailboxChanges = MailJsonReadCore.mailboxChanges(envelopeJson)

    fun copyResult(envelopeJson: String): CopyResult = MailJsonReadCore.copyResult(envelopeJson)

    fun sendResult(envelopeJson: String): SendResult = MailJsonReadCore.sendResult(envelopeJson)

    fun sendAndSaveResult(envelopeJson: String): SendAndSaveResult = MailJsonReadCore.sendAndSaveResult(envelopeJson)

    fun saveDraftResult(envelopeJson: String): SaveDraftResult = MailJsonReadCore.saveDraftResult(envelopeJson)

    fun unit(envelopeJson: String) = MailJsonReadCore.unit(envelopeJson)

    fun rawValue(envelopeJson: String): String = MailJsonReadCore.rawValue(envelopeJson)

    fun rawArray(envelopeJson: String): String = MailJsonReadCore.rawArray(envelopeJson)

}
