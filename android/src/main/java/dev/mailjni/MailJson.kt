package dev.mailjni

internal object MailJson {
    fun runtimeConfig(config: RuntimeConfig): String = MailJsonWriteCodec.runtimeConfig(config)

    fun account(config: AccountConfig): String = MailJsonWriteCodec.account(config)

    fun jmapConfig(config: JmapConfig): String = MailJsonWriteCodec.jmapConfig(config)

    fun pop3Config(config: Pop3Config): String = MailJsonWriteCodec.pop3Config(config)

    fun fetchQuery(query: FetchQuery): String = MailJsonWriteCodec.fetchQuery(query)

    fun searchRequest(request: SearchRequest): String = MailJsonWriteCodec.searchRequest(request)

    fun sortRequest(request: SortRequest): String = MailJsonWriteCodec.sortRequest(request)

    fun threadRequest(request: ThreadRequest): String = MailJsonWriteCodec.threadRequest(request)

    fun bodyOptions(options: BodyOptions): String = MailJsonWriteCodec.bodyOptions(options)

    fun cryptoTrustRecordUpsert(record: CryptoTrustRecord): String = MailJsonWriteCodec.cryptoTrustRecordUpsert(record)

    fun cryptoTrustRecordListRequest(request: CryptoTrustRecordListRequest): String = MailJsonWriteCodec.cryptoTrustRecordListRequest(request)

    fun cryptoTrustPolicyUpsert(policy: CryptoTrustPolicy): String = MailJsonWriteCodec.cryptoTrustPolicyUpsert(policy)

    fun cryptoTrustAnchorImportRequest(request: CryptoTrustAnchorImportRequest): String = MailJsonWriteCodec.cryptoTrustAnchorImportRequest(request)

    fun attachmentChunkRequest(request: AttachmentChunkRequest): String = MailJsonWriteCodec.attachmentChunkRequest(request)

    fun idleRequest(request: IdleRequest): String = MailJsonWriteCodec.idleRequest(request)

    fun syncRequest(request: SyncRequest): String = MailJsonWriteCodec.syncRequest(request)

    fun localMessageUpsert(accountId: String, messages: List<LocalMessageRecord>): String = MailJsonWriteCodec.localMessageUpsert(accountId, messages)

    fun localSearchRequest(request: LocalSearchRequest): String = MailJsonWriteCodec.localSearchRequest(request)

    fun localMailboxState(state: LocalMailboxState): String = MailJsonWriteCodec.localMailboxState(state)

    fun offlineOperationRequest(request: OfflineOperationRequest): String = MailJsonWriteCodec.offlineOperationRequest(request)

    fun jmapMailboxQueryRequest(request: JmapMailboxQueryRequest): String = MailJsonWriteCodec.jmapMailboxQueryRequest(request)

    fun jmapMailboxCreateRequest(request: JmapMailboxCreateRequest): String = MailJsonWriteCodec.jmapMailboxCreateRequest(request)

    fun jmapEmailQueryRequest(request: JmapEmailQueryRequest): String = MailJsonWriteCodec.jmapEmailQueryRequest(request)

    fun jmapEmailImportRequest(request: JmapEmailImportRequest): String = MailJsonWriteCodec.jmapEmailImportRequest(request)

    fun jmapEmailSetMailboxesRequest(request: JmapEmailSetMailboxesRequest): String = MailJsonWriteCodec.jmapEmailSetMailboxesRequest(request)

    fun jmapEmailSetKeywordsRequest(request: JmapEmailSetKeywordsRequest): String = MailJsonWriteCodec.jmapEmailSetKeywordsRequest(request)

    fun uidSet(uidSet: String, mailbox: String = "INBOX"): String = MailJsonWriteCodec.uidSet(uidSet, mailbox)

    fun sendRequest(request: SendRequest): String = MailJsonWriteCodec.sendRequest(request)

    fun replyRequest(request: ReplyRequest): String = MailJsonWriteCodec.replyRequest(request)

    fun forwardRequest(request: ForwardRequest): String = MailJsonWriteCodec.forwardRequest(request)

    fun openSessionId(envelopeJson: String): Long = MailJsonReadCodec.openSessionId(envelopeJson)

    fun jmapOpenSession(envelopeJson: String): JmapOpenSessionResult = MailJsonReadCodec.jmapOpenSession(envelopeJson)

    fun jmapSessionInfo(envelopeJson: String): JmapSessionInfo = MailJsonReadCodec.jmapSessionInfo(envelopeJson)

    fun jmapMailboxes(envelopeJson: String): List<JmapMailbox> = MailJsonReadCodec.jmapMailboxes(envelopeJson)

    fun jmapMailbox(envelopeJson: String): JmapMailbox = MailJsonReadCodec.jmapMailbox(envelopeJson)

    fun jmapMailboxOrNull(envelopeJson: String): JmapMailbox? = MailJsonReadCodec.jmapMailboxOrNull(envelopeJson)

    fun jmapQueryResult(envelopeJson: String): JmapQueryResult = MailJsonReadCodec.jmapQueryResult(envelopeJson)

    fun jmapEmail(envelopeJson: String): JmapEmail = MailJsonReadCodec.jmapEmail(envelopeJson)

    fun jmapEmailOrNull(envelopeJson: String): JmapEmail? = MailJsonReadCodec.jmapEmailOrNull(envelopeJson)

    fun pop3Capabilities(envelopeJson: String): Pop3Capabilities = MailJsonReadCodec.pop3Capabilities(envelopeJson)

    fun pop3Status(envelopeJson: String): Pop3MailboxStatus = MailJsonReadCodec.pop3Status(envelopeJson)

    fun pop3Messages(envelopeJson: String): List<Pop3MessageInfo> = MailJsonReadCodec.pop3Messages(envelopeJson)

    fun pop3Message(envelopeJson: String): Pop3Message = MailJsonReadCodec.pop3Message(envelopeJson)

    fun pop3Raw(envelopeJson: String): ByteArray = MailJsonReadCodec.pop3Raw(envelopeJson)

    fun providerPreset(envelopeJson: String): ProviderPreset = MailJsonReadCodec.providerPreset(envelopeJson)

    fun providerDiscovery(envelopeJson: String): ProviderDiscovery = MailJsonReadCodec.providerDiscovery(envelopeJson)

    fun mailboxes(envelopeJson: String): List<Mailbox> = MailJsonReadCodec.mailboxes(envelopeJson)

    fun specialFolders(envelopeJson: String): SpecialFolders = MailJsonReadCodec.specialFolders(envelopeJson)

    fun capabilities(envelopeJson: String): ImapCapabilities = MailJsonReadCodec.capabilities(envelopeJson)

    fun namespace(envelopeJson: String): ImapNamespace = MailJsonReadCodec.namespace(envelopeJson)

    fun mailboxStatus(envelopeJson: String): MailboxStatus = MailJsonReadCodec.mailboxStatus(envelopeJson)

    fun mailboxStats(envelopeJson: String): MailboxStats = MailJsonReadCodec.mailboxStats(envelopeJson)

    fun syncResult(envelopeJson: String): SyncResult = MailJsonReadCodec.syncResult(envelopeJson)

    fun localMessages(envelopeJson: String): List<LocalMessageRecord> = MailJsonReadCodec.localMessages(envelopeJson)

    fun localMessage(envelopeJson: String): LocalMessageRecord = MailJsonReadCodec.localMessage(envelopeJson)

    fun localMailboxState(envelopeJson: String): LocalMailboxState = MailJsonReadCodec.localMailboxState(envelopeJson)

    fun offlineOperation(envelopeJson: String): OfflineOperation = MailJsonReadCodec.offlineOperation(envelopeJson)

    fun offlineOperations(envelopeJson: String): List<OfflineOperation> = MailJsonReadCodec.offlineOperations(envelopeJson)

    fun offlineReplayResult(envelopeJson: String): OfflineReplayResult = MailJsonReadCodec.offlineReplayResult(envelopeJson)

    fun storeSyncStats(envelopeJson: String): StoreSyncStats = MailJsonReadCodec.storeSyncStats(envelopeJson)

    fun cryptoTrustRecords(envelopeJson: String): List<CryptoTrustRecord> = MailJsonReadCodec.cryptoTrustRecords(envelopeJson)

    fun cryptoTrustPolicy(envelopeJson: String): CryptoTrustPolicy = MailJsonReadCodec.cryptoTrustPolicy(envelopeJson)

    fun mailboxQuota(envelopeJson: String): MailboxQuota = MailJsonReadCodec.mailboxQuota(envelopeJson)

    fun summaries(envelopeJson: String): List<MessageSummary> = MailJsonReadCodec.summaries(envelopeJson)

    fun uidList(envelopeJson: String): List<Long> = MailJsonReadCodec.uidList(envelopeJson)

    fun threads(envelopeJson: String): List<MessageThread> = MailJsonReadCodec.threads(envelopeJson)

    fun body(envelopeJson: String): MessageBody = MailJsonReadCodec.body(envelopeJson)

    fun attachmentData(envelopeJson: String): AttachmentData = MailJsonReadCodec.attachmentData(envelopeJson)

    fun attachmentChunk(envelopeJson: String): AttachmentChunk = MailJsonReadCodec.attachmentChunk(envelopeJson)

    fun mailboxChanges(envelopeJson: String): MailboxChanges = MailJsonReadCodec.mailboxChanges(envelopeJson)

    fun copyResult(envelopeJson: String): CopyResult = MailJsonReadCodec.copyResult(envelopeJson)

    fun sendResult(envelopeJson: String): SendResult = MailJsonReadCodec.sendResult(envelopeJson)

    fun sendAndSaveResult(envelopeJson: String): SendAndSaveResult = MailJsonReadCodec.sendAndSaveResult(envelopeJson)

    fun saveDraftResult(envelopeJson: String): SaveDraftResult = MailJsonReadCodec.saveDraftResult(envelopeJson)

    fun unit(envelopeJson: String) = MailJsonReadCodec.unit(envelopeJson)

    fun rawValue(envelopeJson: String): String = MailJsonReadCodec.rawValue(envelopeJson)

    fun rawArray(envelopeJson: String): String = MailJsonReadCodec.rawArray(envelopeJson)

}
