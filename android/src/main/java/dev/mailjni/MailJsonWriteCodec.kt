package dev.mailjni

internal object MailJsonWriteCodec {
    fun runtimeConfig(config: RuntimeConfig): String = MailJsonWriteCore.runtimeConfig(config)

    fun account(config: AccountConfig): String = MailJsonWriteCore.account(config)

    fun jmapConfig(config: JmapConfig): String = MailJsonWriteCore.jmapConfig(config)

    fun pop3Config(config: Pop3Config): String = MailJsonWriteCore.pop3Config(config)

    fun fetchQuery(query: FetchQuery): String = MailJsonWriteCore.fetchQuery(query)

    fun searchRequest(request: SearchRequest): String = MailJsonWriteCore.searchRequest(request)

    fun sortRequest(request: SortRequest): String = MailJsonWriteCore.sortRequest(request)

    fun threadRequest(request: ThreadRequest): String = MailJsonWriteCore.threadRequest(request)

    fun bodyOptions(options: BodyOptions): String = MailJsonWriteCore.bodyOptions(options)

    fun cryptoTrustRecordUpsert(record: CryptoTrustRecord): String = MailJsonWriteCore.cryptoTrustRecordUpsert(record)

    fun cryptoTrustRecordListRequest(request: CryptoTrustRecordListRequest): String = MailJsonWriteCore.cryptoTrustRecordListRequest(request)

    fun cryptoTrustPolicyUpsert(policy: CryptoTrustPolicy): String = MailJsonWriteCore.cryptoTrustPolicyUpsert(policy)

    fun cryptoTrustAnchorImportRequest(request: CryptoTrustAnchorImportRequest): String = MailJsonWriteCore.cryptoTrustAnchorImportRequest(request)

    fun attachmentChunkRequest(request: AttachmentChunkRequest): String = MailJsonWriteCore.attachmentChunkRequest(request)

    fun idleRequest(request: IdleRequest): String = MailJsonWriteCore.idleRequest(request)

    fun syncRequest(request: SyncRequest): String = MailJsonWriteCore.syncRequest(request)

    fun localMessageUpsert(accountId: String, messages: List<LocalMessageRecord>): String = MailJsonWriteCore.localMessageUpsert(accountId, messages)

    fun localSearchRequest(request: LocalSearchRequest): String = MailJsonWriteCore.localSearchRequest(request)

    fun localMailboxState(state: LocalMailboxState): String = MailJsonWriteCore.localMailboxState(state)

    fun offlineOperationRequest(request: OfflineOperationRequest): String = MailJsonWriteCore.offlineOperationRequest(request)

    fun jmapMailboxQueryRequest(request: JmapMailboxQueryRequest): String = MailJsonWriteCore.jmapMailboxQueryRequest(request)

    fun jmapMailboxCreateRequest(request: JmapMailboxCreateRequest): String = MailJsonWriteCore.jmapMailboxCreateRequest(request)

    fun jmapEmailQueryRequest(request: JmapEmailQueryRequest): String = MailJsonWriteCore.jmapEmailQueryRequest(request)

    fun jmapEmailImportRequest(request: JmapEmailImportRequest): String = MailJsonWriteCore.jmapEmailImportRequest(request)

    fun jmapEmailSetMailboxesRequest(request: JmapEmailSetMailboxesRequest): String = MailJsonWriteCore.jmapEmailSetMailboxesRequest(request)

    fun jmapEmailSetKeywordsRequest(request: JmapEmailSetKeywordsRequest): String = MailJsonWriteCore.jmapEmailSetKeywordsRequest(request)

    fun uidSet(uidSet: String, mailbox: String = "INBOX"): String = MailJsonWriteCore.uidSet(uidSet, mailbox)

    fun sendRequest(request: SendRequest): String = MailJsonWriteCore.sendRequest(request)

    fun replyRequest(request: ReplyRequest): String = MailJsonWriteCore.replyRequest(request)

    fun forwardRequest(request: ForwardRequest): String = MailJsonWriteCore.forwardRequest(request)

}
