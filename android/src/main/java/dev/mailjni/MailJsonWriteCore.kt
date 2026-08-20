package dev.mailjni

internal object MailJsonWriteCore {
    fun runtimeConfig(config: RuntimeConfig): String =
        MailJsonRuntimeAccountCodec.runtimeConfig(config)

    fun account(config: AccountConfig): String =
        MailJsonRuntimeAccountCodec.account(config)

    fun jmapConfig(config: JmapConfig): String =
        MailJsonJmapCodec.jmapConfig(config)

    fun pop3Config(config: Pop3Config): String =
        MailJsonPop3Codec.config(config)

    fun fetchQuery(query: FetchQuery): String =
        MailJsonImapMessageCodec.fetchQuery(query)

    fun searchRequest(request: SearchRequest): String =
        MailJsonImapMessageCodec.searchRequest(request)

    fun sortRequest(request: SortRequest): String =
        MailJsonImapMessageCodec.sortRequest(request)

    fun threadRequest(request: ThreadRequest): String =
        MailJsonImapMessageCodec.threadRequest(request)

    fun bodyOptions(options: BodyOptions): String =
        MailJsonImapMessageCodec.bodyOptions(options)

    fun cryptoTrustRecordUpsert(record: CryptoTrustRecord): String =
        MailJsonSendCryptoCodec.cryptoTrustRecordUpsert(record)

    fun cryptoTrustRecordListRequest(request: CryptoTrustRecordListRequest): String =
        MailJsonSendCryptoCodec.cryptoTrustRecordListRequest(request)

    fun cryptoTrustPolicyUpsert(policy: CryptoTrustPolicy): String =
        MailJsonSendCryptoCodec.cryptoTrustPolicyUpsert(policy)

    fun cryptoTrustAnchorImportRequest(request: CryptoTrustAnchorImportRequest): String =
        MailJsonSendCryptoCodec.cryptoTrustAnchorImportRequest(request)

    fun attachmentChunkRequest(request: AttachmentChunkRequest): String =
        MailJsonImapMessageCodec.attachmentChunkRequest(request)

    fun idleRequest(request: IdleRequest): String =
        MailJsonImapMessageCodec.idleRequest(request)

    fun syncRequest(request: SyncRequest): String =
        MailJsonImapMessageCodec.syncRequest(request)

    fun localMessageUpsert(accountId: String, messages: List<LocalMessageRecord>): String =
        MailJsonStoreOfflineCodec.localMessageUpsert(accountId, messages)

    fun localSearchRequest(request: LocalSearchRequest): String =
        MailJsonStoreOfflineCodec.localSearchRequest(request)

    fun localMailboxState(state: LocalMailboxState): String =
        MailJsonStoreOfflineCodec.localMailboxState(state)

    fun offlineOperationRequest(request: OfflineOperationRequest): String =
        MailJsonStoreOfflineCodec.offlineOperationRequest(request)

    fun jmapMailboxQueryRequest(request: JmapMailboxQueryRequest): String =
        MailJsonJmapCodec.jmapMailboxQueryRequest(request)

    fun jmapMailboxCreateRequest(request: JmapMailboxCreateRequest): String =
        MailJsonJmapCodec.jmapMailboxCreateRequest(request)

    fun jmapEmailQueryRequest(request: JmapEmailQueryRequest): String =
        MailJsonJmapCodec.jmapEmailQueryRequest(request)

    fun jmapEmailImportRequest(request: JmapEmailImportRequest): String =
        MailJsonJmapCodec.jmapEmailImportRequest(request)

    fun jmapEmailSetMailboxesRequest(request: JmapEmailSetMailboxesRequest): String =
        MailJsonJmapCodec.jmapEmailSetMailboxesRequest(request)

    fun jmapEmailSetKeywordsRequest(request: JmapEmailSetKeywordsRequest): String =
        MailJsonJmapCodec.jmapEmailSetKeywordsRequest(request)

    fun uidSet(uidSet: String, mailbox: String = "INBOX"): String =
        MailJsonImapMessageCodec.uidSet(uidSet, mailbox)

    fun sendRequest(request: SendRequest): String =
        MailJsonSendCryptoCodec.sendRequest(request)

    fun replyRequest(request: ReplyRequest): String =
        MailJsonSendCryptoCodec.replyRequest(request)

    fun forwardRequest(request: ForwardRequest): String =
        MailJsonSendCryptoCodec.forwardRequest(request)
}
