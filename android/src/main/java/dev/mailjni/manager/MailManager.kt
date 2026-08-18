package dev.mailjni.manager

import dev.mailjni.JmapClient
import dev.mailjni.CryptoDecryptionOptions
import dev.mailjni.CryptoTrustRecord
import dev.mailjni.CryptoTrustRecordListRequest
import dev.mailjni.CryptoVerificationOptions
import dev.mailjni.MailClient
import dev.mailjni.MailError
import dev.mailjni.MailStoreClient
import dev.mailjni.OfflineOperation
import dev.mailjni.OfflineOperationRequest
import dev.mailjni.OfflineOperationStatus
import dev.mailjni.OfflineReplayResult
import dev.mailjni.ProviderDiscovery
import dev.mailjni.ProviderPreset
import dev.mailjni.RuntimeConfig
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class MailManager @JvmOverloads constructor(
    private val accountRepository: MailAccountRepository,
    private val stateStore: MailStateStore,
    private val credentialProvider: MailCredentialProvider,
    private val runtimeConfig: RuntimeConfig = RuntimeConfig(),
    private val exposeNativeClients: Boolean = false
) {
    private val accounts = ConcurrentHashMap<String, DefaultManagedMailAccount>()
    private val initMutex = Mutex()
    @Volatile private var initialized = false

    suspend fun initialize() {
        ensureInitialized()
    }

    fun observeAccounts(): Flow<List<MailAccountProfile>> =
        accountRepository.observeAccounts()

    suspend fun upsertAccount(profile: MailAccountProfile) {
        accountRepository.upsertAccount(profile)
        accounts[profile.id]?.resetSession()
    }

    suspend fun removeAccount(accountId: String) {
        accounts.remove(accountId)?.close()
        accountRepository.deleteAccount(accountId)
    }

    fun account(accountId: String): ManagedMailAccount =
        accounts.getOrPut(accountId) {
            DefaultManagedMailAccount(
                accountId = accountId,
                accountRepository = accountRepository,
                stateStore = stateStore,
                credentialProvider = credentialProvider,
                runtimeConfig = runtimeConfig,
                exposeNativeClients = exposeNativeClients,
                initializer = ::ensureInitialized
            )
        }

    suspend fun presetFor(emailOrDomain: String): ProviderPreset =
        MailClient.providerPreset(emailOrDomain)

    suspend fun discoverProvider(emailOrDomain: String): ProviderDiscovery =
        MailClient.autodiscoverProvider(emailOrDomain)

    suspend fun closeAll() {
        val openAccounts = accounts.values.toList()
        accounts.clear()
        openAccounts.forEach { it.close() }
    }

    internal suspend fun ensureInitialized() {
        if (initialized) {
            return
        }

        initMutex.withLock {
            if (!initialized) {
                MailClient.init(runtimeConfig)
                initialized = true
            }
        }
    }
}

private class DefaultManagedMailAccount(
    override val accountId: String,
    private val accountRepository: MailAccountRepository,
    private val stateStore: MailStateStore,
    private val credentialProvider: MailCredentialProvider,
    private val runtimeConfig: RuntimeConfig,
    private val exposeNativeClients: Boolean,
    private val initializer: suspend () -> Unit
) : ManagedMailAccount {
    private val connectionMutex = Mutex()
    private val state = MutableStateFlow<AccountConnectionState>(AccountConnectionState.Disconnected)
    private var adapter: MailProtocolAdapter? = null

    override fun observeState(): Flow<AccountConnectionState> = state

    override fun observeMailboxes(): Flow<List<UnifiedMailbox>> =
        stateStore.observeMailboxes(accountId)

    override fun observeMessages(mailboxId: String): Flow<List<UnifiedMessageSummary>> =
        stateStore.observeMessages(accountId, mailboxId)

    override suspend fun connect(): AccountConnectionState =
        connectionMutex.withLock {
            val existing = adapter
            if (existing != null) {
                val connected = AccountConnectionState.Connected(accountId, existing.protocol)
                state.value = connected
                return@withLock connected
            }

            state.value = AccountConnectionState.Connecting

            try {
                initializer()
                val profile = accountRepository.getAccount(accountId)
                    ?: throw MailManagerException.notFound("Account $accountId was not found")
                val newAdapter = createAdapter(profile)
                newAdapter.connect()
                adapter = newAdapter

                AccountConnectionState.Connected(accountId, newAdapter.protocol).also {
                    state.value = it
                }
            } catch (error: CancellationException) {
                state.value = AccountConnectionState.Disconnected
                throw error
            } catch (error: Throwable) {
                val managerError = MailManagerException.from(error)
                AccountConnectionState.Failed(accountId, managerError).also {
                    state.value = it
                }
            }
        }

    override suspend fun checkConnection(): AccountConnectionState {
        val connected = connect()
        if (connected !is AccountConnectionState.Connected) {
            return connected
        }
        return try {
            adapter?.checkSmtp()
            connected
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            AccountConnectionState.Failed(accountId, MailManagerException.from(error)).also {
                state.value = it
            }
        }
    }

    override suspend fun refreshMailboxes(): List<UnifiedMailbox> = managerOperation {
        val mailboxes = connectedAdapter().refreshMailboxes()
        stateStore.upsertMailboxes(accountId, mailboxes)
        mailboxes
    }

    override suspend fun syncMailbox(mailboxId: String, mode: SyncMode) {
        managerOperation {
            val previousState = stateStore.getSyncState(accountId, mailboxId)
            val effectiveMode = if (previousState == null) SyncMode.Full else mode
            val sync = connectedAdapter().syncMailbox(mailboxId, effectiveMode, previousState)
            if (sync.messages.isNotEmpty() || effectiveMode == SyncMode.Full) {
                stateStore.upsertMessages(accountId, mailboxId, sync.messages)
            }
            if (sync.vanishedIds.isNotEmpty()) {
                stateStore.removeMessages(accountId, mailboxId, sync.vanishedIds)
            }
            if (sync.state != null) {
                stateStore.saveSyncState(accountId, mailboxId, sync.state)
            }
        }
    }

    override suspend fun search(request: UnifiedSearchRequest): List<UnifiedMessageSummary> =
        managerOperation {
            val messages = connectedAdapter().search(request)
            messages.groupBy { it.id.mailboxId }.forEach { (mailboxId, mailboxMessages) ->
                if (mailboxId.isNotBlank() && mailboxMessages.isNotEmpty()) {
                    stateStore.upsertMessages(accountId, mailboxId, mailboxMessages)
                }
            }
            messages
        }

    override suspend fun getMessage(
        messageId: UnifiedMessageId,
        cryptoVerification: CryptoVerificationOptions?,
        cryptoDecryption: CryptoDecryptionOptions?
    ): UnifiedMessageBody =
        managerOperation {
            messageId.requireAccount(accountId)
            connectedAdapter().getMessage(messageId, cryptoVerification, cryptoDecryption)
        }

    override fun streamAttachmentChunks(
        messageId: UnifiedMessageId,
        attachment: UnifiedAttachment
    ): Flow<UnifiedAttachmentChunk> = flow {
        managerOperation {
            messageId.requireAccount(accountId)
            emitAll(connectedAdapter().streamAttachmentChunks(messageId, attachment))
        }
    }

    override suspend fun markRead(messageIds: List<UnifiedMessageId>, read: Boolean) {
        managerOperation {
            messageIds.requireAccount(accountId)
            connectedAdapter().markRead(messageIds, read)
        }
    }

    override suspend fun flag(messageIds: List<UnifiedMessageId>, flag: UnifiedFlag, enabled: Boolean) {
        managerOperation {
            messageIds.requireAccount(accountId)
            connectedAdapter().flag(messageIds, flag, enabled)
        }
    }

    override suspend fun move(messageIds: List<UnifiedMessageId>, targetMailboxId: String) {
        managerOperation {
            messageIds.requireAccount(accountId)
            connectedAdapter().move(messageIds, targetMailboxId)
        }
    }

    override suspend fun delete(messageIds: List<UnifiedMessageId>, expunge: Boolean) {
        managerOperation {
            messageIds.requireAccount(accountId)
            connectedAdapter().delete(messageIds, expunge)
        }
    }

    override suspend fun send(request: UnifiedSendRequest): UnifiedSendResult =
        managerOperation {
            connectedAdapter().send(request)
        }

    override suspend fun saveDraft(request: UnifiedSendRequest): UnifiedDraftResult =
        managerOperation {
            connectedAdapter().saveDraft(request)
        }

    override suspend fun enqueueOfflineOperation(request: OfflineOperationRequest): OfflineOperation =
        managerOperation {
            initializer()
            if (request.accountId != accountId) {
                throw MailManagerException.invalidRequest("Offline operation belongs to account ${request.accountId}, not $accountId")
            }
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailClient.enqueueOfflineOperation(request)
        }

    override suspend fun enqueueOfflineSend(request: UnifiedSendRequest): OfflineOperation =
        managerOperation {
            initializer()
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailClient.enqueueOfflineSend(accountId, request.toSendRequest())
        }

    override suspend fun enqueueOfflineDraft(request: UnifiedSendRequest): OfflineOperation =
        managerOperation {
            initializer()
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailClient.enqueueOfflineDraft(accountId, request.toSendRequest())
        }

    override suspend fun offlineOperations(status: OfflineOperationStatus?): List<OfflineOperation> =
        managerOperation {
            initializer()
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailClient.offlineOperations(accountId, status)
        }

    override suspend fun upsertCryptoTrustRecord(record: CryptoTrustRecord) {
        managerOperation {
            initializer()
            if (record.accountId != accountId) {
                throw MailManagerException.invalidRequest("Trust record belongs to account ${record.accountId}, not $accountId")
            }
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailStoreClient.upsertCryptoTrustRecord(record)
        }
    }

    override suspend fun listCryptoTrustRecords(request: CryptoTrustRecordListRequest): List<CryptoTrustRecord> =
        managerOperation {
            initializer()
            if (request.accountId != accountId) {
                throw MailManagerException.invalidRequest("Trust record request belongs to account ${request.accountId}, not $accountId")
            }
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailStoreClient.listCryptoTrustRecords(request)
        }

    override suspend fun deleteCryptoTrustRecord(recordId: String) {
        managerOperation {
            initializer()
            accountRepository.getAccount(accountId)
                ?: throw MailManagerException.notFound("Account $accountId was not found")
            MailStoreClient.deleteCryptoTrustRecord(accountId, recordId)
        }
    }

    override suspend fun replayOfflineQueue(maxOperations: Int): OfflineReplayResult =
        managerOperation {
            connectedAdapter().replayOfflineQueue(maxOperations)
        }

    override fun imapClientOrNull(): MailClient? =
        adapter?.imapClient?.takeIf { exposeNativeClients }

    override fun jmapClientOrNull(): JmapClient? =
        adapter?.jmapClient?.takeIf { exposeNativeClients }

    override suspend fun close() {
        connectionMutex.withLock {
            adapter?.close()
            adapter = null
            state.value = AccountConnectionState.Disconnected
        }
    }

    suspend fun resetSession() {
        connectionMutex.withLock {
            val current = adapter
            if (current != null) {
                current.close()
                adapter = null
                state.value = AccountConnectionState.Disconnected
            }
        }
    }

    private suspend fun connectedAdapter(): MailProtocolAdapter {
        val connected = connect()
        if (connected is AccountConnectionState.Failed) {
            throw connected.error
        }
        return adapter ?: throw MailManagerException.invalidRequest("Account $accountId is not connected")
    }

    private fun createAdapter(profile: MailAccountProfile): MailProtocolAdapter =
        when (val protocol = profile.protocol) {
            is MailProtocolConfig.ImapSmtp -> ImapSmtpAdapter(
                profile = profile,
                config = protocol,
                credentialProvider = credentialProvider,
                runtimeConfig = runtimeConfig
            )
            is MailProtocolConfig.Jmap -> JmapAdapter(
                profile = profile,
                config = protocol,
                credentialProvider = credentialProvider,
                runtimeConfig = runtimeConfig
            )
        }

    private suspend fun <T> managerOperation(block: suspend () -> T): T =
        try {
            block()
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            val managerError = when (error) {
                is MailManagerException -> error
                is MailError -> MailManagerException.from(error)
                else -> MailManagerException.from(error)
            }
            state.value = AccountConnectionState.Failed(accountId, managerError)
            throw managerError
        }
}
