package dev.mailjni.manager

import dev.mailjni.AccountConfig
import dev.mailjni.BodyOptions
import dev.mailjni.Credential
import dev.mailjni.CryptoDecryptionOptions
import dev.mailjni.CryptoVerificationOptions
import dev.mailjni.FetchQuery
import dev.mailjni.JmapClient
import dev.mailjni.JmapConfig
import dev.mailjni.JmapEmail
import dev.mailjni.JmapEmailAddress
import dev.mailjni.JmapEmailQueryRequest
import dev.mailjni.JmapEmailSort
import dev.mailjni.JmapMailbox
import dev.mailjni.JmapMailboxQueryRequest
import dev.mailjni.MailClient
import dev.mailjni.MailError
import dev.mailjni.MailErrorCode
import dev.mailjni.Mailbox
import dev.mailjni.MessageBody
import dev.mailjni.MessageSummary
import dev.mailjni.OfflineReplayResult
import dev.mailjni.RuntimeConfig
import dev.mailjni.SearchRequest
import dev.mailjni.SpecialUse
import dev.mailjni.SyncRequest

internal fun UnifiedMessageId.requireProtocol(protocol: MailProtocol, accountId: String) {
    if (this.protocol != protocol) {
        throw MailManagerException.invalidRequest("Message ${raw} belongs to ${this.protocol}, not $protocol")
    }
    requireAccount(accountId)
}

internal fun UnifiedMessageId.requireAccount(accountId: String) {
    if (this.accountId != accountId) {
        throw MailManagerException.invalidRequest("Message ${raw} belongs to account ${this.accountId}, not $accountId")
    }
}

internal fun List<UnifiedMessageId>.requireAccount(accountId: String) {
    forEach { it.requireAccount(accountId) }
}

internal fun List<UnifiedMessageId>.requireProtocol(protocol: MailProtocol, accountId: String) {
    forEach { it.requireProtocol(protocol, accountId) }
}

internal fun List<UnifiedMessageId>.groupUidSets(
    protocol: MailProtocol,
    accountId: String
): Map<String, String> {
    requireProtocol(protocol, accountId)
    return groupBy { it.mailboxId }.mapValues { (_, messages) ->
        messages.joinToString(",") { it.raw }
    }
}

internal fun mergeUidSet(
    knownUidSet: String,
    changedUids: List<Long>,
    vanishedUids: List<Long>
): String {
    val known = knownUidSet
        .split(',')
        .mapNotNull { it.trim().toLongOrNull() }
        .toMutableSet()
    known.addAll(changedUids)
    known.removeAll(vanishedUids.toSet())
    return known.sorted().joinToString(",")
}
