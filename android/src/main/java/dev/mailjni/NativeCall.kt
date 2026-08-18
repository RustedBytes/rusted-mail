package dev.mailjni

import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

internal suspend fun <T> nativeCall(
    start: (Continuation<String>) -> Long,
    parse: (String) -> T
): T = suspendCancellableCoroutine { continuation ->
    var operationId = -1L
    val nativeContinuation = object : Continuation<String> {
        override val context: CoroutineContext = continuation.context

        override fun resumeWith(result: Result<String>) {
            result
                .mapCatching(parse)
                .fold(
                    onSuccess = { value -> continuation.resume(value) },
                    onFailure = { error -> continuation.resumeWithException(error) }
                )
        }
    }

    operationId = start(nativeContinuation)
    continuation.invokeOnCancellation {
        if (operationId >= 0) {
            MailNative.cancel(operationId)
        }
    }
}
