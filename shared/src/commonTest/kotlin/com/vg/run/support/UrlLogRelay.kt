package com.vg.run

// ---------------------------------------------------------------------------
// A pass-through relay that logs EVERY request (method, url, body text) before
// handing it to [inner]: every post/get overload, put and delete. For tests that
// must show which relay objects a whole session names.
// ---------------------------------------------------------------------------

internal class UrlLogRelay(private val inner: RelayHttp) : RelayHttp by inner {
    class Call(val method: String, val url: String, val body: String)

    private val lock = SyncLock()
    private val log = mutableListOf<Call>()
    val calls: List<Call> get() = lock.withLock { log.toList() }

    private fun note(method: String, url: String, body: ByteArray? = null) {
        lock.withLock { log.add(Call(method, url, body?.decodeToString() ?: "")) }
    }

    /** The inbox id of every `/inbox/<id>` url so far. */
    fun inboxIdsNamed(): Set<String> =
        calls.mapNotNull { c -> c.url.substringAfter("/inbox/", "").substringBefore('/').substringBefore('?').ifEmpty { null } }.toSet()

    /** Every call whose url or body contains [id]. */
    fun callsNaming(id: String): List<Call> = calls.filter { id in it.url || id in it.body }

    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        note("POST", url, body); return inner.post(url, body, contentType, headers, timeoutSeconds)
    }
    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult {
        note("POST", url, body); return inner.post(url, body, contentType, headers, timeoutSeconds, suppressLog)
    }
    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult {
        note("POST", url, body); return inner.post(url, body, contentType, headers, timeoutSeconds, suppressLog, cancelOnNewCircuit)
    }
    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        note("PUT", url, body); return inner.put(url, body, contentType, headers, timeoutSeconds)
    }
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        note("GET", url); return inner.get(url, headers, timeoutSeconds)
    }
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean): HttpResult {
        note("GET", url); return inner.get(url, headers, timeoutSeconds, cancelOnNewCircuit)
    }
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean, firstByteTimeoutSeconds: Int): HttpResult {
        note("GET", url); return inner.get(url, headers, timeoutSeconds, cancelOnNewCircuit, firstByteTimeoutSeconds)
    }
    override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        note("DELETE", url); return inner.delete(url, headers, timeoutSeconds)
    }
}
