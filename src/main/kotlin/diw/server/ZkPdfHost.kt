package diw.server

import diw.wallet.core.util.DiwJson
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPdfRemote
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkResult
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.security.SecureRandom
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * The owner's own zkPDF prover (DESIGN 3.13), on the routes of the wallet's zk-prover-server: the wallet sends the
 * public statement and the private windows of one PDF page and verifies the returned proof itself. Requests and results
 * live only in memory and are never logged. One proof is made at a time ([proving] is shared with the zkPassport
 * prover, since a proof holds about 2 GB); a result is kept for [keep], so a poll whose answer was lost can be repeated.
 */
class ZkPdfHost(
    private val engine: ZkPdfEngine,
    /** Installs the circuit files of [COMPOSITIONS]; false when one could not be fetched. */
    private val install: suspend () -> Boolean,
    private val available: () -> Boolean,
    private val proving: Mutex = Mutex(),
    private val keep: Duration = 10.minutes,
    private val clock: () -> Instant = { Clock.System.now() },
) {
    private class Entry(val created: Instant) {
        @Volatile var state: JsonObject = buildJsonObject { put("state", "queued") }
        @Volatile var finished: Instant? = null
        @Volatile var worker: Job? = null
    }

    private val jobs = LinkedHashMap<String, Entry>()
    private val random = SecureRandom()
    private var installation: Deferred<Boolean>? = null

    val isAvailable: Boolean get() = available()

    sealed interface Submitted {
        data class Ok(val id: String) : Submitted
        data object Invalid : Submitted
        data object Busy : Submitted
    }

    private fun installed(): Boolean = COMPOSITIONS.all { engine.ready(it, true) }

    /** The running or finished installation; one that failed is started again. */
    @Synchronized
    private fun installing(scope: CoroutineScope): Deferred<Boolean> {
        installation?.takeIf { it.isActive || installed() }?.let { return it }
        return scope.async(Dispatchers.IO) { installed() || install() }.also { installation = it }
    }

    /**
     * What the wallet may ask for: a composition counts while its files are still being installed, because a job waits
     * for them (a server that has just started would otherwise look incomplete); not after an installation failed.
     */
    fun compositions(scope: CoroutineScope): List<String> {
        if (!isAvailable) return emptyList()
        val failed = synchronized(this) { installation?.isActive == false }
        installing(scope)
        return if (failed) COMPOSITIONS.filter { engine.ready(it, true) } else COMPOSITIONS
    }

    /** Whether a proof is running or waiting, so another one is refused. */
    val busy: Boolean get() = synchronized(jobs) {
        prune()
        jobs.values.any { it.finished == null }
    }

    /** Starts proving [body] (an encoded [ZkPdfRemote.Request]) in [scope]. */
    fun submit(body: JsonObject, scope: CoroutineScope): Submitted {
        val request = try {
            ZkPdfRemote.parseRequest(body)
        } catch (_: IllegalArgumentException) {
            return Submitted.Invalid
        }
        val id = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        val entry = synchronized(jobs) {
            if (busy) return Submitted.Busy
            // Each result may be megabytes; the oldest unread one makes room.
            while (jobs.size >= MAX_RESULTS) jobs.remove(jobs.keys.first())
            Entry(clock()).also { jobs[id] = it }
        }
        val files = installing(scope)
        entry.worker = scope.launch {
            val state = try {
                if (!files.await()) failed("電路檔下載失敗", true) else proving.withLock { prove(request, entry) }
            } catch (e: CancellationException) {
                finish(entry, buildJsonObject { put("state", "cancelled") })
                throw e
            } catch (_: Exception) {
                failed("證明器發生錯誤", true)
            }
            finish(entry, state)
        }
        return Submitted.Ok(id)
    }

    private suspend fun prove(request: ZkPdfRemote.Request, entry: Entry): JsonObject {
        report(entry, buildJsonObject { put("state", "running") })
        val result = ZkPdfRemote.proveAll(engine, request) { kind, done, total ->
            report(entry, buildJsonObject {
                put("state", "running")
                put("kind", kind)
                put("done", done)
                put("total", total)
            })
        }
        return when (result) {
            is ZkResult.Ok -> buildJsonObject {
                put("state", "done")
                put("result", ZkPdfRemote.encodeResponse(ZkPdfRemote.Response(request.id, result.value)))
            }
            is ZkResult.Failed -> failed(result.reason, result.retryable)
            ZkResult.Cancelled -> buildJsonObject { put("state", "cancelled") }
        }
    }

    private fun failed(reason: String, retryable: Boolean) = buildJsonObject {
        put("state", "failed")
        put("reason", reason)
        put("retryable", retryable)
    }

    /** Sets the state of a job that has not finished: a cancelled one stays cancelled while its worker still stops. */
    private fun report(entry: Entry, state: JsonObject) = synchronized(jobs) {
        if (entry.finished == null) entry.state = state
    }

    private fun finish(entry: Entry, state: JsonObject) = synchronized(jobs) {
        report(entry, state)
        if (entry.finished == null) entry.finished = clock()
    }

    /** The job's state with its result once done; null for an unknown id. */
    fun status(id: String): JsonObject? = synchronized(jobs) {
        prune()
        jobs[id]?.state
    }

    /** Cancels a running job, or drops a finished one; false for an unknown id. */
    fun cancel(id: String): Boolean = synchronized(jobs) {
        val entry = jobs[id] ?: return false
        if (entry.finished != null) jobs.remove(id) else {
            entry.worker?.cancel()
            // Here too: a worker cancelled before it ran never reports. The next proof still waits for this one to stop.
            finish(entry, buildJsonObject { put("state", "cancelled") })
        }
        true
    }

    /** Drops results nobody fetched in time and cancels a job that ran far longer than any proof takes. */
    private fun prune() {
        val now = clock()
        jobs.values.removeAll { e -> e.finished?.let { now - it > keep } ?: false }
        jobs.values.forEach { e -> if (e.finished == null && now - e.created > MAX_RUN) e.worker?.cancel() }
    }

    /** Prunes periodically and, with [installNow], installs the circuit files; else the first wallet that asks starts that. */
    fun start(scope: CoroutineScope, installNow: Boolean = true) {
        if (installNow && isAvailable) installing(scope)
        scope.launch {
            while (isActive) {
                delay(30.seconds)
                synchronized(jobs) { prune() }
            }
        }
    }

    companion object {
        /** Desktop circuits need fewer segments; phone circuits serve a wallet that has only those verification keys. */
        val COMPOSITIONS: List<String> = listOf(ZkPdfStatement.DESKTOP, ZkPdfStatement.PHONE)
        private const val MAX_RESULTS = 8
        private val MAX_RUN = 60.minutes
    }
}

fun Route.zkPdfRoutes(host: ZkPdfHost, tokenHashes: List<ByteArray>, pairing: ProverPairing?, scope: CoroutineScope) {
    suspend fun ApplicationCall.caller(): Caller? {
        caller(tokenHashes, pairing)?.let { return it }
        respondError(HttpStatusCode.Unauthorized, "unauthorized", "這台服務端的 zkPDF 證明器需要存取權杖或配對")
        return null
    }
    get("/v1/health") {
        val caller = call.caller() ?: return@get
        call.respondJson(caller.out(buildJsonObject { putJsonArray("compositions") { host.compositions(scope).forEach { add(JsonPrimitive(it)) } } }))
    }
    post("/v1/zkpdf/jobs") {
        val caller = call.caller() ?: return@post
        if (!host.isAvailable) return@post call.respondError(HttpStatusCode.ServiceUnavailable, "unavailable", "The native library has no UltraHonk prover")
        // Before the body: a request may be megabytes.
        if (host.busy) return@post call.respondError(HttpStatusCode.TooManyRequests, "busy", "Another proof is running")
        // A sealed body is the request in base64 once more.
        val bytes = call.receiveLimitedBytes(if (caller.seal == null) ZkPdfRemote.MAX_BYTES else ZkPdfRemote.MAX_BYTES / 2 * 3)
            ?: return@post call.respondError(HttpStatusCode.PayloadTooLarge, "too_large", "Request too large")
        val body = runCatching { DiwJson.parseToJsonElement(bytes.decodeToString()) as JsonObject }.getOrNull()?.let(caller::open)
        when (val r = body?.let { host.submit(it, scope) } ?: ZkPdfHost.Submitted.Invalid) {
            is ZkPdfHost.Submitted.Ok -> call.respondJson(caller.out(buildJsonObject { put("id", r.id) }), HttpStatusCode.Accepted)
            ZkPdfHost.Submitted.Invalid -> call.respondError(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
            ZkPdfHost.Submitted.Busy -> call.respondError(HttpStatusCode.TooManyRequests, "busy", "Another proof is running")
        }
    }
    get("/v1/zkpdf/jobs/{id}") {
        val caller = call.caller() ?: return@get
        val state = host.status(call.parameters["id"].orEmpty())
        if (state == null) call.respondError(HttpStatusCode.NotFound, "unknown_job", "No such job") else call.respondJson(caller.out(state))
    }
    delete("/v1/zkpdf/jobs/{id}") {
        val caller = call.caller() ?: return@delete
        if (host.cancel(call.parameters["id"].orEmpty())) call.respondJson(caller.out(buildJsonObject { put("state", "cancelled") }))
        else call.respondError(HttpStatusCode.NotFound, "unknown_job", "No such job")
    }
}
