package diw.server

import diw.wallet.core.did.DidResolver
import diw.wallet.core.profile.bonds.BondsAgePackage
import diw.wallet.core.profile.bonds.BondsAgeRequest
import diw.wallet.core.profile.bonds.BondsAgeVerdict
import diw.wallet.core.profile.bonds.BondsAgeVerifier
import diw.wallet.core.profile.bonds.BondsCredentialSource
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.str
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.OpenAcProfile
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** Limits of the Bonds age verifier: sessions at once, sessions one address may hold, and a posted package's size. */
data class BondsAgeLimits(
    val maxSessions: Int = 64,
    val perAddress: Int = 8,
    val maxPackageBytes: Int = 6 shl 20,
)

/**
 * A Bonds-compatible web age verifier (the `/api/zkp` API of Bonds' verifier site, wallet docs/research/bonds.md
 * section 7.1). In "relay" mode the session's creator, a wallet acting as verifier, fetches the package with its token,
 * verifies it on its own device and posts the verdict, which goes back to the holder still waiting on its POST. In
 * "server" mode [engine] checks the proofs here, one at a time; a government card's issuer must be at T2 or better in
 * [didTrust]. A request names the newest package version the checking side accepts (z): the relaying wallet's own in
 * relay mode, the newest profile whose keys are installed here in server mode. Package version 1 (Bonds' zkID 5.0.0)
 * is always accepted and noted. A holder whose connection dropped may post the same package again and gets the same
 * verdict; another package is refused. Sessions live in memory only and nothing is logged.
 */
class BondsAge(
    private val publicUrl: String,
    private val limits: BondsAgeLimits,
    private val resolver: DidResolver,
    private val didTrust: DidTrust,
    /** The server-side verifier, or a provider that is null until its assets are installed. */
    private val engine: () -> OpenAcAgeVerifier?,
) {
    class Session(val id: String, val token: String, val request: BondsAgeRequest, val relay: Boolean, val creator: String) {
        @Volatile var pkg: String? = null
        /** The proof profile of the posted package, once one came. */
        @Volatile var profile: OpenAcProfile? = null
        /** The package that answered; guarded by this session's lock. */
        internal var attempt: Attempt? = null
        /** Holders' posts waiting for a relaying creator's verdict; guarded by this session's lock. */
        var waiting = 0
        val verdict = CompletableDeferred<BondsAgeVerdict>()
        val deadline: Instant get() = request.expiresAt + GRACE
    }

    /** A package taken for a session, known by its SHA-256 when the holder posts it again. */
    internal class Attempt(val digest: ByteArray) {
        /** What the check here answered, a failed one included; unused when the session's creator decides. */
        val outcome = CompletableDeferred<Pair<HttpStatusCode, BondsAgeVerdict>>()
    }

    sealed interface Created {
        data class Ok(val session: Session) : Created
        data class Refused(val status: HttpStatusCode, val error: String, val description: String) : Created
    }

    private val sessions = ConcurrentHashMap<String, Session>()
    private val random = SecureRandom()
    private val verifying = Semaphore(1)

    val serverVerification: Boolean get() = engine() != null

    /** The newest package version this server's own verifier checks. */
    val serverMaxPackageVersion: Int get() = engine()?.maxPackageVersion ?: OpenAcProfile.DEFAULT.packageVersion

    /** Sessions waiting or in use. */
    val size: Int get() = sessions.size

    /** Open sessions, of those the server holds at once. */
    fun load(): FeatureLoad = synchronized(sessions) {
        prune()
        FeatureLoad(sessions.size, limits.maxSessions)
    }

    private fun prune() {
        val now = Clock.System.now()
        sessions.values.removeIf { now > it.deadline }
    }

    /** [maxPackageVersion] is the newest proof the checking side accepts: the relaying wallet's z, else this server's. */
    fun create(source: BondsCredentialSource, minimumAge: Int, purpose: String, relay: Boolean, address: String,
               maxPackageVersion: Int = serverMaxPackageVersion): Created {
        if (!relay && !serverVerification) {
            return Created.Refused(HttpStatusCode.ServiceUnavailable, "unavailable", "This server does not verify proofs; use relay")
        }
        val now = Clock.System.now()
        synchronized(sessions) {
            prune()
            if (sessions.values.count { it.creator == address } >= limits.perAddress) {
                return Created.Refused(HttpStatusCode.TooManyRequests, "rate_limited", "Too many open sessions of yours")
            }
            if (sessions.size >= limits.maxSessions) return Created.Refused(HttpStatusCode.TooManyRequests, "busy", "Too many open sessions")
            val id = token(16)
            val request = BondsAgeRequest.create(minimumAge, source, purpose, "$publicUrl/api/zkp/response/$id", now,
                maxPackageVersion = maxPackageVersion)
            return Created.Ok(Session(id, token(32), request, relay, address).also { sessions[id] = it })
        }
    }

    fun session(id: String, token: String?): Session? = sessions[id]?.takeIf {
        token != null && MessageDigest.isEqual(it.token.encodeToByteArray(), token.encodeToByteArray()) && Clock.System.now() <= it.deadline
    }

    /** Ends [s]: it takes no answer any more and no longer counts as open; a holder still waiting is told so. */
    fun cancel(s: Session) {
        sessions.remove(s.id, s)
        s.verdict.complete(failed("查驗方已取消"))
    }

    /** The holder's POST: the HTTP status and verdict to answer with. */
    suspend fun respond(id: String, body: String): Pair<HttpStatusCode, BondsAgeVerdict> {
        val s = sessions[id]?.takeIf { Clock.System.now() <= it.deadline }
            ?: return HttpStatusCode.Gone to failed("查驗請求不存在或已過期")
        val digest = MessageDigest.getInstance("SHA-256").digest(body.encodeToByteArray())
        synchronized(s) { s.attempt?.takeIf { it.digest.contentEquals(digest) } }?.let { return repeated(s, it, body) }
        if (!s.request.isFresh(Clock.System.now())) return HttpStatusCode.Gone to failed("查驗請求已過期")
        val pkg = runCatching { BondsAgePackage.parse(body, s.request) }.getOrNull()
            ?: return HttpStatusCode.BadRequest to failed("證明回應缺少必要欄位")
        val conflict = HttpStatusCode.Conflict to failed("這個查驗請求已收到證明")
        val engine = if (s.relay) null else engine() ?: return HttpStatusCode.ServiceUnavailable to failed("查驗端沒有零知識驗證引擎")
        val mine = Attempt(digest)
        // The same package posted twice at once: one of them claims the session, the other shares its answer.
        val taken = synchronized(s) {
            if (s.attempt == null) {
                s.attempt = mine
                s.pkg = if (s.relay) body else ANSWERED
                s.profile = pkg.profile
            }
            s.attempt!!
        }
        if (!taken.digest.contentEquals(digest)) return conflict
        if (taken !== mine || engine == null) return repeated(s, taken, body)
        val answer = try {
            verified(pkg, engine)
        } catch (e: Throwable) {
            reopen(s)
            mine.outcome.complete(BACKEND_FAILED)
            throw e
        }
        if (answer.first == HttpStatusCode.OK) s.verdict.complete(answer.second) else reopen(s)
        mine.outcome.complete(answer)
        return answer
    }

    /** Checks [pkg] here; anything but OK says nothing about the proof, and the holder may post again. */
    private suspend fun verified(pkg: BondsAgePackage, engine: OpenAcAgeVerifier): Pair<HttpStatusCode, BondsAgeVerdict> {
        // Each check loads the 432 MB Prepare verifying key; a second holder retries rather than doubling memory.
        if (!verifying.tryAcquire()) return HttpStatusCode.ServiceUnavailable to failed("查驗端忙碌中，請稍後再試")
        return try {
            HttpStatusCode.OK to BondsAgeVerifier.verify(pkg, engine, resolver, didTrust, TrustTier.T2).verdict()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            BACKEND_FAILED
        } finally {
            verifying.release()
        }
    }

    /** Lets [s] take a package again after a check that could not be made. */
    private fun reopen(s: Session) = synchronized(s) {
        s.attempt = null
        s.pkg = null
        s.profile = null
    }

    /** The answer to the package [s] took as [attempt], for each post of it: known already, or waited for. */
    private suspend fun repeated(s: Session, attempt: Attempt, body: String): Pair<HttpStatusCode, BondsAgeVerdict> = when {
        !s.relay -> withTimeoutOrNull(RELAY_WAIT) { attempt.outcome.await() } ?: UNDECIDED
        s.verdict.isCompleted -> HttpStatusCode.OK to s.verdict.await()
        else -> relayed(s, body)
    }

    /** Offers [body] to the creator until it decides; once no holder waits any more it can neither fetch it nor decide. */
    private suspend fun relayed(s: Session, body: String): Pair<HttpStatusCode, BondsAgeVerdict> {
        synchronized(s) { s.waiting++; s.pkg = body }
        try {
            return withTimeoutOrNull(RELAY_WAIT) { s.verdict.await() }?.let { HttpStatusCode.OK to it } ?: UNDECIDED
        } finally {
            synchronized(s) { if (--s.waiting == 0) s.pkg = ANSWERED }
        }
    }

    /** The verdict the relaying creator reached on its own device; false when the session has none waiting. */
    fun decide(s: Session, verdict: BondsAgeVerdict): Boolean =
        s.relay && s.pkg.let { it != null && it != ANSWERED } && s.verdict.complete(verdict)

    private fun token(bytes: Int): String = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(bytes).also(random::nextBytes))

    companion object {
        /** Shown to the session's creator when the holder answered with Bonds' older proof. */
        const val LEGACY_NOTICE = "對方用的是舊版（Bonds 相容，zkID 5.0.0）證明；本錢包與服務端已改用新版（zkID 6.0.0）"
        val RELAY_WAIT = 75.seconds
        val GRACE = 60.seconds
        private const val ANSWERED = ""
        private fun failed(reason: String) = BondsAgeVerdict("failed", false, reason, null, null)
        private val BACKEND_FAILED = HttpStatusCode.BadGateway to failed("驗證後端發生錯誤")
        private val UNDECIDED = HttpStatusCode.GatewayTimeout to failed("查驗方沒有在時限內回覆")
    }
}

fun Route.bondsAgeRoutes(
    service: BondsAge, limits: BondsAgeLimits,
    /** Other members that take a session while this server is full. */
    forwarder: FederationForwarder? = null,
) {
    get("/api/zkp/config") {
        val server = service.serverVerification
        call.respondJson(buildJsonObject {
            put("configured", true)
            put("backend", if (server) "native" else "relay")
            putJsonArray("modes") {
                if (server) add(JsonPrimitive("server"))
                add(JsonPrimitive("relay"))
            }
            put("requestLifetimeMs", BondsAgeRequest.LIFETIME.inWholeMilliseconds)
            putJsonArray("minimumAgeRange") { add(JsonPrimitive(1)); add(JsonPrimitive(120)) }
            putJsonArray("packageVersions") { OpenAcProfile.entries.forEach { add(JsonPrimitive(it.packageVersion)) } }
            if (server) put("serverMaxPackageVersion", service.serverMaxPackageVersion)
        })
    }
    post("/api/zkp/sessions") {
        val text = call.receiveLimited(16 shl 10)
        val body = text?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "JSON body required")
        val source = when (body.str("credentialSource")) {
            "selfIssued", "s" -> BondsCredentialSource.SELF_ISSUED
            "government", "g", null -> BondsCredentialSource.TWDIW
            else -> return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "credentialSource is selfIssued or government")
        }
        val age = (body["minimumAge"] as? JsonPrimitive)?.content?.toIntOrNull() ?: 18
        if (age !in 1..120) return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "minimumAge out of range")
        val relay = when (body.str("mode")) {
            "relay" -> true
            "server", null -> false
            else -> return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "mode is server or relay")
        }
        // A relaying wallet names the newest proof it checks; in server mode the keys installed here decide.
        val newest = OpenAcProfile.DEFAULT.packageVersion
        val z = body["z"]?.let { (it as? JsonPrimitive)?.takeIf { p -> !p.isString }?.content?.toIntOrNull() ?: 0 } ?: newest
        if (z !in 1..newest) return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "z is 1 to $newest")
        val max = if (relay) z else service.serverMaxPackageVersion
        when (val created = service.create(source, age, body.str("purpose").orEmpty(), relay, call.clientKey(), max)) {
            is BondsAge.Created.Refused -> {
                if (created.error == "busy" && forwarder?.overflow(call, ServerConfig.FEATURE_BONDS_AGE, text) == true) return@post
                call.respondError(created.status, created.error, created.description)
            }
            is BondsAge.Created.Ok -> {
                val s = created.session
                call.respondJson(buildJsonObject {
                    put("sessionId", s.id)
                    put("token", s.token)
                    put("request", s.request.encode())
                    put("responseUrl", s.request.responseUrl)
                    put("expiresAt", s.request.expiresAt.toEpochMilliseconds())
                    put("mode", if (relay) "relay" else "server")
                })
            }
        }
    }
    post("/api/zkp/response/{id}") {
        val body = call.receiveLimited(limits.maxPackageBytes)
            ?: return@post call.respondText(BondsAgeVerdict("failed", false, "證明回應過大", null, null).encode(),
                ContentType.Application.Json, HttpStatusCode.PayloadTooLarge)
        val (status, verdict) = service.respond(call.parameters["id"].orEmpty(), body)
        call.respondText(verdict.encode(), ContentType.Application.Json, status)
    }
    get("/api/zkp/sessions/{id}") {
        val s = service.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        val verdict = s.verdict.takeIf { it.isCompleted }?.getCompleted()
        val pkg = s.pkg?.takeIf { it.isNotEmpty() }
        call.respondJson(buildJsonObject {
            put("state", if (verdict != null) "done" else if (s.pkg != null) "received" else "waiting")
            if (s.relay && verdict == null) pkg?.let { put("package", it) }
            s.profile?.let { p ->
                put("packageVersion", p.packageVersion)
                if (p == OpenAcProfile.BONDS_V1) put("notice", BondsAge.LEGACY_NOTICE)
            }
            verdict?.let { put("verdict", Json.parseToJsonElement(it.encode())) }
        })
    }
    post("/api/zkp/sessions/{id}/cancel") {
        val s = service.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        service.cancel(s)
        call.respondJson(buildJsonObject { put("state", "cancelled") })
    }
    post("/api/zkp/sessions/{id}/verdict") {
        val s = service.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        val verdict = call.receiveLimited(16 shl 10)?.let { BondsAgeVerdict.parse(it) }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "Verdict JSON with status and accepted required")
        if (!service.decide(s, verdict)) return@post call.respondError(HttpStatusCode.Conflict, "conflict", "No package is waiting for a verdict")
        call.respondJson(buildJsonObject { put("ok", true) })
    }
}
