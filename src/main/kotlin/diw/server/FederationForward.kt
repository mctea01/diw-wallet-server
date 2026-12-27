package diw.server

import diw.wallet.core.federation.EntityStatement
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.signJws
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.long
import diw.wallet.core.util.str
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.contentType
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.hooks.ResponseBodyReadyForSend
import io.ktor.server.application.install
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.request.uri
import io.ktor.server.request.header
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.AsymmetricKey
import org.slf4j.LoggerFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A forwardable feature's answer, however the request reached the server that gives it. A member's answer carries
 * the entity that produced it ([src]) and the signed answer and Subordinate Statement it was relayed with ([via]);
 * [assigned] names the member a superior assigned the request to instead of answering it (DESIGN 4.2).
 */
class FeatureReply(
    val status: HttpStatusCode,
    val body: String,
    val src: String? = null,
    val via: JsonObject? = null,
    val assigned: String? = null,
) {
    /** Whether the feature has no room for this request now, so another member may take it; a client's own limit is no such answer. */
    val busy: Boolean by lazy {
        status == HttpStatusCode.TooManyRequests &&
            runCatching { ((DiwJson.parseToJsonElement(body) as JsonObject)["error"] as? JsonPrimitive)?.contentOrNull }.getOrNull() == BUSY
    }

    companion object {
        const val BUSY = "busy"

        fun ok(body: JsonObject) = FeatureReply(HttpStatusCode.OK, body.toString())
        fun error(status: HttpStatusCode, error: String, description: String) =
            FeatureReply(status, buildJsonObject { put("error", error); put("error_description", description) }.toString())

        /** The refusal of a request [admission] does not let run; null when it does. */
        fun refusal(admission: Admission): FeatureReply? = when (admission) {
            Admission.OK -> null
            Admission.RATE_LIMITED -> error(HttpStatusCode.TooManyRequests, "rate_limited", "Too many requests")
            Admission.BUSY -> error(HttpStatusCode.TooManyRequests, BUSY, "This server's allowance is used up")
        }
    }
}

/** A forwardable feature enabled on this server (DESIGN 4.2). Callers are authorized before [answer]. */
interface LocalFeature {
    /** The answer to [method] [path], rate limited under [rateKey]. */
    suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply

    /** The block `/info` publishes for the feature; null when this server cannot tell it. */
    suspend fun info(): JsonObject?

    /** How much of its allowance is used, for federation members. */
    fun load(): FeatureLoad
}

/** One endpoint of a forwardable feature; [maxBody] is the request body limit of a POST. */
data class FeatureEndpoint(val method: HttpMethod, val path: String, val maxBody: Int = 0)

/**
 * The endpoints federation members may answer for each other, by feature (DESIGN 4.2). Play Integrity and OPRF are
 * answered by [LocalFeature]; zkPassport jobs and Bonds age sessions keep their own routes on the member that has them,
 * and these endpoints relay to that member from one that does not.
 */
object Forwardable {
    const val HEADER = "DIW-Federation-Request"
    const val FALLBACK_HEADER = "DIW-Federation-Fallback"
    const val RESPONSE_HEADER = "DIW-Federation-Response"
    const val LOAD_HEADER = "DIW-Federation-Load"
    const val CAPABILITIES_PATH = "/federation/v1/capabilities"
    private const val INFO = "/federation/v1/feature/"

    /** Features any member can answer without state, so a superior may assign a request back to the member asking. */
    val stateless = setOf(ServerConfig.FEATURE_PLAY_INTEGRITY, ServerConfig.FEATURE_OPRF)

    fun infoPath(feature: String) = INFO + feature

    fun isInfo(path: String) = path.startsWith(INFO)

    val endpoints: Map<String, List<FeatureEndpoint>> = mapOf(
        ServerConfig.FEATURE_PLAY_INTEGRITY to listOf(
            FeatureEndpoint(HttpMethod.Get, "/integrity/v1/config"),
            FeatureEndpoint(HttpMethod.Post, "/integrity/v1/decode", 16 shl 10),
        ),
        ServerConfig.FEATURE_OPRF to listOf(
            FeatureEndpoint(HttpMethod.Get, "/oprf/v1/key"),
            FeatureEndpoint(HttpMethod.Post, "/oprf/v1/evaluate", 4 shl 10),
        ),
        ServerConfig.FEATURE_ZKPASSPORT to listOf(
            FeatureEndpoint(HttpMethod.Post, "/zkpassport/v1/jobs", ZkPassportHost.MAX_BODY),
            FeatureEndpoint(HttpMethod.Get, "/zkpassport/v1/jobs/{id}"),
            FeatureEndpoint(HttpMethod.Delete, "/zkpassport/v1/jobs/{id}"),
        ),
        ServerConfig.FEATURE_BONDS_AGE to listOf(
            FeatureEndpoint(HttpMethod.Get, "/api/zkp/config"),
            FeatureEndpoint(HttpMethod.Post, "/api/zkp/sessions", 16 shl 10),
            FeatureEndpoint(HttpMethod.Post, "/api/zkp/response/{id}", BondsAgeLimits().maxPackageBytes),
            FeatureEndpoint(HttpMethod.Get, "/api/zkp/sessions/{id}"),
            FeatureEndpoint(HttpMethod.Post, "/api/zkp/sessions/{id}/verdict", 16 shl 10),
            FeatureEndpoint(HttpMethod.Post, "/api/zkp/sessions/{id}/cancel"),
        ),
        // Only federation members call it; this server's own web verifier asks through [ZkProofForwarding].
        ServerConfig.FEATURE_ZK_VERIFY to listOf(FeatureEndpoint(HttpMethod.Post, ZkVerifyFeature.PATH, ZkVerifyFeature.MAX_BODY)),
    )

    /** The body limit of a POST to [path] of [feature]. */
    fun maxBody(feature: String, path: String): Int = endpoints.getValue(feature).firstOrNull { e ->
        val parts = path.split('/')
        val pattern = e.path.split('/')
        e.method == HttpMethod.Post && parts.size == pattern.size && pattern.indices.all { pattern[it] == parts[it] || pattern[it].startsWith("{") }
    }?.maxBody ?: 0

    /** The `/info` member each feature's block goes under; features without one have no block. */
    val infoKeys = mapOf(
        ServerConfig.FEATURE_PLAY_INTEGRITY to "playIntegrity",
        ServerConfig.FEATURE_OPRF to "oprf",
        ServerConfig.FEATURE_ZKPASSPORT to "zkpassport",
    )

    /** Features whose own routes answer a member's signed request, checked before the route runs. */
    val ownRoutes = setOf(ServerConfig.FEATURE_ZKPASSPORT, ServerConfig.FEATURE_BONDS_AGE)

    /** The forwardable feature [path] belongs to, or null. */
    fun featureOf(path: String): String? = when {
        path.startsWith("/integrity/v1/") -> ServerConfig.FEATURE_PLAY_INTEGRITY
        path.startsWith("/oprf/v1/") -> ServerConfig.FEATURE_OPRF
        path.startsWith("/zkpassport/v1/jobs") -> ServerConfig.FEATURE_ZKPASSPORT
        path.startsWith("/api/zkp/") -> ServerConfig.FEATURE_BONDS_AGE
        path == ZkVerifyFeature.PATH -> ServerConfig.FEATURE_ZK_VERIFY
        path.startsWith(INFO) -> path.removePrefix(INFO).takeIf { it in infoKeys }
        else -> null
    }

    /** Whether a wallet (not a federation member) may call [path] of [feature] here. */
    fun walletAllowed(config: ServerConfig, feature: String, path: String, authorization: String?): Boolean = when {
        path.startsWith(INFO) || path == "/oprf/v1/key" -> true
        feature == ServerConfig.FEATURE_PLAY_INTEGRITY -> config.playIntegrityPublic || bearerMatches(authorization, config.playIntegrityTokenHashes)
        feature == ServerConfig.FEATURE_OPRF -> bearerMatches(authorization, config.oprfTokenHashes)
        feature == ServerConfig.FEATURE_ZKPASSPORT -> bearerMatches(authorization, config.zkPassportTokenHashes)
        // The Bonds age host is open, as it is where the feature runs.
        feature == ServerConfig.FEATURE_BONDS_AGE -> true
        else -> false
    }

    fun refusal(feature: String): String = when (feature) {
        ServerConfig.FEATURE_OPRF -> "這台服務端的 OPRF 需要存取權杖"
        ServerConfig.FEATURE_ZK_VERIFY -> "零知識證明的驗算只接受聯盟成員的請求"
        ServerConfig.FEATURE_ZKPASSPORT -> "這台服務端的 zkPassport 證明器需要存取權杖或配對"
        else -> "這台服務端的 Play Integrity 需要存取權杖"
    }
}

/** Play Integrity as a [LocalFeature]. */
class IntegrityFeature(private val host: IntegrityHost) : LocalFeature {
    override suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply = when (path) {
        "/integrity/v1/config" -> FeatureReply.ok(host.config())
        "/integrity/v1/decode" -> {
            val o = body?.let { runCatching { DiwJson.parseToJsonElement(it) as JsonObject }.getOrNull() }
            val token = (o?.get("token") as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
            if (token == null) {
                FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
            } else {
                FeatureReply.refusal(host.admit(rateKey)) ?: when (val answer = host.decode(token)) {
                    is IntegrityHost.Answer.Ok -> FeatureReply.ok(answer.body)
                    is IntegrityHost.Answer.Invalid -> FeatureReply.error(HttpStatusCode.BadRequest, answer.code, "The integrity token was not accepted")
                }
            }
        }
        else -> FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
    }

    override suspend fun info(): JsonObject? = host.keyHash?.let { hash ->
        buildJsonObject { put("appId", host.packageName); put("keyHash", hash) }
    }

    override fun load(): FeatureLoad = host.load()
}

/**
 * Play Integrity passed on to another server's public mode (play_integrity_upstream): this server holds no keys and
 * joins no federation; wallets are authorized and limited here first, and the other server answers as it would them.
 * Its `/info` block (app and key hash) is published as this server's, so verifiers check the same key.
 */
class UpstreamIntegrityFeature(
    private val upstream: String,
    limits: IntegrityLimits,
    private val clock: Clock = Clock.System,
) : LocalFeature {
    private val http = HttpClient(Java) {
        expectSuccess = false
        install(HttpTimeout) { requestTimeoutMillis = 15_000; connectTimeoutMillis = 5_000 }
    }
    private val allowance = limits.allowance()
    @Volatile private var block: Pair<Long, JsonObject>? = null

    override suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply {
        if (path == "/integrity/v1/decode") FeatureReply.refusal(allowance.admit(rateKey))?.let { return it }
        return try {
            val r = http.request(upstream + path) {
                this.method = method
                if (body != null) {
                    contentType(ContentType.Application.Json)
                    setBody(body)
                }
            }
            val text = r.bodyAsText()
            val json = runCatching { DiwJson.parseToJsonElement(text) is JsonObject }.getOrDefault(false)
            when {
                // The other server refusing this one (not public) or failing is this server's configuration problem.
                r.status == HttpStatusCode.Unauthorized || r.status == HttpStatusCode.Forbidden || r.status.value >= 500 || !json -> unavailable
                // The other server counts this one as one client, so its limit is this server's, not the wallet's.
                r.status == HttpStatusCode.TooManyRequests -> FeatureReply.refusal(Admission.BUSY)!!
                else -> FeatureReply(r.status, text)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            unavailable
        }
    }

    /** The other server's `playIntegrity` block without its own `public` flag, kept ten minutes; the last one when it does not answer. */
    override suspend fun info(): JsonObject? {
        val now = clock.now().epochSeconds
        block?.takeIf { now - it.first < INFO_SECONDS }?.let { return it.second }
        val fresh = try {
            withTimeout(5_000) {
                val o = DiwJson.parseToJsonElement(http.get("$upstream/info").bodyAsText()) as JsonObject
                val pi = o["playIntegrity"] as JsonObject
                buildJsonObject { pi["appId"]?.let { put("appId", it) }; pi["keyHash"]?.let { put("keyHash", it) } }
            }
        } catch (e: CancellationException) {
            if (e !is TimeoutCancellationException) throw e
            null
        } catch (e: Exception) {
            null
        }
        if (fresh != null) block = now to fresh
        return fresh ?: block?.second
    }

    /** This server's own allowance; how busy the other server is cannot be told. */
    override fun load(): FeatureLoad = allowance.load()

    private val unavailable get() = FeatureReply.error(HttpStatusCode.BadGateway, "upstream_unavailable", "The Play Integrity server this one uses does not answer")

    private companion object {
        const val INFO_SECONDS = 600L
    }
}

/** The project OPRF as a [LocalFeature]. */
class OprfFeature(private val host: OprfHost) : LocalFeature {
    override suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply = when (path) {
        "/oprf/v1/key" -> host.publicKey?.let { pk -> FeatureReply.ok(buildJsonObject { put("key_id", host.keyId); put("pk", pk) }) } ?: unavailable
        "/oprf/v1/evaluate" -> {
            val o = body?.let { runCatching { DiwJson.parseToJsonElement(it) as JsonObject }.getOrNull() }
            val blinded = o?.get("blinded_query") as? JsonObject
            val keyId = (o?.get("key_id") as? JsonPrimitive)?.contentOrNull
            when {
                blinded == null -> FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
                keyId != null && keyId != host.keyId -> FeatureReply.error(HttpStatusCode.NotFound, "unknown_key", "No such key")
                else -> FeatureReply.refusal(host.admit(rateKey)) ?: when (val answer = host.evaluate(blinded)) {
                    is OprfHost.Answer.Ok -> FeatureReply.ok(answer.body)
                    OprfHost.Answer.Invalid -> FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Not a point of the group")
                    OprfHost.Answer.Unavailable -> unavailable
                }
            }
        }
        else -> FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
    }

    override suspend fun info(): JsonObject? = host.publicKey?.let { pk -> buildJsonObject { put("keyId", host.keyId); put("pk", pk) } }

    override fun load(): FeatureLoad = host.load()

    private val unavailable get() = FeatureReply.error(HttpStatusCode.ServiceUnavailable, "unavailable", "The native library has no OPRF")
}

/**
 * Request forwarding inside the federation (DESIGN 4.2). A server sends a wallet's request for a feature in
 * federation_forward to members that share it, signed with its federation key; a superior answers it, assigns it to a
 * member, or passes it on. Members accept requests only from their enrolled subordinates and their own superiors, once
 * each, for the exact method, path and body signed, and accept answers only when the member asked signed them.
 */
class FederationForwarder(
    private val config: ServerConfig,
    private val federation: Federation,
    /** How busy a feature is on this server; null when it does not run here. */
    private val localLoad: (String) -> FeatureLoad?,
    private val clock: Clock = Clock.System,
) {
    /**
     * The member a forwarded request came from, its request id, and the opaque client id rate limits count it under.
     * A [capable] member can answer the request itself and tells its own [load].
     */
    data class Caller(
        val entityId: String, val client: String, val hop: Int, val bodyHash: String, val jti: String, val capable: Boolean,
        val load: FeatureLoad? = null,
    )

    /** One that may take a request: this server, the member asking, or a subordinate; [load] is null when unknown. */
    private class Candidate(val entityId: String, val load: FeatureLoad?)

    /** A member this server forwards to, and the features it answers for others. */
    data class Member(val entityId: String, val superior: Boolean, val features: Set<String>)

    private val http = HttpClient(Java) {
        expectSuccess = false
        install(HttpTimeout) { requestTimeoutMillis = 10_000; connectTimeoutMillis = 5_000 }
    }
    private val resolver = FederationResolver(http, { emptyList() }, allowInsecureLoopback = config.publicUrl.startsWith("http://"))
    private val superiors = (config.federation.anchors + config.federation.authorityHints).toSet()
    private val configurations = ConcurrentHashMap<String, Pair<Long, EntityStatement>>()
    private val infos = ConcurrentHashMap<String, Pair<Long, JsonObject>>()
    private val failures = ConcurrentHashMap<String, Long>()
    private val holders = ConcurrentHashMap<String, Pair<Long, String>>()
    private val capabilities = ConcurrentHashMap<String, Pair<Long, Set<String>>>()
    private val turns = ConcurrentHashMap<String, AtomicInteger>()
    private val loads = MemberLoads(clock)
    private val seen = HashMap<String, Long>()
    private val random = SecureRandom()

    /** Whether a superior shares a request among its members before answering it itself. */
    val federationFirst: Boolean get() = config.federation.order == FederationSettings.ORDER_FEDERATION

    /** An opaque id for a wallet's address, so the members that answer never see the address itself. */
    fun clientId(address: String): String = b64(sha256("${federation.entityId}|$address").copyOf(16))

    /**
     * A request for [feature] this server sends on: a job or session goes to the member that created it, anything else
     * to subordinates that share the feature and then to the superiors in order. Work (a decoding, an evaluation, a new
     * job or session) goes to the least busy subordinate first, and on to the next while members are busy. With [first]
     * (federation_forward_order federation) the request is shared among this server when [here] has the feature and it
     * has no superior to send the feature to, the member [from] when it can answer itself, and the subordinates; a
     * share for this server or for [from] is returned as an assignment, so no answer travels back and forth. The answer
     * is a [FeatureReply.busy] one when members were reached and none has room, and null when none answers.
     */
    suspend fun delegate(
        feature: String, method: HttpMethod, path: String, body: String?, client: String,
        hop: Int = 1, from: Caller? = null, here: Boolean = false, first: Boolean = false,
    ): FeatureReply? {
        if (hop > MAX_HOPS) return null
        val except = from?.entityId
        val tried = HashSet<String>()
        var busy: FeatureReply? = null
        suspend fun attempt(target: String): FeatureReply? {
            if (target == except || target == federation.entityId || !tried.add(target)) return null
            val reply = send(target, method, path, body, client, hop, here, feature) ?: return null
            if (reply.busy) {
                loads.note(target, feature, FeatureLoad.FULL)
                busy = reply
                return null
            }
            remember(feature, path, reply, target)
            return reply
        }
        val subordinates = federation.subordinates()
        // The member holding a job or session, while it is still enrolled and shares the feature (or is a superior).
        holder(feature, path)?.let { target ->
            val sub = subordinates.firstOrNull { it.entityId == target }
            val valid = if (sub != null) feature in sharedBy(sub) else feature in config.federation.forward && target in config.federation.anchors
            if (valid) attempt(target)?.let { return it } else holders.remove(feature + " " + objectId(path))
        }
        val shares = first && feature in Forwardable.stateless
        val work = method == HttpMethod.Post && objectId(path) == null
        if (shares || work) {
            // A member that sends the feature on to superiors leaves the share to the top of the federation, which
            // may assign the request back; only a server that asks no one above takes a turn itself.
            val top = feature !in config.federation.forward || config.federation.anchors.isEmpty()
            val own = buildList {
                if (shares && here && top) add(Candidate(federation.entityId, if (work) localLoad(feature) else null))
                if (shares && from != null && from.capable) add(Candidate(from.entityId, if (work) from.load else null))
            }
            val sharing = sharing(feature, subordinates.filter { it.entityId != except })
            // With one member to choose from its load changes nothing, so it is not asked.
            val members = if (work && own.size + sharing.size > 1) reported(feature, sharing, hop) else sharing.map { Candidate(it, null) }
            for (c in ranked(feature, own + members, shares)) {
                if (c.entityId == federation.entityId || c.entityId == except) {
                    // One that is full would only refuse; this server still answers for itself when no one else does.
                    if (work && c.load?.full == true) continue
                    if (work) log.info("federation: {} assigned to {} (load {})", feature, c.entityId, c.load ?: "unknown")
                    return FeatureReply(HttpStatusCode.OK, "", assigned = c.entityId)
                }
                val reply = attempt(c.entityId)
                if (work) log.info("federation: {} to {} (load {}): {}", feature, c.entityId, c.load ?: "unknown", reply?.status?.value ?: "next")
                if (reply != null) return reply
            }
        } else {
            // Each subordinate is checked just before it is tried, so a healthy provider answers without waiting for others.
            for (sub in subordinates) {
                if (sub.entityId in tried || sub.entityId == except || feature !in sharedBy(sub)) continue
                attempt(sub.entityId)?.let { return it }
            }
        }
        if (feature !in config.federation.forward) return busy
        for (anchor in config.federation.anchors) attempt(anchor)?.let { return it }
        return busy
    }

    /** The members of [subordinates] that share [feature], in their order. */
    private suspend fun sharing(feature: String, subordinates: List<Subordinate>): List<String> = coroutineScope {
        subordinates.map { async { if (feature in sharedBy(it)) it.entityId else null } }.awaitAll().filterNotNull()
    }

    /** [members] with their loads for [feature], each asked when it was not heard from lately. */
    private suspend fun reported(feature: String, members: List<String>, hop: Int): List<Candidate> = coroutineScope {
        members.map { m -> async { Candidate(m, loads.of(m, feature, loadTimeout(hop)) { askLoads(m, hop) }) } }.awaitAll()
    }

    /**
     * [pool] in the order to try: by load, the least busy first and taking turns among equals; then those whose load
     * is unknown, taking turns only when [shares] (else in their order); then the full ones, whose load may be out of date.
     */
    private fun ranked(feature: String, pool: List<Candidate>, shares: Boolean): List<Candidate> {
        if (pool.size < 2) return pool
        val start = Math.floorMod(turns.getOrPut(feature) { AtomicInteger() }.getAndIncrement(), pool.size)
        val turn = pool.drop(start) + pool.take(start)
        val (full, free) = turn.filter { it.load != null }.partition { it.load!!.full }
        return free.sortedBy { it.load!!.ratio } + (if (shares) turn else pool).filter { it.load == null } + full
    }

    /** What [member] says about the loads of the features it shares, signed by it; null when it does not tell. */
    private suspend fun askLoads(member: String, hop: Int): Map<String, FeatureLoad>? {
        // Its superiors' features do not matter here, so it need not look for them (hop at its limit).
        val path = Forwardable.CAPABILITIES_PATH + "?hop=" + MAX_HOPS
        val reply = send(member, HttpMethod.Get, path, null, clientId("load"), hop, false, null)?.takeIf { it.status == HttpStatusCode.OK } ?: return null
        val load = runCatching { (DiwJson.parseToJsonElement(reply.body) as JsonObject)["load"] as? JsonObject }.getOrNull() ?: return null
        return ServerConfig.FORWARDABLE_FEATURES.mapNotNull { f -> FeatureLoad.parse(load[f])?.let { f to it } }.toMap()
    }

    /** A member asked at a later hop has less time, so the one that waits for it still hears its answer. */
    private fun loadTimeout(hop: Int): Duration = LOAD_TIMEOUT * (MAX_HOPS + 1 - hop) / MAX_HOPS

    /**
     * The load this server tells member [caller] for each of [features]: its own, or for a feature it only passes on
     * the sum of the subordinates it can pass it to.
     */
    suspend fun loadsFor(caller: Caller, features: Set<String>): Map<String, FeatureLoad> = coroutineScope {
        val hop = caller.hop + 1
        features.map { f ->
            async {
                val load = localLoad(f) ?: run {
                    val members = sharing(f, federation.subordinates().filter { it.entityId != caller.entityId })
                    val known = if (hop <= MAX_HOPS) reported(f, members, hop).map { it.load } else members.map { loads.known(it, f) }
                    FeatureLoad.sum(known.filterNotNull())
                }
                load?.let { f to it }
            }
        }.awaitAll().filterNotNull().toMap()
    }

    /**
     * The header that tells member [caller] how busy [feature] is here after its request; null when unknown. It is not
     * part of the signed answer, which goes on to the wallet inside the chain: loads are for members only.
     */
    suspend fun loadToken(caller: Caller, feature: String): String? {
        val load = localLoad(feature)
            ?: FeatureLoad.sum(federation.subordinates().filter { it.entityId != caller.entityId }.mapNotNull { loads.known(it.entityId, feature) })
            ?: return null
        val now = clock.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", LOAD_TYPE); put("kid", federation.kid) }
        val claims = buildJsonObject {
            put("iss", federation.entityId)
            put("aud", caller.entityId)
            put("req", caller.jti)
            put("iat", now)
            put("exp", now + TOKEN_SECONDS)
            put("fea", feature)
            put("lod", load.toJson())
        }
        return signJws(header, claims, AsymmetricKey.anonymous(federation.key))
    }

    /** Notes the load [target] told with its answer to the request [jti]; anything it did not sign for it is ignored. */
    private suspend fun noteLoad(target: String, jti: String, feature: String, compact: String) {
        try {
            val jws = Jws.parse(compact)
            require(jws.alg == "ES256" && jws.typ == LOAD_TYPE && verifies(jws, keysOf(target)!!))
            val c = jws.payload
            require(c.str("iss") == target && c.str("aud") == federation.entityId && c.str("req") == jti && c.str("fea") == feature)
            FeatureLoad.parse(c["lod"])?.let { loads.note(target, feature, it) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // An answer without a usable load still counts.
        }
    }

    /**
     * Sends the new job or session [call] asks for to another member while this server, which runs [feature] on its own
     * routes, has no room; false when none takes it, and the route then refuses it itself.
     */
    suspend fun overflow(call: ApplicationCall, feature: String, body: String): Boolean {
        val caller = call.attributes.getOrNull(FederatedCaller)
        if (caller == null && feature !in config.federation.forward) return false
        val r = passOn(call, caller, feature, body)?.takeIf { !it.busy } ?: return false
        call.respondFeature(r)
        return true
    }

    /** [call]'s request sent on for its wallet or for member [caller], by a server that runs [feature] on its own routes. */
    suspend fun passOn(call: ApplicationCall, caller: Caller?, feature: String, body: String?): FeatureReply? {
        val method = call.request.httpMethod
        val path = call.request.uri
        return if (caller != null) route(feature, method, path, body, caller) else delegate(feature, method, path, body, clientId(call.clientKey()))
    }

    /** Whether another member holds the job or session [path] names. */
    fun heldElsewhere(feature: String, path: String): Boolean = holder(feature, path) != null

    /**
     * A member's request for [feature] this server does not answer itself, sent on as [delegate] does but never back
     * to the member it came from, except as an assignment.
     */
    suspend fun route(feature: String, method: HttpMethod, path: String, body: String?, caller: Caller, here: Boolean = false, first: Boolean = false): FeatureReply? =
        delegate(feature, method, path, body, caller.client, caller.hop + 1, from = caller, here = here, first = first)

    /** The member that created the job or session [path] names, kept for an hour after it was created. */
    private fun holder(feature: String, path: String): String? {
        val id = objectId(path) ?: return null
        val (at, target) = holders[feature + " " + id] ?: return null
        return target.takeIf { clock.now().epochSeconds - at < HOLDER_SECONDS }
    }

    /** Notes which member created a job or session, from the id in its answer to a create request. */
    private fun remember(feature: String, path: String, reply: FeatureReply, target: String) {
        if (feature !in Forwardable.ownRoutes || objectId(path) != null || reply.status.value !in 200..299) return
        val o = runCatching { DiwJson.parseToJsonElement(reply.body) as JsonObject }.getOrNull() ?: return
        val id = (o["id"] as? JsonPrimitive ?: o["sessionId"] as? JsonPrimitive)?.contentOrNull ?: return
        val now = clock.now().epochSeconds
        if (holders.size > 10_000) holders.entries.removeIf { now - it.value.first >= HOLDER_SECONDS }
        holders[feature + " " + id] = now to target
    }

    /** The job or session id in [path] (`/zkpassport/v1/jobs/<id>`, `/api/zkp/sessions/<id>/...`), or null. */
    private fun objectId(path: String): String? =
        OBJECT.find(path.substringBefore('?'))?.groupValues?.get(1)

    /** The block a superior answers for [feature] at `/info`, kept for ten minutes; the last one when none answers. */
    suspend fun infoBlock(feature: String): JsonObject? {
        val now = clock.now().epochSeconds
        infos[feature]?.takeIf { now - it.first < INFO_SECONDS }?.let { return it.second }
        val reply = delegate(feature, HttpMethod.Get, Forwardable.infoPath(feature), null, clientId("info"))
        val block = reply?.takeIf { it.status == HttpStatusCode.OK }
            ?.let { runCatching { (DiwJson.parseToJsonElement(it.body) as JsonObject)[Forwardable.infoKeys[feature]] as? JsonObject }.getOrNull() }
        if (block != null) infos[feature] = now to block
        return block ?: infos[feature]?.second
    }

    /**
     * The members this server forwards to and what each answers for others: subordinates from their Entity
     * Configuration, superiors from their capabilities endpoint (whose own superiors count up to [MAX_HOPS] away).
     */
    suspend fun members(hop: Int = 0): List<Member> = buildList {
        for (sub in federation.subordinates()) add(Member(sub.entityId, false, sharedBy(sub)))
        if (hop < MAX_HOPS) for (anchor in config.federation.anchors) add(Member(anchor, true, capabilitiesOf(anchor, hop + 1)))
    }

    /** The features [anchor] answers for members, kept ten minutes; empty when it does not say, kept a minute. */
    private suspend fun capabilitiesOf(anchor: String, hop: Int): Set<String> {
        val now = clock.now().epochSeconds
        capabilities[anchor]?.takeIf { now - it.first < if (it.second.isEmpty()) FAILURE_SECONDS else INFO_SECONDS }?.let { return it.second }
        val features = try {
            withTimeout(CONFIGURATION_TIMEOUT_MS) {
                val r = http.get(endpoint(anchor) + Forwardable.CAPABILITIES_PATH + "?hop=" + hop)
                val o = DiwJson.parseToJsonElement(r.bodyAsText()) as JsonObject
                (o["features"] as JsonArray).mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.filter { it in ServerConfig.FORWARDABLE_FEATURES }.toSet()
            }
        } catch (e: CancellationException) {
            if (e !is TimeoutCancellationException) throw e
            emptySet()
        } catch (e: Exception) {
            emptySet()
        }
        capabilities[anchor] = now to features
        return features
    }

    /**
     * The member that signed [compact] for [method] [path], or null when it is not one this server accepts. The body
     * is checked against [Caller.bodyHash] by whoever reads it.
     */
    suspend fun verify(compact: String, method: HttpMethod, path: String): Caller? = try {
        val jws = Jws.parse(compact)
        require(jws.alg == "ES256" && jws.typ == TYPE)
        val c = jws.payload
        val iss = c.str("iss")!!
        require(verifies(jws, keysOf(iss)!!))
        val now = clock.now().epochSeconds
        val iat = c.long("iat")!!
        val exp = c.long("exp")!!
        val hop = c.long("hop")!!.toInt()
        require(c.str("aud") == federation.entityId && iat <= now + SKEW && exp > now - SKEW && exp - iat <= TOKEN_SECONDS)
        require(c.str("htm") == method.value && c.str("htu") == path)
        require(hop in 1..MAX_HOPS)
        val client = c.str("cid")!!.take(64)
        val jti = c.str("jti")!!
        require(fresh(jti, exp))
        Caller(iss, client, hop, c.str("bsh")!!, jti, (c["cap"] as? JsonPrimitive)?.contentOrNull == "true", FeatureLoad.parse(c["lod"]))
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
    }

    /**
     * The signed answer header for a response of [status] with [body] to [method] [uri]: for the member [caller]
     * when it asked, else for the wallet. A relayed [answer] keeps the entity that produced it and the member's signed
     * answer with this server's Subordinate Statement about that member, so the chain can be checked to its source.
     */
    suspend fun answerToken(caller: Caller?, method: HttpMethod, uri: String, status: Int, body: ByteArray, answer: FeatureReply?): String {
        val now = clock.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", ANSWER_TYPE); put("kid", federation.kid) }
        val claims = buildJsonObject {
            put("iss", federation.entityId)
            caller?.let { put("aud", it.entityId); put("req", it.jti) }
            put("iat", now)
            put("exp", now + TOKEN_SECONDS)
            put("htm", method.value)
            put("htu", uri)
            put("sts", status)
            put("bsh", bodyHash(body))
            put("src", answer?.src ?: federation.entityId)
            answer?.via?.let { put("via", it) }
            answer?.assigned?.let { put("asg", it) }
        }
        return signJws(header, claims, AsymmetricKey.anonymous(federation.key))
    }

    /** The keys of [entityId] when it is an enrolled subordinate or one of this server's superiors. */
    private suspend fun keysOf(entityId: String): List<JsonObject>? {
        federation.subordinates().firstOrNull { it.entityId == entityId }?.let { s -> return keyList(s.jwks) }
        if (entityId !in superiors) return null
        return configuration(entityId)?.jwks
    }

    /** The features [sub] shares in its Entity Configuration, verified with the keys the operator enrolled. */
    private suspend fun sharedBy(sub: Subordinate): Set<String> {
        val ec = configuration(sub.entityId) ?: return emptySet()
        // Its configuration must verify with a key the operator enrolled, not only with the keys it lists itself.
        if (runCatching { ec.verifyWith(keyList(sub.jwks).orEmpty()) }.isFailure) return emptySet()
        val shared = (ec.metadata[Federation.SERVER_TYPE] as? JsonObject)?.get("shared_features") as? JsonArray
        return shared.orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.toSet()
    }

    /**
     * Where [entityId] takes requests: the public_url its Entity Configuration advertises, which may differ from its
     * Entity Identifier; the identifier itself when it advertises none. Answers are still checked against its keys.
     */
    private suspend fun endpoint(entityId: String): String {
        val server = configuration(entityId)?.metadata?.get(Federation.SERVER_TYPE) as? JsonObject
        val url = (server?.get("public_url") as? JsonPrimitive)?.contentOrNull?.takeIf { it.startsWith("https://") || it.startsWith("http://") }
        return (url ?: entityId).trimEnd('/')
    }

    /** [entityId]'s verified Entity Configuration, kept until it expires or for an hour; a failure is kept a minute. */
    private suspend fun configuration(entityId: String): EntityStatement? {
        val now = clock.now().epochSeconds
        configurations[entityId]?.takeIf { now - it.first < CONFIGURATION_SECONDS && it.second.exp > now }?.let { return it.second }
        failures[entityId]?.takeIf { now - it < FAILURE_SECONDS }?.let { return null }
        return try {
            withTimeout(CONFIGURATION_TIMEOUT_MS) { resolver.configuration(entityId) }
                .also { it.checkTime(now, SKEW); configurations[entityId] = now to it; failures.remove(entityId) }
        } catch (e: CancellationException) {
            if (e !is TimeoutCancellationException) throw e
            failures[entityId] = now
            null
        } catch (e: Exception) {
            failures[entityId] = now
            null
        }
    }

    /**
     * [target]'s answer, or null when it gives none (unreachable, a server error, it does not take the request, or its
     * answer is not signed by it for this request). The load it tells for [feature] is noted.
     */
    private suspend fun send(
        target: String, method: HttpMethod, path: String, body: String?, client: String, hop: Int, capable: Boolean, feature: String?,
    ): FeatureReply? = try {
        val jti = b64(ByteArray(16).also(random::nextBytes))
        val token = token(target, jti, method, path, body, client, hop, if (capable && feature != null) localLoad(feature) else null, capable)
        val r = http.request(endpoint(target) + path) {
            this.method = method
            header(Forwardable.HEADER, token)
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
        }
        val text = r.bodyAsText()
        if (feature != null) r.headers[Forwardable.LOAD_HEADER]?.let { noteLoad(target, jti, feature, it) }
        if (answers(r.status, text)) answerOf(target, jti, r.status, text, r.headers[Forwardable.RESPONSE_HEADER]) else null
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        loads.failed(target)
        null
    }

    /**
     * [target]'s answer to the request [jti] once its signed answer header checks out: signed by [target] for this
     * server and this request, for this status and body, and every relayed answer under it signed by the member the
     * Subordinate Statement beside it names. An assignment to this server comes back as such.
     */
    private suspend fun answerOf(target: String, jti: String, status: HttpStatusCode, text: String, compact: String?): FeatureReply? {
        val jws = Jws.parse(compact ?: return null)
        require(jws.alg == "ES256" && jws.typ == ANSWER_TYPE)
        val keys = keysOf(target)!!
        require(verifies(jws, keys))
        val c = jws.payload
        val now = clock.now().epochSeconds
        require(c.str("iss") == target && c.str("aud") == federation.entityId && c.str("req") == jti)
        require(c.long("iat")!! <= now + SKEW && c.long("exp")!! > now - SKEW)
        c.str("asg")?.let { require(it == federation.entityId); return FeatureReply(HttpStatusCode.OK, "", assigned = it) }
        val bsh = bodyHash(text.encodeToByteArray())
        require(c.long("sts") == status.value.toLong() && c.str("bsh") == bsh)
        checkVia(target, keys, c["via"] as? JsonObject, status.value.toLong(), bsh, 0)
        val statement = if (federation.subordinates().any { it.entityId == target }) federation.statementAbout(target) else null
        val via = buildJsonObject { put("response", compact); statement?.let { put("statement", it) } }
        return FeatureReply(status, text, c.str("src") ?: target, via)
    }

    /**
     * Checks the answer [entity] relayed: its Subordinate Statement must verify with [keys] and name the member whose
     * signed answer carries the same status and body. A relayed answer without a statement (one from a superior) is
     * vouched for by [entity]'s own signature only.
     */
    private suspend fun checkVia(entity: String, keys: List<JsonObject>, via: JsonObject?, sts: Long, bsh: String, depth: Int) {
        val statement = (via?.get("statement") as? JsonPrimitive)?.contentOrNull ?: return
        require(depth < MAX_HOPS)
        val s = Jws.parse(statement)
        require(s.typ == Federation.STATEMENT_TYPE && verifies(s, keys) && s.payload.str("iss") == entity)
        val sub = s.payload.str("sub")!!
        val subKeys = keyList(s.payload["jwks"] as? JsonObject)!!
        val r = Jws.parse((via!!["response"] as JsonPrimitive).content)
        require(r.typ == ANSWER_TYPE && verifies(r, subKeys))
        val c = r.payload
        require(c.str("iss") == sub && c.str("aud") == entity && c.long("sts") == sts && c.str("bsh") == bsh)
        checkVia(sub, subKeys, c["via"] as? JsonObject, sts, bsh, depth + 1)
    }

    /**
     * Whether [status] with [body] is the feature's own answer, passed back as it is. A member that is unreachable,
     * refuses this server (401, 403), has no such route (404 without a JSON error) or fails (5xx) is skipped for the
     * next one; a JSON 404 such as an unknown session or OPRF key is the feature's answer.
     */
    private fun answers(status: HttpStatusCode, body: String): Boolean = when {
        status.value >= 500 || status == HttpStatusCode.Unauthorized || status == HttpStatusCode.Forbidden -> false
        status == HttpStatusCode.NotFound -> runCatching {
            ((DiwJson.parseToJsonElement(body) as JsonObject)["error"] as? JsonPrimitive)?.contentOrNull != null
        }.getOrDefault(false)
        else -> true
    }

    private suspend fun token(target: String, jti: String, method: HttpMethod, path: String, body: String?, client: String, hop: Int, load: FeatureLoad?, capable: Boolean): String {
        val now = clock.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", TYPE); put("kid", federation.kid) }
        val claims = buildJsonObject {
            put("iss", federation.entityId)
            put("aud", target)
            put("iat", now)
            put("exp", now + TOKEN_SECONDS)
            put("jti", jti)
            put("htm", method.value)
            put("htu", path)
            put("bsh", bodyHash((body ?: "").encodeToByteArray()))
            put("cid", client)
            put("hop", hop)
            // This server can answer the request itself, so a superior may assign it back rather than relay an answer,
            // and compares its load with the other members'.
            if (capable) put("cap", true)
            load?.let { put("lod", it.toJson()) }
        }
        return signJws(header, claims, AsymmetricKey.anonymous(federation.key))
    }

    /** Records [jti] until [exp]; false when it was seen already. */
    private fun fresh(jti: String, exp: Long): Boolean = synchronized(seen) {
        val now = clock.now().epochSeconds
        if (seen.size > 10_000) seen.entries.removeIf { it.value < now - SKEW }
        if (seen.containsKey(jti)) return false
        seen[jti] = exp
        true
    }

    companion object {
        const val TYPE = "diw-forward+jwt"
        const val ANSWER_TYPE = "diw-forward-answer+jwt"
        const val LOAD_TYPE = "diw-forward-load+jwt"
        const val MAX_HOPS = 3
        private val LOAD_TIMEOUT = 1.seconds
        private val log = LoggerFactory.getLogger("diw.server.federation")
        private const val TOKEN_SECONDS = 60L
        private const val SKEW = 30L
        private const val INFO_SECONDS = 600L
        private const val CONFIGURATION_SECONDS = 3600L
        private const val FAILURE_SECONDS = 60L
        private const val HOLDER_SECONDS = 3600L
        private val OBJECT = Regex("^/(?:zkpassport/v1/jobs|api/zkp/(?:sessions|response))/([^/]+)")
        private const val CONFIGURATION_TIMEOUT_MS = 3_000L

        private fun keyList(jwks: JsonObject?): List<JsonObject>? = (jwks?.get("keys") as? JsonArray)?.mapNotNull { it as? JsonObject }

        private suspend fun verifies(jws: Jws, keys: List<JsonObject>): Boolean =
            keys.filter { jws.kid == null || it.str("kid") == jws.kid }.any { k -> runCatching { jws.verify(VerificationKey.fromJwk(k)) }.isSuccess }

        private fun sha256(text: String) = MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray())
        private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}

/** Answers with a member's answer or an assignment, which the signed answer header then tells. */
internal suspend fun ApplicationCall.respondFeature(r: FeatureReply) {
    if (r.src != null || r.assigned != null) attributes.put(FederationAnswer, r)
    val text = r.assigned?.let { buildJsonObject { put("assigned", it) }.toString() } ?: r.body
    respondText(text, ContentType.Application.Json, r.status)
}

/**
 * The endpoints of the forwardable features (DESIGN 4.2). With federation_forward_order local, a request is answered
 * here when this server has the feature, and sent on only when it lacks it, fails or has no room here; with federation,
 * it is sent on first and answered here when a superior assigns it back or no member answers. Wallets' requests go to members
 * only for features in federation_forward; members' signed requests are taken for features in federation_share.
 * zkPassport jobs and Bonds age sessions this server runs itself keep their own routes; [federationIntercept] admits
 * members' requests to them.
 */
fun Route.forwardableRoutes(server: Server) {
    val config = server.config
    val forwarder = server.forwarder
    val first = forwarder?.federationFirst == true
    if (forwarder != null) capabilitiesRoute(server)
    for ((feature, endpoints) in Forwardable.endpoints) {
        val local = server.localFeatures[feature]
        val own = feature in server.ownRouteFeatures
        val forwarded = forwarder != null && feature in config.federation.forward
        val shared = forwarder != null && feature in config.federation.share
        if (local == null && !own && !forwarded && !shared) continue
        Forwardable.infoKeys[feature]?.let { key -> infoRoute(server, feature, key, shared) }
        if (own) continue
        for (e in endpoints) route(e.path, e.method) {
            handle {
                suspend fun reply(r: FeatureReply) = call.respondFeature(r)
                val path = call.request.uri
                val body = if (e.maxBody > 0) {
                    call.receiveLimited(e.maxBody) ?: return@handle reply(FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request"))
                } else {
                    null
                }
                val signed = call.request.header(Forwardable.HEADER)
                val caller = if (signed != null) {
                    forwarder?.verify(signed, e.method, path)?.takeIf { it.bodyHash == bodyHash((body ?: "").encodeToByteArray()) }
                        ?: return@handle reply(FeatureReply.error(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts"))
                } else {
                    null
                }
                if (caller != null) {
                    if (!shared) return@handle reply(FeatureReply.error(HttpStatusCode.Forbidden, "not_shared", "This server does not share $feature"))
                    call.attributes.put(FederatedCaller, caller)
                } else if (!Forwardable.walletAllowed(config, feature, e.path, call.request.header("Authorization"))) {
                    return@handle reply(FeatureReply.error(HttpStatusCode.Unauthorized, "unauthorized", Forwardable.refusal(feature)))
                }
                val rateKey = call.clientKey()
                suspend fun answerHere(): FeatureReply = local?.answer(e.method, e.path, body, rateKey)
                    ?: FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
                if (caller == null && !forwarded) return@handle reply(answerHere())
                var failed: FeatureReply? = null
                if (local != null && !first) {
                    val r = local.answer(e.method, e.path, body, rateKey)
                    if (r.status.value < 500 && !r.busy) return@handle reply(r)
                    failed = r
                }
                suspend fun ask(here: Boolean): FeatureReply? = if (caller != null) {
                    forwarder!!.route(feature, e.method, path, body, caller, here, first)
                } else {
                    forwarder!!.delegate(feature, e.method, path, body, forwarder.clientId(rateKey), here = here, first = first)
                }
                // An answer from a member, or this request assigned back to the member that asked.
                fun settles(r: FeatureReply?) = r != null && !r.busy && (r.assigned == null || r.assigned == caller?.entityId)
                val r = ask(here = local != null && failed == null)
                when {
                    settles(r) -> reply(r!!)
                    // Assigned to this server: answered here, and no answer travels through the superior. Its room may
                    // have gone since it was chosen; the other members then get their turn.
                    r?.assigned != null -> {
                        val own = answerHere()
                        reply(if (own.busy) ask(here = false)?.takeIf(::settles) ?: own else own)
                    }
                    failed != null -> reply(failed)
                    local != null -> {
                        // No member answers: this server answers for now with its own settings.
                        if (caller == null) call.response.header(Forwardable.FALLBACK_HEADER, "local")
                        reply(answerHere())
                    }
                    // Members were reached and all are busy: the wallet may try again soon.
                    r != null -> reply(r)
                    caller != null -> reply(FeatureReply.error(HttpStatusCode.ServiceUnavailable, "no_provider", "No federation member answers $feature"))
                    else -> reply(FeatureReply.error(HttpStatusCode.ServiceUnavailable, "federation_unavailable", "No federation member answers $feature"))
                }
            }
        }
    }
}

/** `GET /federation/v1/feature/<feature>`: the feature's `/info` block, this server's or, for a member, a member's. */
private fun Route.infoRoute(server: Server, feature: String, key: String, shared: Boolean) {
    val forwarder = server.forwarder
    route(Forwardable.infoPath(feature), HttpMethod.Get) {
        handle {
            val signed = call.request.header(Forwardable.HEADER)
            if (signed != null) {
                val caller = forwarder?.verify(signed, HttpMethod.Get, call.request.uri)?.takeIf { it.bodyHash == bodyHash(ByteArray(0)) }
                    ?: return@handle call.respondError(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts")
                if (!shared) return@handle call.respondError(HttpStatusCode.Forbidden, "not_shared", "This server does not share $feature")
                call.attributes.put(FederatedCaller, caller)
                server.localInfo(feature)?.let { return@handle call.respondJson(buildJsonObject { put(key, it) }) }
                val r = forwarder!!.route(feature, HttpMethod.Get, call.request.uri, null, caller)?.takeIf { it.assigned == null }
                    ?: return@handle call.respondError(HttpStatusCode.ServiceUnavailable, "no_provider", "No federation member answers $feature")
                call.attributes.put(FederationAnswer, r)
                return@handle call.respondText(r.body, ContentType.Application.Json, r.status)
            }
            val block = server.featureInfo(feature)
                ?: return@handle call.respondError(HttpStatusCode.ServiceUnavailable, "unavailable", "No block for $feature")
            call.respondJson(buildJsonObject { put(key, block) })
        }
    }
}

/** What this server and the federation members it reaches offer (DESIGN 4.2), for `/info` and the capabilities endpoint. */
class FederationCapabilities(
    /** Forwardable features enabled here. */
    val local: Set<String>,
    /** The members this server forwards to, with what each answers for others. */
    val members: List<FederationForwarder.Member>,
) {
    private val bySubordinates = members.filterNot { it.superior }.flatMap { it.features }.toSet()
    private val bySuperiors = members.filter { it.superior }.flatMap { it.features }.toSet()

    /** Every forwardable feature here or at a member this server reaches. */
    val total: Set<String> = local + bySubordinates + bySuperiors

    /** What wallets can use through this server: its own features and, for those in [forward], the members'. */
    fun available(forward: Set<String>): Set<String> = local + (forward intersect (bySubordinates + bySuperiors))

    /** What this server answers for other members: [share] here, through subordinates, or through superiors for [forward]. */
    fun shared(share: Set<String>, forward: Set<String>): Set<String> = share intersect (local + bySubordinates + (forward intersect bySuperiors))

    companion object {
        suspend fun of(server: Server, hop: Int = 0) = FederationCapabilities(
            server.localFeatures.keys + server.ownRouteFeatures,
            server.forwarder?.members(hop).orEmpty(),
        )
    }
}

/**
 * `GET /federation/v1/capabilities`: the features this server answers for other members; superiors' count
 * [FederationForwarder.MAX_HOPS] away at most. A member that signs the request also reads how busy each one is; the
 * public answer does not tell, as it would show how much the server is used.
 */
private fun Route.capabilitiesRoute(server: Server) {
    get(Forwardable.CAPABILITIES_PATH) {
        val caller = call.request.header(Forwardable.HEADER)?.let { signed ->
            server.forwarder!!.verify(signed, HttpMethod.Get, call.request.uri)?.takeIf { it.bodyHash == bodyHash(ByteArray(0)) }
                ?: return@get call.respondError(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts")
        }
        caller?.let { call.attributes.put(FederatedCaller, it) }
        val hop = call.request.queryParameters["hop"]?.toIntOrNull()?.coerceIn(0, FederationForwarder.MAX_HOPS) ?: 0
        val c = FederationCapabilities.of(server, hop)
        val settings = server.config.federation
        val shared = c.shared(settings.share, settings.forward)
        val load = caller?.let { server.forwarder!!.loadsFor(it, shared) }
        call.respondJson(buildJsonObject {
            put("entity_id", server.federation!!.entityId)
            putJsonArray("features") { shared.sorted().forEach { add(JsonPrimitive(it)) } }
            load?.let { put("load", buildJsonObject { it.forEach { (feature, l) -> put(feature, l.toJson()) } }) }
        })
    }
}

/**
 * Admits a federation member's signed request to a feature this server runs on its own routes (zkPassport jobs, Bonds
 * age sessions) and shares: the member and its client id go on the call for the route's authorization and limits, and
 * the body is checked against the signed hash when the route reads it. A request for a job or session another member
 * took while this server had no room goes on to that member.
 */
fun Application.federationIntercept(server: Server) {
    val forwarder = server.forwarder ?: return
    intercept(ApplicationCallPipeline.Plugins) {
        // Feature info blocks are answered by infoRoute, which checks the request itself (once, as its id is single use).
        val path = call.request.path()
        if (Forwardable.isInfo(path)) return@intercept
        val feature = Forwardable.featureOf(path)?.takeIf { it in server.ownRouteFeatures } ?: return@intercept
        val signed = call.request.header(Forwardable.HEADER)
        val bodiless = call.request.httpMethod == HttpMethod.Get || call.request.httpMethod == HttpMethod.Delete
        var caller: FederationForwarder.Caller? = null
        if (signed != null) {
            caller = forwarder.verify(signed, call.request.httpMethod, call.request.uri)
            if (caller == null || feature !in server.config.federation.share || (bodiless && caller.bodyHash != bodyHash(ByteArray(0)))) {
                call.respondError(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts")
                finish()
                return@intercept
            }
            call.attributes.put(FederatedCaller, caller)
            if (!bodiless) call.attributes.put(SignedBodyHash, caller.bodyHash)
        }
        if (!forwarder.heldElsewhere(feature, path)) return@intercept
        // A wallet without access is refused by the route, as for a job of this server.
        if (caller == null && !Forwardable.walletAllowed(server.config, feature, path, call.request.header("Authorization"))) return@intercept
        val body = if (bodiless) null else call.receiveLimited(Forwardable.maxBody(feature, path))
        if (!bodiless && body == null) {
            call.respondError(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
        } else {
            val r = forwarder.passOn(call, caller, feature, body)
            if (r != null) call.respondFeature(r)
            else call.respondError(HttpStatusCode.ServiceUnavailable, "federation_unavailable", "The member that has this does not answer")
        }
        finish()
    }
    // Every answer of a forwardable feature is signed: for the member that asked, or for the wallet (DESIGN 4.2).
    install(createApplicationPlugin("FederationAnswers") {
        on(ResponseBodyReadyForSend) { call, content ->
            val feature = Forwardable.featureOf(call.request.path())
            val caller = call.attributes.getOrNull(FederatedCaller)
            // A member's question for loads is answered signed as well.
            if (feature == null && caller == null) return@on
            val bytes = (content as? OutgoingContent.ByteArrayContent)?.bytes() ?: return@on
            val status = content.status ?: call.response.status() ?: HttpStatusCode.OK
            val token = forwarder.answerToken(
                caller, call.request.httpMethod, call.request.uri, status.value, bytes, call.attributes.getOrNull(FederationAnswer),
            )
            val load = if (caller != null && feature != null) forwarder.loadToken(caller, feature) else null
            transformBodyTo(SignedAnswer(content, token, load))
        }
    })
}

/** [inner] with the signed answer header added, and for a member the signed load. */
private class SignedAnswer(private val inner: OutgoingContent.ByteArrayContent, token: String, load: String?) : OutgoingContent.ByteArrayContent() {
    override val contentType get() = inner.contentType
    override val contentLength get() = inner.contentLength
    override val status get() = inner.status
    override val headers: Headers = HeadersBuilder().apply {
        appendAll(inner.headers)
        append(Forwardable.RESPONSE_HEADER, token)
        load?.let { append(Forwardable.LOAD_HEADER, it) }
    }.build()
    override fun bytes(): ByteArray = inner.bytes()
}
