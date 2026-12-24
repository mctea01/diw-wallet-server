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
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.plugins.origin
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.request.uri
import io.ktor.server.request.header
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.route
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import org.multipaz.crypto.AsymmetricKey
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock

/** A forwardable feature's answer, however the request reached the server that gives it. */
class FeatureReply(val status: HttpStatusCode, val body: String) {
    companion object {
        fun ok(body: JsonObject) = FeatureReply(HttpStatusCode.OK, body.toString())
        fun error(status: HttpStatusCode, error: String, description: String) =
            FeatureReply(status, buildJsonObject { put("error", error); put("error_description", description) }.toString())
    }
}

/** A forwardable feature enabled on this server (DESIGN 3.13). Callers are authorized before [answer]. */
interface LocalFeature {
    /** The answer to [method] [path], rate limited under [rateKey]. */
    suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply

    /** The block `/info` publishes for the feature; null when this server cannot tell it. */
    fun info(): JsonObject?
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
    private const val INFO = "/federation/v1/feature/"

    fun infoPath(feature: String) = INFO + feature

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
        ),
    )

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
            when {
                token == null -> FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
                !host.admit(rateKey) -> FeatureReply.error(HttpStatusCode.TooManyRequests, "rate_limited", "Too many requests")
                else -> when (val answer = host.decode(token)) {
                    is IntegrityHost.Answer.Ok -> FeatureReply.ok(answer.body)
                    is IntegrityHost.Answer.Invalid -> FeatureReply.error(HttpStatusCode.BadRequest, answer.code, "The integrity token was not accepted")
                }
            }
        }
        else -> FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
    }

    override fun info(): JsonObject? = host.keyHash?.let { hash ->
        buildJsonObject { put("appId", host.packageName); put("keyHash", hash) }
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
                !host.admit(rateKey) -> FeatureReply.error(HttpStatusCode.TooManyRequests, "rate_limited", "Too many requests")
                else -> when (val answer = host.evaluate(blinded)) {
                    is OprfHost.Answer.Ok -> FeatureReply.ok(answer.body)
                    OprfHost.Answer.Invalid -> FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Not a point of the group")
                    OprfHost.Answer.Unavailable -> unavailable
                }
            }
        }
        else -> FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
    }

    override fun info(): JsonObject? = host.publicKey?.let { pk -> buildJsonObject { put("keyId", host.keyId); put("pk", pk) } }

    private val unavailable get() = FeatureReply.error(HttpStatusCode.ServiceUnavailable, "unavailable", "The native library has no OPRF")
}

/**
 * Request forwarding inside the federation (DESIGN 3.13). A server sends a wallet's request for a feature in
 * federation_forward to its superiors in order, signed with its federation key; a superior answers it when it has the
 * feature, or passes it to a subordinate whose Entity Configuration shares it. Members accept requests only from their
 * enrolled subordinates and their own superiors, once each, for the exact method, path and body signed.
 */
class FederationForwarder(
    private val config: ServerConfig,
    private val federation: Federation,
    private val clock: Clock = Clock.System,
) {
    /** The member a forwarded request came from, and the opaque client id rate limits count it under. */
    data class Caller(val entityId: String, val client: String, val hop: Int, val bodyHash: String)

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
    private val seen = HashMap<String, Long>()
    private val random = SecureRandom()

    /** An opaque id for a wallet's address, so the members that answer never see the address itself. */
    fun clientId(address: String): String = b64(sha256("${federation.entityId}|$address").copyOf(16))

    /**
     * A request for [feature] this server sends on: a job or session goes to the member that created it, anything
     * else to subordinates that share the feature and then to the superiors in order. Null when none answers.
     */
    suspend fun delegate(feature: String, method: HttpMethod, path: String, body: String?, client: String, hop: Int = 1, except: String? = null): FeatureReply? {
        if (hop > MAX_HOPS) return null
        val tried = HashSet<String>()
        suspend fun attempt(target: String): FeatureReply? {
            if (target == except || target == federation.entityId || !tried.add(target)) return null
            return send(target, method, path, body, client, hop)?.also { remember(feature, path, it, target) }
        }
        val subordinates = federation.subordinates()
        // The member holding a job or session, while it is still enrolled and shares the feature (or is a superior).
        holder(feature, path)?.let { target ->
            val sub = subordinates.firstOrNull { it.entityId == target }
            val valid = if (sub != null) shares(sub, feature) else feature in config.federation.forward && target in config.federation.anchors
            if (valid) attempt(target)?.let { return it } else holders.remove(feature + " " + objectId(path))
        }
        // Each subordinate is checked just before it is tried, so a healthy provider answers without waiting for others.
        for (sub in subordinates) {
            if (sub.entityId in tried || sub.entityId == except || !shares(sub, feature)) continue
            attempt(sub.entityId)?.let { return it }
        }
        if (feature !in config.federation.forward) return null
        for (anchor in config.federation.anchors) attempt(anchor)?.let { return it }
        return null
    }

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

    /**
     * A member's request for [feature] this server has no answer to, sent on as [delegate] does but never back to the
     * member it came from. Null when no one answers.
     */
    suspend fun route(feature: String, method: HttpMethod, path: String, body: String?, caller: Caller): FeatureReply? =
        delegate(feature, method, path, body, caller.client, caller.hop + 1, except = caller.entityId)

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
     * The member that signed [compact] for [method] [path], or null when it is not one this server accepts. The body
     * is checked against [Caller.bodyHash] by whoever reads it.
     */
    suspend fun verify(compact: String, method: HttpMethod, path: String): Caller? = try {
        val jws = Jws.parse(compact)
        require(jws.alg == "ES256" && jws.typ == TYPE)
        val c = jws.payload
        val iss = c.str("iss")!!
        val keys = keysOf(iss)!!
        val candidates = keys.filter { jws.kid == null || it.str("kid") == jws.kid }
        require(candidates.any { k -> runCatching { jws.verify(VerificationKey.fromJwk(k)) }.isSuccess })
        val now = clock.now().epochSeconds
        val iat = c.long("iat")!!
        val exp = c.long("exp")!!
        val hop = c.long("hop")!!.toInt()
        require(c.str("aud") == federation.entityId && iat <= now + SKEW && exp > now - SKEW && exp - iat <= TOKEN_SECONDS)
        require(c.str("htm") == method.value && c.str("htu") == path)
        require(hop in 1..MAX_HOPS)
        val client = c.str("cid")!!.take(64)
        require(fresh(c.str("jti")!!, exp))
        Caller(iss, client, hop, c.str("bsh")!!)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
    }

    /** The keys of [entityId] when it is an enrolled subordinate or one of this server's superiors. */
    private suspend fun keysOf(entityId: String): List<JsonObject>? {
        federation.subordinates().firstOrNull { it.entityId == entityId }?.let { s ->
            return (s.jwks["keys"] as? JsonArray)?.mapNotNull { it as? JsonObject }
        }
        if (entityId !in superiors) return null
        return configuration(entityId)?.jwks
    }

    /** Whether [sub]'s Entity Configuration, verified with the keys the operator enrolled, shares [feature]. */
    private suspend fun shares(sub: Subordinate, feature: String): Boolean {
        val ec = configuration(sub.entityId) ?: return false
        // Its configuration must verify with a key the operator enrolled, not only with the keys it lists itself.
        val enrolled = (sub.jwks["keys"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        if (runCatching { ec.verifyWith(enrolled) }.isFailure) return false
        val shared = (ec.metadata[Federation.SERVER_TYPE] as? JsonObject)?.get("shared_features") as? JsonArray
        return shared.orEmpty().any { (it as? JsonPrimitive)?.contentOrNull == feature }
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

    /** [target]'s answer, or null when it gives none (unreachable, a server error, or it does not take the request). */
    private suspend fun send(target: String, method: HttpMethod, path: String, body: String?, client: String, hop: Int): FeatureReply? = try {
        val token = token(target, method, path, body, client, hop)
        val r = http.request(target.trimEnd('/') + path) {
            this.method = method
            header(Forwardable.HEADER, token)
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
        }
        val text = r.bodyAsText()
        if (answers(r.status, text)) FeatureReply(r.status, text) else null
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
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

    private suspend fun token(target: String, method: HttpMethod, path: String, body: String?, client: String, hop: Int): String {
        val now = clock.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", TYPE); put("kid", federation.kid) }
        val claims = buildJsonObject {
            put("iss", federation.entityId)
            put("aud", target)
            put("iat", now)
            put("exp", now + TOKEN_SECONDS)
            put("jti", b64(ByteArray(16).also(random::nextBytes)))
            put("htm", method.value)
            put("htu", path)
            put("bsh", bodyHash((body ?: "").encodeToByteArray()))
            put("cid", client)
            put("hop", hop)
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
        const val MAX_HOPS = 3
        private const val TOKEN_SECONDS = 60L
        private const val SKEW = 30L
        private const val INFO_SECONDS = 600L
        private const val CONFIGURATION_SECONDS = 3600L
        private const val FAILURE_SECONDS = 60L
        private const val HOLDER_SECONDS = 3600L
        private val OBJECT = Regex("^/(?:zkpassport/v1/jobs|api/zkp/(?:sessions|response))/([^/]+)")
        private const val CONFIGURATION_TIMEOUT_MS = 3_000L

        private fun sha256(text: String) = MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray())
        private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}

/**
 * The endpoints of the forwardable features (DESIGN 4.2): answered here, sent on first for features in
 * federation_forward (here only when no member answers), and answered or routed on for members' signed requests to
 * features in federation_share. zkPassport jobs and Bonds age sessions this server runs itself keep their own routes;
 * [federationIntercept] admits members' requests to them.
 */
fun Route.forwardableRoutes(server: Server) {
    val config = server.config
    val forwarder = server.forwarder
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
                suspend fun reply(r: FeatureReply) = call.respondText(r.body, ContentType.Application.Json, r.status)
                val path = call.request.uri
                val body = if (e.maxBody > 0) {
                    call.receiveLimited(e.maxBody) ?: return@handle reply(FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request"))
                } else {
                    null
                }
                val signed = call.request.header(Forwardable.HEADER)
                if (signed != null) {
                    val caller = forwarder?.verify(signed, e.method, path)?.takeIf { it.bodyHash == bodyHash((body ?: "").encodeToByteArray()) }
                        ?: return@handle reply(FeatureReply.error(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts"))
                    if (!shared) return@handle reply(FeatureReply.error(HttpStatusCode.Forbidden, "not_shared", "This server does not share $feature"))
                    val rateKey = "federation:${caller.entityId}:${caller.client}"
                    return@handle reply(
                        local?.answer(e.method, e.path, body, rateKey)
                            ?: forwarder!!.route(feature, e.method, path, body, caller)
                            ?: FeatureReply.error(HttpStatusCode.ServiceUnavailable, "no_provider", "No federation member answers $feature"),
                    )
                }
                if (!Forwardable.walletAllowed(config, feature, e.path, call.request.header("Authorization"))) {
                    return@handle reply(FeatureReply.error(HttpStatusCode.Unauthorized, "unauthorized", Forwardable.refusal(feature)))
                }
                val address = call.request.origin.remoteAddress
                if (forwarded) {
                    forwarder!!.delegate(feature, e.method, path, body, forwarder.clientId(address))?.let { return@handle reply(it) }
                    if (local == null) {
                        return@handle reply(FeatureReply.error(HttpStatusCode.ServiceUnavailable, "federation_unavailable", "No federation member answers $feature"))
                    }
                    // No member answers: this server answers for now with its own settings.
                    call.response.header(Forwardable.FALLBACK_HEADER, "local")
                }
                reply(local?.answer(e.method, e.path, body, address) ?: FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found"))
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
                server.localInfo(feature)?.let { return@handle call.respondJson(buildJsonObject { put(key, it) }) }
                val r = forwarder!!.route(feature, HttpMethod.Get, call.request.uri, null, caller)
                    ?: return@handle call.respondError(HttpStatusCode.ServiceUnavailable, "no_provider", "No federation member answers $feature")
                return@handle call.respondText(r.body, ContentType.Application.Json, r.status)
            }
            val block = server.featureInfo(feature)
                ?: return@handle call.respondError(HttpStatusCode.ServiceUnavailable, "unavailable", "No block for $feature")
            call.respondJson(buildJsonObject { put(key, block) })
        }
    }
}

/**
 * Admits a federation member's signed request to a feature this server runs on its own routes (zkPassport jobs, Bonds
 * age sessions) and shares: the member and its client id go on the call for the route's authorization and limits, and
 * the body is checked against the signed hash when the route reads it.
 */
fun Application.federationIntercept(server: Server) {
    val forwarder = server.forwarder ?: return
    intercept(ApplicationCallPipeline.Plugins) {
        val signed = call.request.header(Forwardable.HEADER) ?: return@intercept
        val feature = Forwardable.featureOf(call.request.path())?.takeIf { it in server.ownRouteFeatures } ?: return@intercept
        val caller = forwarder.verify(signed, call.request.httpMethod, call.request.uri)
        val bodiless = call.request.httpMethod == HttpMethod.Get || call.request.httpMethod == HttpMethod.Delete
        if (caller == null || feature !in server.config.federation.share || (bodiless && caller.bodyHash != bodyHash(ByteArray(0)))) {
            call.respondError(HttpStatusCode.Unauthorized, "federation_unauthorized", "Not a request of a federation member this server accepts")
            finish()
            return@intercept
        }
        call.attributes.put(FederatedCaller, caller)
        if (!bodiless) call.attributes.put(SignedBodyHash, caller.bodyHash)
    }
}
