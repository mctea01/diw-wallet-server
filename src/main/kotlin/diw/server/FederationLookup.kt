package diw.server

import diw.wallet.core.federation.EntityStatement
import diw.wallet.core.federation.FederationAnchor
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.federation.ResolvedEntity
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.publicJwk
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.arr
import diw.wallet.core.util.isAcceptableEndpoint
import diw.wallet.core.util.long
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.util.strList
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.request.forms.prepareForm
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.HttpStatement
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import io.ktor.http.parameters
import io.ktor.utils.io.readRemaining
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readByteArray
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.slf4j.LoggerFactory
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/** An error of a federation endpoint (OpenID Federation 1.0 section 8.9). */
class FederationError(val status: HttpStatusCode, val code: String, message: String) : Exception(message) {
    companion object {
        fun invalidRequest(message: String) = FederationError(HttpStatusCode.BadRequest, "invalid_request", message)
        fun notFound(message: String) = FederationError(HttpStatusCode.NotFound, "not_found", message)
        fun invalidClient(message: String) = FederationError(HttpStatusCode.Unauthorized, "invalid_client", message)
    }
}

/**
 * What this server asks of other federation entities: Trust Chains for the resolve endpoint, for requests it signs
 * (trust_chain) and for clients that authenticate, and its own Trust Marks from their issuers. A chain is trusted only
 * up to the anchors of federation_anchors_file, and to this server itself when it is a Trust Anchor. Strangers can make
 * the resolve endpoint fetch addresses, so each lookup is limited in number and time and reaches public hosts only.
 */
class FederationLookup internal constructor(
    private val config: ServerConfig,
    private val federation: Federation,
    private val clock: Clock,
) {
    private val settings = config.federation
    /** A server published on loopback is a local test: other test servers on this machine are reachable then. */
    private val local = Url(config.publicUrl).let { it.protocol.name == "http" && it.host in LOOPBACK_HOSTS }
    private val http = HttpClient(Java) {
        expectSuccess = false
        followRedirects = false
        install(HttpTimeout) { requestTimeoutMillis = 5_000; connectTimeoutMillis = 3_000 }
    }
    private val anchorsFile = settings.anchorsFile?.let { WatchedFile(it, ::parseAnchors) }
    private val allowance = WindowAllowance(settings.resolvePerAddress, settings.resolveTotal, 1.hours) { clock.now() }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** The anchors chains may end at; this server's own keys count when it has no superior. */
    fun anchors(): List<FederationAnchor> {
        val own = if (settings.authorityHints.isNotEmpty()) null
            else FederationAnchor(federation.entityId, federation.jwks.toString(), federation.entityId, "user", addedAt = 0)
        return listOfNotNull(own) + anchorsFile?.get().orEmpty().filter { it.entityId != own?.entityId }
    }

    /** A resolver for one lookup, which makes at most [MAX_REQUESTS] requests. */
    private fun resolver(): FederationResolver {
        val requests = AtomicInteger()
        return FederationResolver(http, { anchors() }, local, clock, askAnchors = false, answer = { url, trustMark ->
            federation.answer(url, trustMark) ?: run {
                if (requests.incrementAndGet() > MAX_REQUESTS) throw ProtocolException("invalid_trust_chain", "The federation needs more than $MAX_REQUESTS requests")
                if (!reachable(url)) throw ProtocolException("invalid_trust_chain", "$url is not a public address")
                null
            }
        })
    }

    /** Hosts the operator named, which may be on a private network. */
    private fun namedHosts(): Set<String> =
        (settings.authorityHints + federation.subordinates().map { it.entityId } + anchorsFile?.get().orEmpty().map { it.entityId } + settings.trustMarkSources.map { it.issuer })
            .mapNotNull { runCatching { Url(it).host }.getOrNull() }.toSet()

    private suspend fun reachable(url: String): Boolean {
        val host = Url(url).host
        if (host in namedHosts()) return true
        val addresses = withContext(Dispatchers.IO) { runCatching { InetAddress.getAllByName(host.removeSurrounding("[", "]")).toList() }.getOrDefault(emptyList()) }
        return addresses.isNotEmpty() && addresses.all { isPublic(it) || local && it.isLoopbackAddress }
    }

    private data class Question(val sub: String, val anchors: List<String>, val types: List<String>)

    /** An answer kept until [until]: the claims of a resolve response, or the error. */
    private class Kept(val until: Long, val claims: JsonObject?, val error: FederationError?)

    private val answers = object : LinkedHashMap<Question, Kept>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Question, Kept>): Boolean = size > MAX_ANSWERS
    }

    /**
     * The claims of a resolve response (section 8.3.2) about [sub] under one of [trustAnchors], with the metadata of
     * [types] (all without any). Answers are kept a short while, and only new ones count against [address].
     */
    suspend fun resolve(sub: String, trustAnchors: List<String>, types: List<String>, address: String): JsonObject {
        if (!isAcceptableEndpoint(sub, local)) throw FederationError.invalidRequest("sub is not an Entity Identifier")
        val known = anchors().map { it.entityId }
        val wanted = trustAnchors.map { it.trimEnd('/') }.filter { it in known }.distinct()
        if (wanted.isEmpty()) throw FederationError(HttpStatusCode.NotFound, "invalid_trust_anchor", "This server does not resolve to that Trust Anchor")
        val question = Question(sub, wanted.sorted(), types.distinct().sorted())
        val now = clock.now().epochSeconds
        synchronized(answers) { answers[question] }?.takeIf { it.until > now }?.let { return it.claims ?: throw it.error!! }
        admit(address)
        val kept = try {
            val claims = withTimeoutOrNull(RESOLVE_TIMEOUT) { claims(sub, wanted, types) }
                ?: throw FederationError(HttpStatusCode.ServiceUnavailable, "temporarily_unavailable", "The federation did not answer in time")
            Kept(minOf(claims.long("exp")!!, now + ANSWER_SECONDS), claims, null)
        } catch (e: FederationError) {
            Kept(now + ERROR_SECONDS, null, e)
        }
        synchronized(answers) { answers[question] = kept }
        return kept.claims ?: throw kept.error!!
    }

    private fun admit(address: String) {
        if (allowance.admit(address) != Admission.OK) throw FederationError(HttpStatusCode.TooManyRequests, "temporarily_unavailable", "Too many requests")
    }

    private suspend fun claims(sub: String, anchorIds: List<String>, types: List<String>): JsonObject {
        val resolver = resolver()
        val resolved = try {
            resolver.resolveEntity(sub, anchorIds)
        } catch (e: ProtocolException) {
            throw FederationError(HttpStatusCode.BadRequest, "invalid_trust_chain", e.message ?: "The Trust Chain cannot be validated")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw FederationError(HttpStatusCode.NotFound, "invalid_subject", "The Entity Configuration of $sub cannot be read")
        }
        val metadata = try {
            resolved.entityTypes.filter { types.isEmpty() || it in types }.mapNotNull { t -> resolved.metadataOf(t)?.let { t to it } }.toMap()
        } catch (e: ProtocolException) {
            throw FederationError(HttpStatusCode.BadRequest, "invalid_metadata", e.message ?: "The metadata conflicts with the policies")
        }
        val marks = resolver.verifiedTrustMarks(resolved)
        val expiry = (listOf(expiry(resolved)) + marks.mapNotNull { it.expiresAt }).min()
        return buildJsonObject {
            put("iss", federation.entityId)
            put("sub", sub)
            put("iat", clock.now().epochSeconds)
            put("exp", expiry)
            put("metadata", JsonObject(metadata))
            putJsonArray("trust_chain") { resolved.fullChain.forEach { add(it) } }
            if (marks.isNotEmpty()) putJsonArray("trust_marks") {
                marks.forEach { add(buildJsonObject { put("trust_mark_type", it.type); put("trust_mark", it.jwt) }) }
            }
        }
    }

    private fun expiry(resolved: ResolvedEntity): Long = resolved.fullChain.minOf { EntityStatement.parse(it).exp }

    private val chains = ConcurrentHashMap<String, Pair<Long, List<String>?>>()
    private val chainLock = Mutex()

    /**
     * This server's own Trust Chain to [anchorId], or to any of its anchors, for the trust_chain header (section 4.3).
     * Null when none can be made now: what it would accompany goes without it, and the superiors are asked again later.
     */
    suspend fun ownChain(anchorId: String? = null): List<String>? {
        val key = anchorId.orEmpty()
        fun fresh() = chains[key]?.takeIf { it.first > clock.now().epochSeconds }
        fresh()?.let { return it.second }
        return chainLock.withLock {
            fresh()?.let { return@withLock it.second }
            val now = clock.now().epochSeconds
            val resolved = withTimeoutOrNull(CHAIN_TIMEOUT) {
                try {
                    resolver().resolveEntity(federation.entityId, anchorId?.let { listOf(it) })
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    log.warn("federation: no Trust Chain for this server: {}", e.message)
                    null
                }
            }
            val until = if (resolved == null) now + ERROR_SECONDS else minOf(now + CHAIN_SECONDS, now + (expiry(resolved) - now) / 2)
            chains[key] = until to resolved?.fullChain
            resolved?.fullChain
        }
    }

    private val clientKeys = ConcurrentHashMap<String, Pair<Long, List<JsonObject>>>()

    /** The federation keys of [entityId], a subordinate or an entity with a Trust Chain to a known anchor; empty for a stranger. */
    suspend fun keysOf(entityId: String, address: String): List<JsonObject> {
        federation.subordinates().firstOrNull { it.entityId == entityId }?.let { s -> return s.jwks.arr("keys").orEmpty().mapNotNull { it as? JsonObject } }
        if (!isAcceptableEndpoint(entityId, local) || anchors().isEmpty()) return emptyList()
        val now = clock.now().epochSeconds
        clientKeys[entityId]?.takeIf { it.first > now }?.let { return it.second }
        admit(address)
        val resolved = withTimeoutOrNull(RESOLVE_TIMEOUT) {
            try {
                resolver().resolveEntity(entityId)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                null
            }
        } ?: return emptyList()
        if (clientKeys.size >= MAX_ANSWERS) clientKeys.clear()
        clientKeys[entityId] = minOf(resolved.expiresAt, now + ANSWER_SECONDS) to resolved.leafKeys
        return resolved.leafKeys
    }

    /** A mark another entity issued to this server, and when to ask for a new one. */
    private class Held(val jwt: String?, val expiresAt: Long?, val refreshAt: Long)

    private val held = ConcurrentHashMap<TrustMarkSource, Held>()
    private val refreshing = AtomicBoolean()

    /**
     * The marks of federation_trust_mark_sources that hold now. Those due are fetched in the background, so an Entity
     * Configuration never waits for another entity.
     */
    fun heldMarks(): Map<String, String> {
        val now = clock.now().epochSeconds
        val due = settings.trustMarkSources.filter { s -> (held[s]?.refreshAt ?: 0) <= now }
        if (due.isNotEmpty() && refreshing.compareAndSet(false, true)) scope.launch {
            try {
                due.forEach { refresh(it) }
            } finally {
                refreshing.set(false)
            }
        }
        return settings.trustMarkSources.mapNotNull { s ->
            held[s]?.takeIf { it.jwt != null && (it.expiresAt == null || it.expiresAt > now) }?.let { s.type to it.jwt!! }
        }.toMap()
    }

    private suspend fun refresh(source: TrustMarkSource) {
        val now = clock.now().epochSeconds
        held[source] = try {
            val jwt = fetchMark(source)
            val expiresAt = jwt?.let { Jws.parse(it).payload.long("exp") }
            if (jwt == null) log.warn("federation: {} has no Trust Mark {} for this server", source.issuer, source.type)
            Held(jwt, expiresAt, if (jwt == null) now + MARK_RETRY else minOf(now + MARK_SECONDS, now + ((expiresAt ?: Long.MAX_VALUE) - now) / 2))
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            log.warn("federation: the Trust Mark {} of {} cannot be read: {}", source.type, source.issuer, e.message)
            Held(held[source]?.jwt, held[source]?.expiresAt, now + MARK_RETRY)
        }
    }

    /** This server's mark from the issuer's Trust Mark endpoint (section 8.6), checked with the issuer's keys; null when it has none. */
    private suspend fun fetchMark(source: TrustMarkSource): String? {
        val issuer = resolver().configuration(source.issuer)
        val endpoint = issuer.endpoint("federation_trust_mark_endpoint") ?: throw ProtocolException("invalid_metadata", "it has no Trust Mark endpoint")
        if (!isAcceptableEndpoint(endpoint, local)) throw ProtocolException("invalid_metadata", "its Trust Mark endpoint does not use HTTPS")
        if (!reachable(endpoint)) throw ProtocolException("invalid_metadata", "its Trust Mark endpoint is not a public address")
        val methods = issuer.metadata.obj("federation_entity")?.strList("federation_trust_mark_endpoint_auth_methods").orEmpty()
        val statement: HttpStatement = if (methods.isEmpty() || "none" in methods) {
            http.prepareGet(URLBuilder(endpoint).apply { parameters.append("trust_mark_type", source.type); parameters.append("sub", federation.entityId) }.buildString()) {
                header(HttpHeaders.Accept, "application/${FederationResolver.TRUST_MARK_TYPE}")
            }
        } else {
            val assertion = federation.clientAssertion(source.issuer)
            http.prepareForm(endpoint, parameters {
                append("trust_mark_type", source.type)
                append("sub", federation.entityId)
                append("client_assertion_type", FederationClients.ASSERTION_TYPE)
                append("client_assertion", assertion)
            })
        }
        val jwt = statement.execute { r ->
            when {
                r.status == HttpStatusCode.NotFound -> null
                r.status != HttpStatusCode.OK -> throw ProtocolException("invalid_response", "its Trust Mark endpoint answered ${r.status.value}")
                else -> limited(r)
            }
        } ?: return null
        val mark = Jws.parse(jwt)
        val claims = mark.payload
        val signed = issuer.jwks.filter { it.str("kid") == mark.kid }.any { k -> runCatching { mark.verify(VerificationKey.fromJwk(k)) }.isSuccess }
        if (mark.typ != FederationResolver.TRUST_MARK_TYPE || !signed || claims.str("iss") != source.issuer || claims.str("sub") != federation.entityId ||
            claims.str("trust_mark_type") != source.type) throw ProtocolException("invalid_response", "it returned another Trust Mark")
        return jwt
    }

    private suspend fun limited(r: HttpResponse): String {
        val bytes = r.bodyAsChannel().readRemaining(MAX_MARK + 1L).readByteArray()
        if (bytes.size > MAX_MARK) throw ProtocolException("invalid_response", "its answer is too long")
        return bytes.decodeToString().trim()
    }

    companion object {
        private val log = LoggerFactory.getLogger("diw.server.federation")
        private const val MAX_REQUESTS = 40
        private const val MAX_ANSWERS = 256
        private const val MAX_MARK = 64 * 1024
        private val RESOLVE_TIMEOUT: Duration = 20.seconds
        private val CHAIN_TIMEOUT: Duration = 4.seconds
        private const val ANSWER_SECONDS = 300L
        private const val ERROR_SECONDS = 60L
        private const val CHAIN_SECONDS = 600L
        private const val MARK_SECONDS = 86_400L
        private const val MARK_RETRY = 60L

        /** `{"anchors": [{"entity_id", "jwks"}]}`, each entry as `diw-server federation-enroll` prints it. */
        fun parseAnchors(text: String): List<FederationAnchor> {
            val root = DiwJson.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("not a JSON object")
            return (root.arr("anchors") ?: throw IllegalArgumentException("no anchors array")).map { value ->
                val o = value as? JsonObject ?: throw IllegalArgumentException("an anchor is not an object")
                val id = o.str("entity_id")?.trimEnd('/') ?: throw IllegalArgumentException("an anchor has no entity_id")
                val keys = o.obj("jwks")?.arr("keys").orEmpty().mapNotNull { it as? JsonObject }
                require(keys.isNotEmpty()) { "the anchor $id has no keys" }
                FederationAnchor(id, buildJsonObject { put("keys", JsonArray(keys.map { publicJwk(it) })) }.toString(), id, "user", addedAt = 0)
            }
        }

        private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")

        /** Whether [address] is on the public internet: no loopback, private, link-local, shared or reserved network. */
        fun isPublic(address: InetAddress): Boolean {
            if (address.isLoopbackAddress || address.isAnyLocalAddress || address.isLinkLocalAddress || address.isSiteLocalAddress || address.isMulticastAddress) return false
            val b = address.address.map { it.toInt() and 0xff }
            if (address is Inet6Address) {
                // Only 2000::/3 is assigned; 2002::/16 and 2001::/32 wrap IPv4 addresses that may be private.
                return b[0] in 0x20..0x3f && !(b[0] == 0x20 && b[1] == 0x02) && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0)
            }
            return !(b[0] == 0 || b[0] == 100 && b[1] in 64..127 || b[0] == 192 && b[1] == 0 && b[2] == 0 || b[0] == 198 && b[1] in 18..19 || b[0] >= 240)
        }
    }
}
