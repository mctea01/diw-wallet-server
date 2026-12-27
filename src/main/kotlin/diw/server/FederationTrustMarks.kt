package diw.server

import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.arr
import diw.wallet.core.util.long
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.slf4j.LoggerFactory
import java.io.File
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/**
 * A settings file read again when it changes. The first read must succeed, so a mistake stops the start; a later
 * mistake is logged and the last good content stays in use.
 */
internal class WatchedFile<T>(private val file: File, private val parse: (String) -> T) {
    private var stamp: Pair<Long, Long> = file.lastModified() to file.length()
    private var content: T = read()

    @Synchronized
    fun get(): T {
        val now = file.lastModified() to file.length()
        if (now == stamp) return content
        stamp = now
        try {
            content = read()
        } catch (e: Exception) {
            log.warn("{} cannot be used, the previous content stays: {}", file.path, e.message)
        }
        return content
    }

    private fun read(): T = try {
        parse(file.readText(Charsets.UTF_8))
    } catch (e: Exception) {
        throw IllegalArgumentException("${file.path}: ${e.message}", e)
    }

    private companion object {
        val log = LoggerFactory.getLogger("diw.server.federation")
    }
}

/** A type of Trust Mark this server issues; [delegation] is its owner's word for that when another entity owns the type. */
data class TrustMarkType(val id: String, val logoUri: String?, val ref: String?, val lifetime: Duration, val delegation: String?)

/** A Trust Mark granted to [entityId]; [expiresAt] ends it early. */
data class TrustMarkGrant(val type: String, val entityId: String, val revoked: Boolean, val expiresAt: Long?)

/**
 * federation_trust_marks_file: the Trust Marks this server issues and, for a Trust Anchor, who may issue which types
 * ([issuers]) and who owns them ([owners]).
 *
 * `{"types": {"<type>": {"logo_uri"?, "ref"?, "lifetime_hours"?, "delegation"?}}, "issued": [{"trust_mark_type",
 * "entity_id", "revoked"?, "expires_at"?}], "trust_mark_issuers"?: {"<type>": ["<entity id>"]},
 * "trust_mark_owners"?: {"<type>": {"sub", "jwks"}}}`; expires_at is seconds since 1970 or an ISO 8601 time.
 */
data class TrustMarkRegistry(
    val types: Map<String, TrustMarkType>,
    val grants: List<TrustMarkGrant>,
    val issuers: Map<String, List<String>>,
    val owners: JsonObject,
) {
    fun grant(type: String, entityId: String): TrustMarkGrant? = grants.firstOrNull { it.type == type && it.entityId == entityId }

    companion object {
        const val DEFAULT_LIFETIME_HOURS = 720L

        fun parse(text: String): TrustMarkRegistry {
            val root = DiwJson.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("not a JSON object")
            val types = root.obj("types").orEmpty().mapValues { (id, value) ->
                val o = value as? JsonObject ?: throw IllegalArgumentException("Trust Mark type $id is not an object")
                val hours = o["lifetime_hours"]?.let { (it as? JsonPrimitive)?.longOrNull ?: throw IllegalArgumentException("lifetime_hours of $id must be a number") } ?: DEFAULT_LIFETIME_HOURS
                require(hours in 1..87_600) { "lifetime_hours of $id must be between 1 and 87600" }
                val delegation = o.str("delegation")
                if (delegation != null) {
                    val claims = runCatching { Jws.parse(delegation).takeIf { it.typ == FederationResolver.DELEGATION_TYPE }?.payload }.getOrNull()
                    require(claims?.str("trust_mark_type") == id) { "the delegation of $id is not a ${FederationResolver.DELEGATION_TYPE} for it" }
                }
                TrustMarkType(id, o.str("logo_uri"), o.str("ref"), hours.hours, delegation)
            }
            val grants = root.arr("issued").orEmpty().map { value ->
                val o = value as? JsonObject ?: throw IllegalArgumentException("an entry of issued is not an object")
                val type = o.str("trust_mark_type") ?: throw IllegalArgumentException("an entry of issued has no trust_mark_type")
                val entity = o.str("entity_id") ?: throw IllegalArgumentException("an entry of issued has no entity_id")
                require(type in types) { "issued names the type $type, which types does not define" }
                val revoked = o["revoked"]?.let { (it as? JsonPrimitive)?.booleanOrNull ?: throw IllegalArgumentException("revoked of $entity must be true or false") } ?: false
                TrustMarkGrant(type, entity.trimEnd('/'), revoked, o["expires_at"]?.let { time(it, "expires_at of $entity") })
            }
            val issuers = root.obj("trust_mark_issuers").orEmpty().mapValues { (type, value) ->
                (value as? JsonArray)?.map { (it as? JsonPrimitive)?.contentOrNull ?: throw IllegalArgumentException("trust_mark_issuers of $type must list entity identifiers") }
                    ?: throw IllegalArgumentException("trust_mark_issuers of $type must be an array")
            }
            val owners = root.obj("trust_mark_owners") ?: JsonObject(emptyMap())
            owners.forEach { (type, value) ->
                val o = value as? JsonObject
                require(o?.str("sub") != null && !o.obj("jwks")?.arr("keys").isNullOrEmpty()) { "trust_mark_owners of $type needs sub and jwks" }
            }
            return TrustMarkRegistry(types, grants, issuers, owners)
        }

        private fun time(value: JsonElement, what: String): Long {
            val p = value as? JsonPrimitive ?: throw IllegalArgumentException("$what is not a time")
            return p.longOrNull ?: runCatching { Instant.parse(p.content).epochSeconds }.getOrNull() ?: throw IllegalArgumentException("$what is not a time")
        }
    }
}

/**
 * The Trust Marks this server issues (OpenID Federation 1.0 sections 7 and 8.4 to 8.6). A mark is signed anew for each
 * request; what the file says when a mark is asked about decides its status, so removing or revoking a grant ends every
 * mark signed for it.
 */
class TrustMarkIssuer internal constructor(
    private val entityId: String,
    file: File,
    private val sign: suspend (type: String, claims: JsonObject) -> String,
    /** Every key this server's marks may be signed with: its current, announced and retired but not compromised ones. */
    private val keys: () -> List<JsonObject>,
    private val clock: Clock,
) {
    private val watched = WatchedFile(file, TrustMarkRegistry::parse)
    val registry: TrustMarkRegistry get() = watched.get()

    private fun valid(g: TrustMarkGrant): Boolean = !g.revoked && (g.expiresAt == null || g.expiresAt > clock.now().epochSeconds)

    /** The mark of [type] for [sub], or null when it has none. */
    suspend fun mark(type: String, sub: String): String? {
        val r = registry
        val grant = r.grant(type, sub)?.takeIf { valid(it) } ?: return null
        val kind = r.types.getValue(type)
        val now = clock.now().epochSeconds
        return sign(FederationResolver.TRUST_MARK_TYPE, buildJsonObject {
            put("iss", entityId)
            put("sub", grant.entityId)
            put("trust_mark_type", type)
            put("iat", now)
            put("exp", minOf(now + kind.lifetime.inWholeSeconds, grant.expiresAt ?: Long.MAX_VALUE))
            kind.logoUri?.let { put("logo_uri", it) }
            kind.ref?.let { put("ref", it) }
            kind.delegation?.let { put("delegation", it) }
        })
    }

    /** Every mark this server gave itself, as its Entity Configuration carries them. */
    suspend fun own(): Map<String, String> =
        registry.grants.filter { it.entityId == entityId }.mapNotNull { g -> mark(g.type, entityId)?.let { g.type to it } }.toMap()

    /** Entities with a valid mark of [type], or of any type without one. */
    fun marked(type: String?): Set<String> = registry.grants.filter { (type == null || it.type == type) && valid(it) }.map { it.entityId }.toSet()

    /** The signed status of [jwt] (section 8.4.2), or null for a mark this server did not issue. */
    suspend fun status(jwt: String): String? {
        val mark = runCatching { Jws.parse(jwt) }.getOrNull() ?: return null
        val claims = runCatching { mark.payload }.getOrNull() ?: return null
        if (claims.str("iss") != entityId) return null
        val now = clock.now().epochSeconds
        val status = when {
            mark.typ != FederationResolver.TRUST_MARK_TYPE || !signedHere(mark) -> "invalid"
            claims.long("exp")?.let { it <= now } == true -> "expired"
            registry.grant(claims.str("trust_mark_type").orEmpty(), claims.str("sub").orEmpty())?.let { valid(it) } == true -> "active"
            else -> "revoked"
        }
        return sign(FederationResolver.STATUS_RESPONSE_TYPE, buildJsonObject {
            put("iss", entityId)
            put("iat", now)
            put("trust_mark", jwt)
            put("status", status)
        })
    }

    private suspend fun signedHere(mark: Jws): Boolean {
        val kid = mark.kid ?: return false
        return keys().filter { it.str("kid") == kid }.any { k -> runCatching { mark.verify(VerificationKey.fromJwk(k)) }.isSuccess }
    }

    /** The trust_mark_issuers claim: what the file says and, for a Trust Anchor, this server for the types it issues. */
    fun issuersClaim(trustAnchor: Boolean): JsonObject {
        val r = registry
        val own = if (trustAnchor) r.types.keys.filter { it !in r.issuers }.associateWith { listOf(entityId) } else emptyMap()
        return JsonObject((r.issuers + own).mapValues { (_, ids) -> JsonArray(ids.map { JsonPrimitive(it) }) })
    }
}
