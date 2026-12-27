package diw.server

import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.util.long
import diw.wallet.core.util.str
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Clock

/** The federation endpoints: the name settings use, the metadata parameter that publishes them, and their path. */
enum class FederationEndpoint(val id: String, val parameter: String, val path: String) {
    FETCH("fetch", "federation_fetch_endpoint", Federation.FETCH_PATH),
    LIST("list", "federation_list_endpoint", Federation.LIST_PATH),
    RESOLVE("resolve", "federation_resolve_endpoint", "/federation/resolve"),
    TRUST_MARK_STATUS("trust_mark_status", "federation_trust_mark_status_endpoint", "/federation/trust-mark-status"),
    TRUST_MARK_LIST("trust_mark_list", "federation_trust_mark_list_endpoint", "/federation/trust-marked"),
    TRUST_MARK("trust_mark", "federation_trust_mark_endpoint", "/federation/trust-mark"),
    HISTORICAL_KEYS("historical_keys", "federation_historical_keys_endpoint", "/federation/historical-keys"),
    ;

    companion object {
        fun of(id: String): FederationEndpoint? = entries.firstOrNull { it.id == id }
    }
}

/**
 * Client authentication at the federation endpoints (OpenID Federation 1.0 section 8.8): private_key_jwt with a
 * Federation Entity Key of a subordinate or of an entity in a federation this server knows the anchor of.
 */
class FederationClients(
    private val entityId: String,
    /** The federation keys of an entity, asked for on behalf of an address. */
    private val keysOf: suspend (entityId: String, address: String) -> List<JsonObject>,
    private val clock: Clock,
) {
    /** Assertions already used, by issuer and jti, until they expire. */
    private val used = HashMap<String, Long>()

    /** The entity that signed [assertion]; an [FederationError] of invalid_client otherwise. */
    suspend fun authenticate(assertion: String, address: String): String {
        fun refuse(why: String): Nothing = throw FederationError.invalidClient(why)
        val jws = runCatching { Jws.parse(assertion).also { it.payload } }.getOrNull() ?: refuse("client_assertion is not a JWT")
        val claims = jws.payload
        // Another kind of token the entity signed, such as an Entity Statement, is not its word to this endpoint.
        if (jws.typ != null && jws.typ?.lowercase() !in TYPES) refuse("client_assertion is a ${jws.typ}")
        if (jws.alg !in ALGORITHMS) refuse("client_assertion uses ${jws.alg}")
        val client = claims.str("iss") ?: refuse("client_assertion has no iss")
        if (claims.str("sub") != client) refuse("iss and sub of client_assertion differ")
        val audience = when (val aud = claims["aud"]) {
            is JsonArray -> aud.map { (it as? JsonPrimitive)?.contentOrNull }
            is JsonPrimitive -> listOf(aud.contentOrNull)
            else -> emptyList()
        }
        if (audience != listOf(entityId)) refuse("client_assertion must be for $entityId alone")
        val now = clock.now().epochSeconds
        val exp = claims.long("exp") ?: refuse("client_assertion has no exp")
        if (exp <= now - SKEW) refuse("client_assertion has expired")
        if (exp > now + MAX_LIFETIME) refuse("client_assertion is valid for more than ${MAX_LIFETIME / 60} minutes")
        listOf("iat", "nbf").forEach { c -> claims.long(c)?.let { if (it > now + SKEW) refuse("client_assertion is not yet valid") } }
        val jti = claims.str("jti")?.takeIf { it.length <= 256 } ?: refuse("client_assertion has no jti")
        val keys = keysOf(client, address).filter { jws.kid == null || it.str("kid") == jws.kid }
        if (keys.none { k -> runCatching { jws.verify(VerificationKey.fromJwk(k)) }.isSuccess }) refuse("$client is not a known federation entity or did not sign client_assertion")
        synchronized(used) {
            used.values.removeIf { it <= now - SKEW }
            if (used.size >= MAX_USED) throw FederationError(HttpStatusCode.ServiceUnavailable, "temporarily_unavailable", "Too many authenticated requests")
            if (used.putIfAbsent("$client $jti", exp) != null) refuse("client_assertion was already used")
        }
        return client
    }

    companion object {
        const val ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        const val METHOD = "private_key_jwt"
        val ALGORITHMS = KeyAlgorithm.verifiableJoseNames
        private val TYPES = setOf("jwt", "client-authentication+jwt")
        private const val SKEW = 60L
        private const val MAX_LIFETIME = 600L
        private const val MAX_USED = 10_000
    }
}
