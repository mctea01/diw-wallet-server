package diw.server

import diw.wallet.core.federation.EntityStatement
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.jwkThumbprint
import diw.wallet.core.jose.publicJwk
import diw.wallet.core.jose.signJws
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.arr
import diw.wallet.core.util.long
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.util.strList
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.Url
import io.ktor.http.parseUrlEncodedParameters
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.RoutingContext
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import java.io.File

/** One entity this server vouches for as a superior (intermediate or Trust Anchor), from federation_subordinates_file. */
data class Subordinate(
    val entityId: String,
    val jwks: JsonObject,
    val metadataPolicy: JsonObject?,
    val metadata: JsonObject?,
    val constraints: JsonObject?,
    /** Entity types the subordinate serves, for the list endpoint's entity_type filter; empty means unknown. */
    val entityTypes: List<String>,
    /** Whether the subordinate has subordinates of its own, for the list endpoint's intermediate filter; null when not noted. */
    val intermediate: Boolean? = null,
)

/**
 * This server as an OpenID Federation 1.0 entity: a self-signed Entity Configuration at
 * `/.well-known/openid-federation` naming its superiors (authority_hints), its trust marks and its metadata,
 * including the `diw_wallet_server` type that binds the zkTLS signing root and the web verifier DID to the
 * federation, so a wallet that trusts the federation's Trust Anchor trusts this server without comparing the
 * fingerprint by hand. With a subordinates file it is also a superior: `/federation/fetch` signs Subordinate
 * Statements and `/federation/list` lists them, so one operator's server can anchor a federation of others.
 *
 * The specification's optional parts are off until their setting is there: issuing Trust Marks ([trustMarks]),
 * resolving other entities, historical keys and client authentication at the endpoints (DESIGN 4.1).
 */
class Federation(
    private val config: ServerConfig,
    val key: EcPrivateKey,
    /** [key]'s public JWK with its thumbprint as kid ([jwk]). */
    val publicJwk: JsonObject,
    /** The metadata of this server's own entity types, beside federation_entity. */
    private val serverMetadata: suspend () -> JsonObject,
    /** Further keys of this entity, published but not signing: the next key before a rollover, the previous one after. */
    additionalKeys: List<JsonObject> = emptyList(),
    private val clock: Clock = Clock.System,
) {
    val entityId: String = config.federationEntityId
    val kid: String = publicJwk["kid"]!!.jsonPrimitive.content
    val jwks: JsonObject = buildJsonObject { put("keys", JsonArray(published(publicJwk, additionalKeys))) }
    private val lifetime = config.federation.lifetimeHours.hours
    private val fetchEndpoint = config.publicUrl + FETCH_PATH
    private val historicalKeys = config.federation.historicalKeysFile?.let { WatchedFile(it, ::parseHistoricalKeys) }

    /** The Trust Marks this server issues, with federation_trust_marks_file. */
    val trustMarks: TrustMarkIssuer? = config.federation.trustMarksFile?.let { file -> TrustMarkIssuer(entityId, file, { typ, claims -> sign(claims, typ) }, ::everyKey, clock) }

    /** What this server asks of other entities. */
    val lookup: FederationLookup = FederationLookup(config, this, clock)
    private val clients = FederationClients(entityId, lookup::keysOf, clock)

    /** The endpoints this server serves. */
    val endpoints: List<FederationEndpoint> = FederationEndpoint.entries.filter {
        when (it) {
            FederationEndpoint.FETCH, FederationEndpoint.LIST -> config.federation.subordinatesFile != null
            FederationEndpoint.RESOLVE -> config.federation.resolve
            FederationEndpoint.TRUST_MARK, FederationEndpoint.TRUST_MARK_STATUS, FederationEndpoint.TRUST_MARK_LIST -> trustMarks != null
            FederationEndpoint.HISTORICAL_KEYS -> historicalKeys != null
        }
    }

    /** Whether clients may authenticate at [endpoint], and whether they must. */
    fun authenticates(endpoint: FederationEndpoint): Boolean = endpoint.id in config.federation.clientAuth || requiresAuthentication(endpoint)
    fun requiresAuthentication(endpoint: FederationEndpoint): Boolean = endpoint.id in config.federation.clientAuthRequired

    suspend fun authenticate(assertion: String, address: String): String = clients.authenticate(assertion, address)

    private val subordinatesFile = config.federation.subordinatesFile
    @Volatile private var loaded: Pair<Long, List<Subordinate>>? = null

    /** The subordinates, re-read when the file changes so an operator can enrol one without a restart. */
    fun subordinates(): List<Subordinate> {
        val file = subordinatesFile ?: return emptyList()
        val stamp = file.lastModified()
        loaded?.takeIf { it.first == stamp }?.let { return it.second }
        val list = parseSubordinates(file.readText(Charsets.UTF_8))
        loaded = stamp to list
        return list
    }

    /** Subordinates of any of [types] (all of them without a type); one that names no types is always listed. */
    fun list(types: List<String>): List<String> =
        subordinates().filter { s -> types.isEmpty() || s.entityTypes.isEmpty() || types.any { it in s.entityTypes } }.map { it.entityId }

    val isSuperior: Boolean get() = subordinatesFile != null

    /** Whether the subordinates file says of each subordinate if it is an intermediate, so the list can be filtered by it. */
    fun knowsIntermediates(): Boolean = subordinates().all { it.intermediate != null }

    fun intermediates(): Set<String> = subordinates().filter { it.intermediate == true }.map { it.entityId }.toSet()

    /** The keys this server's past and present signatures verify with, without those reported as compromised. */
    private fun everyKey(): List<JsonObject> {
        val retired = historicalKeys?.get().orEmpty()
        val compromised = retired.filter { it.obj("revoked")?.str("reason") == COMPROMISED }.mapNotNull { it.str("kid") }
        return (jwks.arr("keys").orEmpty().map { it as JsonObject } + retired).filter { it.str("kid") !in compromised }
    }

    /** The Entity Configuration (section 3.1 and 9). */
    suspend fun configuration(): String {
        val now = clock.now().epochSeconds
        val claims = buildJsonObject {
            put("iss", entityId)
            put("sub", entityId)
            put("iat", now)
            put("exp", now + lifetime.inWholeSeconds)
            put("jwks", jwks)
            if (config.federation.authorityHints.isNotEmpty()) putJsonArray("authority_hints") { config.federation.authorityHints.forEach { add(JsonPrimitive(it)) } }
            put("metadata", buildJsonObject {
                put("federation_entity", buildJsonObject {
                    put("organization_name", config.federation.organizationName ?: config.verifierName)
                    put("homepage_uri", config.publicUrl)
                    endpoints.forEach { put(it.parameter, config.publicUrl + it.path) }
                    endpoints.filter { authenticates(it) }.forEach { e ->
                        putJsonArray(e.parameter + "_auth_methods") {
                            if (!requiresAuthentication(e)) add(JsonPrimitive("none"))
                            add(JsonPrimitive(FederationClients.METHOD))
                        }
                    }
                    if (endpoints.any { authenticates(it) }) {
                        putJsonArray("endpoint_auth_signing_alg_values_supported") { FederationClients.ALGORITHMS.forEach { add(JsonPrimitive(it)) } }
                    }
                })
                serverMetadata().forEach { (type, value) -> put(type, value) }
            })
            if (config.federation.trustAnchorHints.isNotEmpty()) putJsonArray("trust_anchor_hints") { config.federation.trustAnchorHints.forEach { add(JsonPrimitive(it)) } }
            val marks = config.federation.trustMarks.associateBy { trustMarkType(it) ?: "unknown" } + lookup.heldMarks() + trustMarks?.own().orEmpty()
            if (marks.isNotEmpty()) {
                putJsonArray("trust_marks") {
                    marks.forEach { (type, jwt) ->
                        add(buildJsonObject {
                            put("trust_mark_type", type)
                            put("trust_mark", jwt)
                        })
                    }
                }
            }
            trustMarks?.let { t ->
                t.issuersClaim(trustAnchor = config.federation.authorityHints.isEmpty()).takeIf { it.isNotEmpty() }?.let { put("trust_mark_issuers", it) }
                t.registry.owners.takeIf { it.isNotEmpty() }?.let { put("trust_mark_owners", it) }
            }
        }
        return sign(claims)
    }

    /** A Subordinate Statement about [sub] (section 3.1, 8.1.1), or null when [sub] is not enrolled. */
    suspend fun statementAbout(sub: String): String? {
        val s = subordinates().firstOrNull { it.entityId == sub } ?: return null
        val now = clock.now().epochSeconds
        val claims = buildJsonObject {
            put("iss", entityId)
            put("sub", s.entityId)
            put("iat", now)
            put("exp", now + lifetime.inWholeSeconds)
            put("jwks", s.jwks)
            s.metadataPolicy?.let { put("metadata_policy", it) }
            s.metadata?.let { put("metadata", it) }
            s.constraints?.let { put("constraints", it) }
            put("source_endpoint", fetchEndpoint)
        }
        return sign(claims)
    }

    private suspend fun sign(claims: JsonObject, type: String = STATEMENT_TYPE, chain: List<String>? = null): String {
        val header = buildJsonObject {
            put("alg", algorithm(key.publicKey))
            put("typ", type)
            put("kid", kid)
            chain?.let { c -> putJsonArray("trust_chain") { c.forEach { add(JsonPrimitive(it)) } } }
        }
        return signJws(header, claims, AsymmetricKey.anonymous(key))
    }

    /**
     * A signed resolve response (section 8.3.2) about [sub]; [client] is the entity that authenticated, if one did.
     * With federation_trust_chain the header carries this server's own chain to the same anchor.
     */
    suspend fun resolve(sub: String, trustAnchors: List<String>, types: List<String>, client: String?, address: String): String {
        val claims = lookup.resolve(sub, trustAnchors, types, address)
        val anchor = claims.strList("trust_chain").lastOrNull()?.let { EntityStatement.parse(it).sub }
        val chain = if (config.federation.trustChain && anchor != null) lookup.ownChain(anchor) else null
        return sign(if (client == null) claims else JsonObject(claims + ("aud" to JsonPrimitive(client))), FederationResolver.RESOLVE_RESPONSE_TYPE, chain)
    }

    /** The keys this server no longer signs with, as a signed JWK Set (section 8.7.2). */
    suspend fun historicalKeySet(): String? = historicalKeys?.get()?.let { keys ->
        sign(buildJsonObject { put("iss", entityId); put("iat", clock.now().epochSeconds); put("keys", JsonArray(keys)) }, FederationResolver.JWK_SET_TYPE)
    }

    /** A client assertion for [audience]'s federation endpoints (section 8.8). */
    suspend fun clientAssertion(audience: String): String {
        val now = clock.now().epochSeconds
        return sign(buildJsonObject {
            put("iss", entityId)
            put("sub", entityId)
            put("aud", audience)
            put("iat", now)
            put("exp", now + 60)
            put("jti", java.util.UUID.randomUUID().toString())
        }, "JWT")
    }

    /**
     * This server's own answer to a request a lookup is about to make to it: its Entity Configuration, a Subordinate
     * Statement or the status of a mark. A server need not reach itself at its public address. Null for other URLs.
     */
    internal suspend fun answer(url: String, trustMark: String?): String? {
        val address = url.substringBefore('?')
        return when {
            trustMark != null -> trustMarks?.takeIf { address == config.publicUrl + FederationEndpoint.TRUST_MARK_STATUS.path }?.status(trustMark)
            address == entityId + CONFIGURATION_PATH -> configuration()
            address == fetchEndpoint -> statementAbout(Url(url).parameters["sub"].orEmpty()) ?: throw ProtocolException("invalid_trust_chain", "$entityId has no such subordinate")
            else -> null
        }
    }

    companion object {
        const val CONFIGURATION_PATH = "/.well-known/openid-federation"
        const val FETCH_PATH = "/federation/fetch"
        const val LIST_PATH = "/federation/list"
        const val STATEMENT_TYPE = "entity-statement+jwt"
        /** The entity type naming this server's signing root, web verifier DID and features. */
        const val SERVER_TYPE = "diw_wallet_server"
        /** The historical key reason (section 8.7.3) that voids what the key signed. */
        const val COMPROMISED = "compromised"
        val REVOCATION_REASONS = listOf("unspecified", COMPROMISED, "superseded")

        /** [signing] and then [additional], each key once. */
        fun published(signing: JsonObject, additional: List<JsonObject>): List<JsonObject> = (listOf(signing) + additional).distinctBy { it["kid"] }

        suspend fun jwk(key: EcPublicKey): JsonObject {
            val base = publicJwk(key.toJwk())
            return JsonObject(base + mapOf("kid" to JsonPrimitive(jwkThumbprint(base)), "use" to JsonPrimitive("sig"), "alg" to JsonPrimitive(algorithm(key))))
        }

        /** The JOSE algorithm [key] signs with, from the wallet's table. */
        private fun algorithm(key: EcPublicKey): String = requireNotNull(KeyAlgorithm.of(key)) { "Not a key for signatures: ${key.curve}" }.jose

        private val PRIVATE = Regex("-----BEGIN (EC )?PRIVATE KEY-----[\\s\\S]+?-----END (EC )?PRIVATE KEY-----")
        private val PUBLIC = Regex("-----BEGIN PUBLIC KEY-----[\\s\\S]+?-----END PUBLIC KEY-----")

        /** The private key PEM followed by the public key PEM, the form [parseKey] reads. */
        fun pem(key: EcPrivateKey): String = pemText(key.toPem(), key.publicKey.toPem())

        fun parseKey(text: String): EcPrivateKey {
            val public = PUBLIC.find(text)?.value?.let { EcPublicKey.fromPem(it) } ?: throw IllegalArgumentException("No public key in the federation key")
            return PRIVATE.find(text)?.value?.let { EcPrivateKey.fromPem(it, public) } ?: throw IllegalArgumentException("No private key in the federation key")
        }

        /** The federation key from the settings, the file, or (with signing_generate) a new one written to the file. */
        suspend fun loadKey(config: ServerConfig): EcPrivateKey {
            config.federation.keyPem?.let { return parseKey(it) }
            val file = config.federation.keyFile ?: File(config.dataDir, "federation.pem")
            if (file.isFile) return parseKey(file.readText())
            require(config.signingGenerate) { "Federation key not found: ${file.path} (run diw-server keygen ${file.path} ${config.publicUrl} federation)" }
            return Crypto.createEcPrivateKey(EcCurve.P256).also { writePrivateFile(file, pem(it)) }
        }

        /** The public keys of federation_additional_key_pem and federation_additional_key_file; private keys there are not read. */
        suspend fun loadAdditionalKeys(config: ServerConfig): List<JsonObject> {
            val texts = listOfNotNull(
                config.federation.additionalKeyPem?.let { "federation_additional_key_pem" to it },
                config.federation.additionalKeyFile?.let { file ->
                    require(file.isFile) { "federation_additional_key_file not found: ${file.path}" }
                    "federation_additional_key_file" to file.readText()
                },
            )
            return texts.flatMap { (setting, text) ->
                val keys = PUBLIC.findAll(text).map { EcPublicKey.fromPem(it.value) }.toList()
                require(keys.isNotEmpty()) { "$setting has no public key" }
                require(keys.all { it.curve == EcCurve.P256 }) { "$setting must hold P-256 keys" }
                keys.map { jwk(it) }
            }
        }

        suspend fun createKey(): EcPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)

        private fun trustMarkType(jwt: String): String? = runCatching {
            val payload = java.util.Base64.getUrlDecoder().decode(jwt.split('.')[1].trimEnd('='))
            val o = Json.parseToJsonElement(payload.decodeToString()) as JsonObject
            (o["trust_mark_type"] ?: o["id"])?.jsonPrimitive?.content
        }.getOrNull()

        /**
         * `{"subordinates": [{"entity_id", "jwks", "metadata_policy"?, "metadata"?, "constraints"?, "entity_types"?}],
         * "metadata_policy"?, "constraints"?}`: top-level policy and constraints apply to entries without their own.
         */
        fun parseSubordinates(text: String): List<Subordinate> {
            val root = Json.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("The subordinates file is not a JSON object")
            val defaultPolicy = root["metadata_policy"] as? JsonObject
            val defaultConstraints = root["constraints"] as? JsonObject
            val entries = root["subordinates"] as? JsonArray ?: throw IllegalArgumentException("The subordinates file needs a subordinates array")
            return entries.map { e ->
                val o = e as? JsonObject ?: throw IllegalArgumentException("A subordinate is not an object")
                val id = (o["entity_id"] as? JsonPrimitive)?.content ?: throw IllegalArgumentException("A subordinate has no entity_id")
                val jwks = o["jwks"] as? JsonObject ?: throw IllegalArgumentException("Subordinate $id has no jwks")
                val keys = jwks["keys"] as? JsonArray
                require(keys != null && keys.isNotEmpty()) { "Subordinate $id has no keys" }
                // Only public members are ever published.
                val publicKeys = buildJsonObject { put("keys", JsonArray(keys.map { publicJwk(it as JsonObject) })) }
                Subordinate(
                    entityId = id.trimEnd('/'),
                    jwks = publicKeys,
                    metadataPolicy = o["metadata_policy"] as? JsonObject ?: defaultPolicy,
                    metadata = o["metadata"] as? JsonObject,
                    constraints = o["constraints"] as? JsonObject ?: defaultConstraints,
                    entityTypes = (o["entity_types"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty(),
                    intermediate = (o["intermediate"] as? JsonPrimitive)?.booleanOrNull,
                )
            }
        }

        /** `{"keys": [JWK with kid, exp, iat? and revoked?: {"revoked_at", "reason"?}]}`, each key as `diw-server federation-retire` prints it. */
        fun parseHistoricalKeys(text: String): List<JsonObject> {
            val root = Json.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("not a JSON object")
            return (root.arr("keys") ?: throw IllegalArgumentException("no keys array")).map { value ->
                val k = value as? JsonObject ?: throw IllegalArgumentException("a key is not an object")
                val kid = k.str("kid") ?: throw IllegalArgumentException("a key has no kid")
                require(k.long("exp") != null) { "the key $kid has no exp" }
                k["revoked"]?.let { require((it as? JsonObject)?.long("revoked_at") != null) { "revoked of the key $kid needs revoked_at" } }
                runCatching { VerificationKey.fromJwk(k) }.getOrElse { throw IllegalArgumentException("the key $kid is not a public key", it) }
                publicJwk(k)
            }
        }

        /** A historical keys file entry for [key], retired at [now] and with a [reason] also revoked then (federation-retire). */
        suspend fun retirement(key: EcPublicKey, now: Long, reason: String?): JsonObject = JsonObject(jwk(key) + buildJsonObject {
            put("exp", now)
            reason?.let { put("revoked", buildJsonObject { put("revoked_at", now); put("reason", it) }) }
        })

        /** A Trust Mark owner's delegation to [issuer] (section 7.2.1), for the issuer's Trust Marks file. */
        suspend fun delegation(key: EcPrivateKey, owner: String, issuer: String, type: String, now: Long, expiresAt: Long?): String = signJws(
            buildJsonObject { put("alg", algorithm(key.publicKey)); put("typ", FederationResolver.DELEGATION_TYPE); put("kid", jwk(key.publicKey)["kid"]!!) },
            buildJsonObject {
                put("iss", owner)
                put("sub", issuer)
                put("trust_mark_type", type)
                put("iat", now)
                expiresAt?.let { put("exp", it) }
            },
            AsymmetricKey.anonymous(key),
        )

        /** The public key of a federation key file, or of a file with only its public part. */
        fun publicKey(text: String): EcPublicKey = PUBLIC.find(text)?.value?.let { EcPublicKey.fromPem(it) } ?: throw IllegalArgumentException("no public key")

        /** A subordinates file entry for an entity whose configuration the operator has checked (federation-enroll). */
        fun enrolment(entityId: String, keys: List<JsonObject>, types: List<String>, intermediate: Boolean? = null): JsonObject = buildJsonObject {
            put("entity_id", entityId)
            put("jwks", buildJsonObject { put("keys", JsonArray(keys.map { publicJwk(it) })) })
            put("entity_types", buildJsonArray { types.forEach { add(JsonPrimitive(it)) } })
            intermediate?.let { put("intermediate", it) }
        }
    }
}

fun Route.federationRoutes(federation: Federation) {
    get(Federation.CONFIGURATION_PATH) {
        call.respondText(federation.configuration(), ContentType("application", Federation.STATEMENT_TYPE))
    }
    // A leaf keeps saying that it has no subordinates at the two endpoints superiors have.
    if (!federation.isSuperior) listOf(Federation.FETCH_PATH, Federation.LIST_PATH).forEach { path ->
        get(path) { call.respondError(HttpStatusCode.NotFound, "not_found", "This entity has no subordinates") }
    }
    for (endpoint in federation.endpoints) {
        // The status request is a POST with or without authentication (section 8.4.1); the others take one only for it (section 8.8).
        if (endpoint != FederationEndpoint.TRUST_MARK_STATUS) get(endpoint.path) {
            call.federationAnswer {
                if (federation.requiresAuthentication(endpoint)) throw FederationError.invalidClient("Authenticate with ${FederationClients.METHOD} in a POST request")
                federationEndpoint(federation, endpoint, call.request.queryParameters, null)
            }
        }
        if (endpoint == FederationEndpoint.TRUST_MARK_STATUS || federation.authenticates(endpoint)) post(endpoint.path) {
            call.federationAnswer {
                val body = call.receiveLimited(MAX_FORM) ?: throw FederationError(HttpStatusCode.PayloadTooLarge, "invalid_request", "The request is too long")
                val form = body.parseUrlEncodedParameters()
                val assertion = form["client_assertion"]
                val client = when {
                    assertion != null && federation.authenticates(endpoint) -> {
                        if (form["client_assertion_type"] != FederationClients.ASSERTION_TYPE) throw FederationError.invalidRequest("client_assertion_type must be ${FederationClients.ASSERTION_TYPE}")
                        federation.authenticate(assertion, call.clientKey())
                    }
                    assertion != null -> throw FederationError.invalidRequest("This endpoint does not take client authentication")
                    federation.requiresAuthentication(endpoint) -> throw FederationError.invalidClient("client_assertion is required")
                    endpoint == FederationEndpoint.TRUST_MARK_STATUS -> null
                    else -> throw FederationError.invalidRequest("Use GET without client authentication")
                }
                federationEndpoint(federation, endpoint, form, client)
            }
        }
    }
}

private const val MAX_FORM = 256 * 1024

private suspend fun ApplicationCall.federationAnswer(answer: suspend () -> Pair<ContentType, String>) {
    val (type, body) = try {
        answer()
    } catch (e: FederationError) {
        return respondError(e.status, e.code, e.message.orEmpty())
    }
    respondText(body, type)
}

/** The answer of [endpoint] to a request with [parameters] from [client], the entity that authenticated if one did. */
private suspend fun RoutingContext.federationEndpoint(federation: Federation, endpoint: FederationEndpoint, parameters: Parameters, client: String?): Pair<ContentType, String> {
    fun required(name: String) = parameters[name]?.takeIf { it.isNotEmpty() } ?: throw FederationError.invalidRequest("$name is required")
    fun flag(name: String) = when (parameters[name]?.lowercase()) {
        null, "false" -> false
        "true" -> true
        else -> throw FederationError.invalidRequest("$name must be true or false")
    }
    fun ids(list: Collection<String>) = ContentType.Application.Json to JsonArray(list.map { JsonPrimitive(it) }).toString()
    fun jwt(type: String, body: String) = ContentType("application", type) to body
    return when (endpoint) {
        FederationEndpoint.FETCH -> {
            val sub = required("sub").trimEnd('/')
            if (sub == federation.entityId) throw FederationError.invalidRequest("sub is this entity")
            jwt(Federation.STATEMENT_TYPE, federation.statementAbout(sub) ?: throw FederationError.notFound("Unknown subordinate"))
        }
        FederationEndpoint.LIST -> {
            // A filter this server has no data for is refused, not ignored (section 8.2.1).
            fun unsupported(name: String): Nothing = throw FederationError(HttpStatusCode.BadRequest, "unsupported_parameter", "$name is not supported")
            val marks = federation.trustMarks
            if (marks == null) listOf("trust_marked", "trust_mark_type").firstOrNull { it in parameters }?.let { unsupported(it) }
            if ("intermediate" in parameters && !federation.knowsIntermediates()) unsupported("intermediate")
            val marked = parameters["trust_mark_type"]?.let { marks!!.marked(it) } ?: if (flag("trust_marked")) marks!!.marked(null) else null
            val intermediates = if (flag("intermediate")) federation.intermediates() else null
            ids(federation.list(parameters.getAll("entity_type").orEmpty()).filter { (marked == null || it in marked) && (intermediates == null || it in intermediates) })
        }
        FederationEndpoint.RESOLVE -> {
            val sub = required("sub").trimEnd('/')
            required("trust_anchor")
            jwt(FederationResolver.RESOLVE_RESPONSE_TYPE,
                federation.resolve(sub, parameters.getAll("trust_anchor").orEmpty(), parameters.getAll("entity_type").orEmpty(), client, call.clientKey()))
        }
        FederationEndpoint.TRUST_MARK -> jwt(FederationResolver.TRUST_MARK_TYPE,
            federation.trustMarks!!.mark(required("trust_mark_type"), required("sub").trimEnd('/')) ?: throw FederationError.notFound("The entity does not have this Trust Mark"))
        FederationEndpoint.TRUST_MARK_STATUS -> jwt(FederationResolver.STATUS_RESPONSE_TYPE,
            federation.trustMarks!!.status(required("trust_mark")) ?: throw FederationError.notFound("This server did not issue the Trust Mark"))
        FederationEndpoint.TRUST_MARK_LIST -> {
            val marked = federation.trustMarks!!.marked(required("trust_mark_type"))
            ids(parameters["sub"]?.trimEnd('/')?.let { sub -> marked.filter { it == sub } } ?: marked)
        }
        FederationEndpoint.HISTORICAL_KEYS -> jwt(FederationResolver.JWK_SET_TYPE, federation.historicalKeySet()!!)
    }
}
