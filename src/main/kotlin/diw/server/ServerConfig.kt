package diw.server

import diw.wallet.core.document.sign.MobileMoicaEnvironment
import java.io.File
import java.net.URI
import java.security.MessageDigest
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/** Limits of the relay: rooms at once, a room's lifetime and traffic, one frame, and connections from one address. */
data class RelayLimits(
    val maxRooms: Int = 64,
    val lifetime: Duration = 15.minutes,
    val maxBytes: Long = 256L shl 20,
    val maxFrame: Int = 128 shl 10,
    val perAddress: Int = 8,
)

/** The Play Integrity settings of the owner's app, all platform secrets; [toString] never shows them. */
class PlayIntegrity(val cloudProject: String, val decryptionKey: String, val verificationKey: String) {
    override fun toString() = "PlayIntegrity(<set>)"
}

/**
 * Where the server runs, named by the image or unit in DIW_PLATFORM. A platform only changes defaults of the
 * deployment keys (how and where it listens and keeps data); the service settings come from the same file on every
 * platform, so a manual install and every image behave alike.
 */
enum class Platform(val id: String, val defaults: Map<String, String>) {
    HOST("host", emptyMap()),
    CONTAINER("container", mapOf("listen_host" to "0.0.0.0")),
    /** Behind Caddy on the compose network: only Caddy reaches the port. */
    COMPOSE("compose", mapOf("listen_host" to "0.0.0.0", "trust_forwarded" to "true")),
    /** Google's front end terminates TLS and sets X-Forwarded-For; the disk does not survive a restart. */
    CLOUD_RUN("cloudrun", mapOf("listen_host" to "0.0.0.0", "trust_forwarded" to "true", "data_dir" to "/tmp/diw-server", "signing_generate" to "false")),
    /** The Worker in front replaces X-Forwarded-For with CF-Connecting-IP; the disk does not survive a restart. */
    CLOUDFLARE("cloudflare", mapOf("listen_host" to "0.0.0.0", "trust_forwarded" to "true", "data_dir" to "/tmp/diw-server", "signing_generate" to "false"));

    companion object {
        fun of(id: String?): Platform = if (id.isNullOrBlank()) HOST else
            entries.firstOrNull { it.id == id.trim().lowercase() } ?: throw IllegalArgumentException("Unknown DIW_PLATFORM: $id (${entries.joinToString { it.id }})")
    }
}

/**
 * Server settings ([ConfigKeys] lists them all). Sources, lowest first: the platform's defaults, the settings file
 * (`DIW_CONFIG`, default `/etc/diw-server/server.conf`, or its text in `DIW_CONFIG_TEXT`), then environment variables
 * `DIW_<KEY>`. The file holds `DIW_<KEY>=value` lines (or `key=value`), so it is also a valid env file.
 */
data class ServerConfig(
    val publicUrl: String,
    val listenHost: String = "127.0.0.1",
    val listenPort: Int = 8080,
    val features: Set<String> = setOf(FEATURE_RELAY),
    val dataDir: File = File("/var/lib/diw-server"),
    /** A diw_zk library to load instead of the bundled ones; only features that need proofs load any. */
    val nativeLibrary: File? = null,
    /** Rewrite a settings file from an earlier version at start ([ConfigUpgrade]); false leaves it as is. */
    val configUpgrade: Boolean = true,
    val relay: RelayLimits = RelayLimits(),
    val bondsAge: BondsAgeLimits = BondsAgeLimits(),
    /** Verify Bonds age proofs here (needs the native library and about 450 MB of verifying keys); otherwise relay only. */
    val bondsAgeVerify: Boolean = false,
    val verifier: VerifierLimits = VerifierLimits(),
    /** The verifier's name on the holder's consent screen. */
    val verifierName: String = DEFAULT_VERIFIER_NAME,
    /** When set, creating a verification needs this code (the page asks for it); otherwise anyone may use the page. */
    val verifierAccessToken: String? = null,
    /** Where the verifier's signing key is kept; its DID changes when the key does. */
    val verifierKeyDir: File? = null,
    val zkTls: ZkTlsLimits = ZkTlsLimits(),
    /** SHA-256 of the tokens that may create zkTLS sessions; required with the zktls feature. */
    val zkTlsTokenHashes: List<ByteArray> = emptyList(),
    /** A local template pack to offer instead of the project's release (for an offline host). */
    val zkTlsTemplatesFile: File? = null,
    /** Public keys (PEM) accepted for template packs besides the project's release key. */
    val zkTlsTemplateKeysFile: File? = null,
    /** Extra server roots (PEM) accepted for proved pages, for an intranet or test host. */
    val zkTlsExtraRootsFile: File? = null,
    /** The PEM file holding the key that signs zkTLS requests and receipts, and its chain; null keeps it in the data directory. */
    val signingKeyFile: File? = null,
    /** Make keys that are missing; off when keys come from a mounted secret. */
    val signingGenerate: Boolean = true,
    /** The signing file's contents, from a platform secret in DIW_SIGNING_KEY_PEM; wins over [signingKeyFile]. */
    val signingKeyPem: String? = null,
    /** The web verifier's key (private then public PEM), from a platform secret; wins over [verifierKeyDir]. */
    val verifierKeyPem: String? = null,
    /** The standard verifier's X.509 key and chain (private key then leaf and root), from a platform secret. */
    val verifierX509Pem: String? = null,
    /** Extra issuer roots (PEM) the standard verifier trusts. */
    val verifierAnchorsFile: File? = null,
    /**
     * Verifies zero-knowledge proofs on the web verifier with the native library (zkPDF evidence, zkPassport answers)
     * and offers the page's browser check of them; off keeps the verifier free of the native library.
     */
    val verifierZk: Boolean = false,
    /** The SP account for mobile citizen certificate signing (twfido): its service, its AES key and which service hosts. */
    val twFidoEnvironment: MobileMoicaEnvironment = MobileMoicaEnvironment.PRODUCTION,
    val twFidoServiceId: String? = null,
    val twFidoAesKey: String? = null,
    /** SHA-256 of the tokens that may ask for a signature; required with the twfido feature. */
    val twFidoTokenHashes: List<ByteArray> = emptyList(),
    val twFido: TwFidoLimits = TwFidoLimits(),
    /** The project OPRF key (a BabyJubJub scalar, from a platform secret); required with the oprf feature. */
    val oprfKey: String? = null,
    /** The key's id, published with its public half; change it when the key is rotated. */
    val oprfKeyId: String = "1",
    /** SHA-256 of the tokens that may ask for an evaluation; defaults to the zkTLS tokens. */
    val oprfTokenHashes: List<ByteArray> = emptyList(),
    val oprf: OprfLimits = OprfLimits(),
    /** The Play Integrity settings of the owner's app (platform secrets); required with the play-integrity feature. */
    val playIntegrity: PlayIntegrity? = null,
    /** The package name the Play Integrity tokens must be for. */
    val playIntegrityPackage: String = DEFAULT_PACKAGE,
    /** SHA-256 of the tokens that may use Play Integrity; defaults to the zkTLS tokens. */
    val playIntegrityTokenHashes: List<ByteArray> = emptyList(),
    /** Whether any wallet may use Play Integrity without a token (only for [playIntegrityPackage], within the limits). */
    val playIntegrityPublic: Boolean = false,
    /** A server with public Play Integrity this one passes wallets' requests to, instead of keys of its own. */
    val playIntegrityUpstream: String? = null,
    val playIntegrityLimits: IntegrityLimits = IntegrityLimits(),
    /** SHA-256 of the tokens that may open OpenID4VP mailbox sessions; defaults to the zkTLS tokens. */
    val oid4vpTokenHashes: List<ByteArray> = emptyList(),
    val oid4vp: MailboxLimits = MailboxLimits(),
    /** SHA-256 of the tokens that may send passport data for proving; defaults to the zkTLS tokens. */
    val zkPassportTokenHashes: List<ByteArray> = emptyList(),
    /** Jobs that may wait behind the one being proved. */
    val zkPassportQueue: Int = 2,
    /** Set by diw-server prover: wallets pair by QR code instead of holding a token (DESIGN 3.10). */
    val pairing: Boolean = false,
    /** Ethereum nodes for zkPassport's registries (mainnet, Sepolia); null uses the wallet core's public ones. */
    val zkPassportRpc: String? = null,
    val zkPassportSepoliaRpc: String? = null,
    /** SHA-256 of the tokens that may send PDF pages for proving; defaults to the zkPassport prover's tokens. */
    val zkPdfTokenHashes: List<ByteArray> = emptyList(),
    /** Read by the bundled Caddy configuration only; kept so the one settings file serves both. */
    val acmeEmail: String? = null,
    val federation: FederationSettings = FederationSettings(),
    /**
     * Take the client address from the reverse proxy's forwarded headers. Defaults to on only when listening on the
     * loopback interface; a container platform sets it because its port is reachable only from the proxy.
     */
    val trustForwarded: Boolean = listenHost == "127.0.0.1" || listenHost == "::1" || listenHost == "localhost",
    /** Where the effective value of each key came from (default, platform, file, environment), for `diw-server config`. */
    val sources: Map<String, String> = emptyMap(),
    val platform: Platform = Platform.HOST,
) {
    /** This server's Entity Identifier in an OpenID Federation. */
    val federationEntityId: String get() = federation.entityId ?: publicUrl

    /**
     * The effective value of every key in canonical form, secrets shown only as set. Two deployments with the same
     * service settings print the same values whatever file layout, order or platform they used.
     */
    fun effective(): Map<String, String?> {
        fun hex(list: List<ByteArray>) = list.map { b -> b.joinToString("") { "%02x".format(it) } }.sorted().joinToString(",").ifEmpty { null }
        fun secret(v: String?) = if (v.isNullOrEmpty()) null else SECRET_SET
        val m = linkedMapOf<String, String?>(
            "public_url" to publicUrl,
            "features" to features.sorted().joinToString(","),
            "acme_email" to acmeEmail,
            "listen_host" to listenHost,
            "listen_port" to listenPort.toString(),
            "data_dir" to dataDir.path,
            "trust_forwarded" to trustForwarded.toString(),
            "native_library" to nativeLibrary?.path,
            "config_upgrade" to if (configUpgrade) "auto" else "off",
            "relay_max_rooms" to relay.maxRooms.toString(),
            "relay_lifetime_minutes" to relay.lifetime.inWholeMinutes.toString(),
            "relay_max_mb" to (relay.maxBytes shr 20).toString(),
            "relay_max_frame_kb" to (relay.maxFrame shr 10).toString(),
            "relay_per_address" to relay.perAddress.toString(),
            "zktls_token_sha256" to hex(zkTlsTokenHashes),
            "zktls_max_sessions" to zkTls.maxSessions.toString(),
            "zktls_per_address" to zkTls.perAddress.toString(),
            "zktls_concurrent" to zkTls.concurrent.toString(),
            "zktls_templates_file" to zkTlsTemplatesFile?.path,
            "zktls_template_keys_file" to zkTlsTemplateKeysFile?.path,
            "zktls_extra_roots_file" to zkTlsExtraRootsFile?.path,
            "signing_key_file" to signingKeyFile?.path,
            "signing_key_pem" to secret(signingKeyPem),
            "signing_generate" to signingGenerate.toString(),
            "verifier_name" to verifierName,
            "verifier_access_token" to secret(verifierAccessToken),
            "verifier_key_dir" to verifierKeyDir?.path,
            "verifier_key_pem" to secret(verifierKeyPem),
            "verifier_x509_pem" to secret(verifierX509Pem),
            "verifier_anchors_file" to verifierAnchorsFile?.path,
            "verifier_zk" to verifierZk.toString(),
            "verifier_max_sessions" to verifier.maxSessions.toString(),
            "verifier_per_address" to verifier.perAddress.toString(),
            "bonds_age_max_sessions" to bondsAge.maxSessions.toString(),
            "bonds_age_per_address" to bondsAge.perAddress.toString(),
            "bonds_age_verify" to bondsAgeVerify.toString(),
            "twfido_environment" to twFidoEnvironment.name.lowercase(),
            "twfido_service_id" to twFidoServiceId,
            "twfido_aes_key" to secret(twFidoAesKey),
            "twfido_token_sha256" to hex(twFidoTokenHashes),
            "twfido_max_sessions" to twFido.maxSessions.toString(),
            "twfido_per_address" to twFido.perAddress.toString(),
            "twfido_per_id" to twFido.perId.toString(),
            "federation_entity_id" to federationEntityId,
            "federation_authority_hints" to federation.authorityHints.joinToString(",").ifEmpty { null },
            "federation_trust_anchor_hints" to federation.trustAnchorHints.joinToString(",").ifEmpty { null },
            "federation_trust_marks" to federation.trustMarks.joinToString(",").ifEmpty { null },
            "federation_trust_mark_sources" to federation.trustMarkSources.joinToString(",") { "${it.issuer} ${it.type}" }.ifEmpty { null },
            "federation_organization_name" to (federation.organizationName ?: verifierName),
            "federation_key_file" to federation.keyFile?.path,
            "federation_key_pem" to secret(federation.keyPem),
            "federation_additional_key_file" to federation.additionalKeyFile?.path,
            "federation_additional_key_pem" to secret(federation.additionalKeyPem),
            "federation_subordinates_file" to federation.subordinatesFile?.path,
            "federation_lifetime_hours" to federation.lifetimeHours.toString(),
            "federation_trust_marks_file" to federation.trustMarksFile?.path,
            "federation_historical_keys_file" to federation.historicalKeysFile?.path,
            "federation_anchors_file" to federation.anchorsFile?.path,
            "federation_trust_chain" to federation.trustChain.toString(),
            "federation_resolve" to federation.resolve.toString(),
            "federation_resolve_per_address" to federation.resolvePerAddress.toString(),
            "federation_resolve_total" to federation.resolveTotal.toString(),
            "federation_client_auth" to federation.clientAuth.sorted().joinToString(",").ifEmpty { null },
            "federation_client_auth_required" to federation.clientAuthRequired.sorted().joinToString(",").ifEmpty { null },
            "federation_forward" to federation.forward.sorted().joinToString(",").ifEmpty { null },
            "federation_forward_anchors" to federation.forwardAnchors.joinToString(",").ifEmpty { null },
            "federation_share" to federation.share.sorted().joinToString(",").ifEmpty { null },
            "federation_forward_order" to federation.order,
            "oprf_key" to secret(oprfKey),
            "oprf_key_id" to oprfKeyId,
            "oprf_token_sha256" to hex(oprfTokenHashes),
            "oprf_per_address" to oprf.perAddress.toString(),
            "oprf_total" to oprf.total.toString(),
            "play_integrity_cloud_project" to secret(playIntegrity?.cloudProject),
            "play_integrity_decryption_key" to secret(playIntegrity?.decryptionKey),
            "play_integrity_verification_key" to secret(playIntegrity?.verificationKey),
            "play_integrity_package" to playIntegrityPackage,
            "play_integrity_token_sha256" to hex(playIntegrityTokenHashes),
            "play_integrity_public" to playIntegrityPublic.toString(),
            "play_integrity_upstream" to playIntegrityUpstream,
            "play_integrity_per_address" to playIntegrityLimits.perAddress.toString(),
            "play_integrity_total" to playIntegrityLimits.total.toString(),
            "oid4vp_token_sha256" to hex(oid4vpTokenHashes),
            "oid4vp_max_sessions" to oid4vp.maxSessions.toString(),
            "oid4vp_per_address" to oid4vp.perAddress.toString(),
            "oid4vp_max_stored_mb" to (oid4vp.maxStoredBytes shr 20).toString(),
            "zkpassport_token_sha256" to hex(zkPassportTokenHashes),
            "zkpassport_queue" to zkPassportQueue.toString(),
            "zkpassport_rpc" to zkPassportRpc,
            "zkpassport_sepolia_rpc" to zkPassportSepoliaRpc,
            "zkpdf_token_sha256" to hex(zkPdfTokenHashes),
        )
        check(m.keys == ConfigKeys.names) { "effective() and ConfigKeys disagree: ${(m.keys - ConfigKeys.names) + (ConfigKeys.names - m.keys)}" }
        return m
    }

    /**
     * SHA-256 over the service settings (deployment keys and secret values left out): equal on every deployment that
     * runs the same settings, so `/info` and `diw-server config` show at a glance whether two installs agree.
     */
    fun settingsDigest(): String {
        val canonical = effective().filterKeys { ConfigKeys.get(it)?.deployment != true }.entries
            .sortedBy { it.key }.joinToString("\n") { "${it.key}=${it.value ?: ""}" }
        return MessageDigest.getInstance("SHA-256").digest(canonical.encodeToByteArray()).joinToString("") { "%02x".format(it) }
    }

    companion object {
        const val FEATURE_RELAY = "relay"
        const val FEATURE_BONDS_AGE = "bonds-age"
        const val FEATURE_VERIFIER = "verifier"
        const val FEATURE_ZKTLS = "zktls"
        const val FEATURE_TWFIDO = "twfido"
        const val FEATURE_FEDERATION = "federation"
        const val FEATURE_OPRF = "oprf"
        const val FEATURE_ZKPASSPORT = "zkpassport"
        const val FEATURE_ZKPDF = "zkpdf"
        const val FEATURE_OID4VP = "oid4vp"
        const val FEATURE_PLAY_INTEGRITY = "play-integrity"
        /** Features whose stateless endpoints federation members can answer for each other (DESIGN 4.2). */
        /** Verifying UltraHonk proofs for other members; it exists only in the federation settings, not in features. */
        const val FEATURE_ZK_VERIFY = "zk-verify"
        val FORWARDABLE_FEATURES = setOf(FEATURE_PLAY_INTEGRITY, FEATURE_OPRF, FEATURE_ZKPASSPORT, FEATURE_BONDS_AGE, FEATURE_ZK_VERIFY)
        val FEATURES = setOf(
            FEATURE_RELAY, FEATURE_BONDS_AGE, FEATURE_VERIFIER, FEATURE_ZKTLS, FEATURE_TWFIDO, FEATURE_FEDERATION, FEATURE_OPRF,
            FEATURE_ZKPASSPORT, FEATURE_ZKPDF, FEATURE_OID4VP, FEATURE_PLAY_INTEGRITY,
        )
        const val DEFAULT_FILE = "/etc/diw-server/server.conf"
        const val DEFAULT_PACKAGE = "diw.wallet.app"
        const val DEFAULT_VERIFIER_NAME = "DIW 網頁查驗"
        const val SECRET_SET = "<set>"
        val KEYS: Set<String> get() = ConfigKeys.names
        private val HEX64 = Regex("^[0-9a-fA-F]{64}$")
        private val WHITESPACE = Regex("\\s+")
        private val SETTING_NAME = Regex("^[a-z][a-z0-9_]{0,47}$")
        private val KEY_ID = Regex("^[0-9A-Za-z._-]{1,32}$")

        /**
         * Reads one settings file: `DIW_<KEY>=value` or `key=value` lines, `#` comments, an optional `export ` and
         * optional surrounding quotes, as docker compose and systemd read env files. Unknown keys are an error; a key in
         * [renamed] is read under its new name.
         */
        fun parseFile(text: String, origin: String, renamed: Map<String, String> = ConfigKeys.renamed): Map<String, String> {
            val values = LinkedHashMap<String, String>()
            text.removePrefix("﻿").lineSequence().forEachIndexed { index, raw ->
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
                val body = line.removePrefix("export ").trimStart()
                val eq = body.indexOf('=')
                require(eq > 0) { "$origin line ${index + 1}: expected KEY=value" }
                val name = body.substring(0, eq).trim().let { if (it.startsWith("DIW_", ignoreCase = true)) it.substring(4) else it }.lowercase()
                    .let { renamed[it] ?: it }
                // Not a name at all is most likely a broken line of a key: never repeat it.
                require(SETTING_NAME.matches(name)) { "$origin line ${index + 1}: expected KEY=value (a key's PEM goes on one line, \\n for its line breaks)" }
                require(name in ConfigKeys.names) {
                    "Unknown setting: $name ($origin line ${index + 1}); fix the name, or move settings this version does not read out of the way with diw-server config-upgrade"
                }
                var value = body.substring(eq + 1).trim()
                if (value.length >= 2 && (value.first() == '"' && value.last() == '"' || value.first() == '\'' && value.last() == '\'')) {
                    value = value.substring(1, value.length - 1)
                }
                values[name] = value
            }
            return values
        }

        fun load(env: Map<String, String> = System.getenv()): ServerConfig {
            val platform = Platform.of(env["DIW_PLATFORM"])
            val values = LinkedHashMap<String, String>()
            val sources = HashMap<String, String>()
            platform.defaults.forEach { (k, v) -> values[k] = v; sources[k] = "platform ${platform.id}" }
            val text = env["DIW_CONFIG_TEXT"]?.takeIf { it.isNotBlank() }
            val named = env["DIW_CONFIG"]?.takeIf { it.isNotBlank() }
            if (text != null) {
                parseFile(text, "DIW_CONFIG_TEXT").forEach { (k, v) -> values[k] = v; sources[k] = "DIW_CONFIG_TEXT" }
            } else {
                val file = File(named ?: DEFAULT_FILE)
                if (file.isFile) {
                    parseFile(file.readText(Charsets.UTF_8), file.path).forEach { (k, v) -> values[k] = v; sources[k] = file.path }
                } else if (named != null) {
                    throw IllegalArgumentException("Config file not found: ${file.path}")
                }
            }
            // A renamed key's old variable still counts; its new name, set below, wins.
            ConfigKeys.renamed.forEach { (old, new) ->
                env["DIW_" + old.uppercase()]?.let { values[new] = it.trim(); sources[new] = "environment (DIW_${old.uppercase()})" }
            }
            // Only known keys: other DIW_ variables (the wallet build's, the start script's DIW_SERVER_OPTS) are not settings.
            ConfigKeys.all.forEach { key -> env[key.env]?.let { values[key.name] = it.trim(); sources[key.name] = "environment" } }
            // Cloud Run and similar platforms name the port to listen on in PORT.
            if ("listen_port" !in values) env["PORT"]?.takeIf { it.isNotBlank() }?.let { values["listen_port"] = it.trim(); sources["listen_port"] = "PORT" }
            return from(values).copy(sources = sources, platform = platform)
        }

        /** [pairing] is set by `diw-server prover` only (DESIGN 3.10): wallets pair by QR code instead of a token. */
        fun from(values: Map<String, String>, pairing: Boolean = false): ServerConfig {
            values.keys.firstOrNull { it !in ConfigKeys.names }?.let { throw IllegalArgumentException("Unknown setting: $it") }
            fun str(key: String): String? = values[key]?.trim()?.takeIf { it.isNotEmpty() }
            fun int(key: String, default: Int, range: IntRange): Int {
                val v = str(key) ?: return default
                val n = v.toIntOrNull() ?: throw IllegalArgumentException("$key must be a number")
                require(n in range) { "$key must be between ${range.first} and ${range.last}" }
                return n
            }
            fun bool(key: String, default: Boolean): Boolean = when (str(key)?.lowercase()) {
                null -> default
                "true" -> true
                "false" -> false
                else -> throw IllegalArgumentException("$key must be true or false")
            }
            fun list(key: String) = str(key)?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
            fun hashes(key: String) = list(key).map { h ->
                require(HEX64.matches(h)) { "$key must list SHA-256 hashes in hex (64 characters each)" }
                h.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            }
            fun httpsUrl(key: String, v: String): String {
                val u = runCatching { URI(v) }.getOrNull()
                require(u != null && u.scheme in setOf("https", "http") && !u.host.isNullOrEmpty() && u.query == null && u.fragment == null) {
                    "$key must be an http(s) URL without a query"
                }
                return v.trimEnd('/')
            }
            val publicUrl = httpsUrl("public_url", str("public_url")
                ?: throw IllegalArgumentException("public_url is required (for example https://diw.example.org)"))
            val features = str("features")?.let { list("features").map { it.lowercase() }.toSet() } ?: setOf(FEATURE_RELAY)
            require(features.isNotEmpty()) { "features must name at least one feature" }
            (features - FEATURES).firstOrNull()?.let { throw IllegalArgumentException("Unknown feature: $it") }
            val listenHost = str("listen_host") ?: "127.0.0.1"
            val tokenHashes = hashes("zktls_token_sha256")
            require(FEATURE_ZKTLS !in features || tokenHashes.isNotEmpty() || pairing) {
                "The zktls feature needs zktls_token_sha256 (diw-server hash-token prints it)"
            }
            // The wallet sends one token to its server, so the zkTLS tokens are the default.
            val twFidoTokens = hashes("twfido_token_sha256").ifEmpty { tokenHashes }
            val twFidoServiceId = str("twfido_service_id")
            val twFidoAesKey = str("twfido_aes_key")
            val twFidoEnvironment = when (str("twfido_environment")?.lowercase()) {
                null, "production" -> MobileMoicaEnvironment.PRODUCTION
                "uat" -> MobileMoicaEnvironment.UAT
                else -> throw IllegalArgumentException("twfido_environment must be production or uat")
            }
            if (FEATURE_TWFIDO in features) {
                require(twFidoServiceId != null && twFidoAesKey != null) { "The twfido feature needs twfido_service_id and twfido_aes_key" }
                // Checked here so a wrong key stops the start instead of failing every request; the key itself is never printed.
                val key = runCatching { java.util.Base64.getDecoder().decode(twFidoAesKey) }.getOrNull()
                require(key != null && key.size == 32) { "twfido_aes_key must be the SP's 32-byte AES key in base64" }
                require(twFidoTokens.isNotEmpty()) { "The twfido feature needs twfido_token_sha256 or zktls_token_sha256 (diw-server hash-token prints it)" }
            }
            val oprfKey = str("oprf_key")
            val oprfTokens = hashes("oprf_token_sha256").ifEmpty { tokenHashes }
            val oprfKeyId = str("oprf_key_id") ?: "1"
            require(KEY_ID.matches(oprfKeyId)) { "oprf_key_id must be 1 to 32 letters, digits, dots, dashes or underscores" }
            if (FEATURE_OPRF in features) {
                // Checked here so a wrong key stops the start; the key itself is never printed.
                require(oprfKey != null && OprfHost.validKey(oprfKey)) { "The oprf feature needs oprf_key (diw-server oprf-keygen prints one)" }
                require(oprfTokens.isNotEmpty()) { "The oprf feature needs oprf_token_sha256 or zktls_token_sha256 (diw-server hash-token prints it)" }
            }
            val integrityTokens = hashes("play_integrity_token_sha256").ifEmpty { tokenHashes }
            val integrityPackage = str("play_integrity_package") ?: DEFAULT_PACKAGE
            val integrityPublic = bool("play_integrity_public", false)
            require(IntegrityHost.validPackage(integrityPackage)) { "play_integrity_package must be an Android package name" }
            val integrity = if (FEATURE_PLAY_INTEGRITY !in features) null else {
                // Checked here so a wrong value stops the start; the values themselves are never printed.
                val project = str("play_integrity_cloud_project")
                val decryption = str("play_integrity_decryption_key")
                val verification = str("play_integrity_verification_key")
                require(project != null && IntegrityHost.validProject(project)) { "The play-integrity feature needs play_integrity_cloud_project (the Cloud project number)" }
                require(decryption != null && IntegrityHost.decryptionKey(decryption) != null) {
                    "The play-integrity feature needs play_integrity_decryption_key (Play Console response decryption key, base64)"
                }
                require(verification != null && IntegrityHost.verificationKey(verification) != null) {
                    "The play-integrity feature needs play_integrity_verification_key (Play Console response verification key, base64)"
                }
                require(integrityPublic || integrityTokens.isNotEmpty()) {
                    "The play-integrity feature needs play_integrity_token_sha256 or zktls_token_sha256 (diw-server hash-token prints it), or play_integrity_public=true"
                }
                PlayIntegrity(project.trim(), decryption.trim(), verification.trim())
            }
            val integrityUpstream = str("play_integrity_upstream")?.let { httpsUrl("play_integrity_upstream", it) }
            if (integrityUpstream != null) {
                require(FEATURE_PLAY_INTEGRITY !in features) { "play_integrity_upstream replaces the play-integrity feature; set one of them" }
                require(integrityUpstream != publicUrl) { "play_integrity_upstream must be another server" }
                require(integrityPublic || integrityTokens.isNotEmpty()) {
                    "play_integrity_upstream needs play_integrity_token_sha256 or zktls_token_sha256 (diw-server hash-token prints it), or play_integrity_public=true"
                }
            }
            val oid4vpTokens = hashes("oid4vp_token_sha256").ifEmpty { tokenHashes }
            if (FEATURE_OID4VP in features) {
                require(oid4vpTokens.isNotEmpty()) { "The oid4vp feature needs oid4vp_token_sha256 or zktls_token_sha256 (diw-server hash-token prints it)" }
            }
            // No fallback to zktls_token_sha256: that token may be shared with other wallets, and passport data must
            // reach only the owner's prover.
            val zkPassportTokens = hashes("zkpassport_token_sha256")
            val trustForwarded = bool("trust_forwarded", listenHost == "127.0.0.1" || listenHost == "::1" || listenHost == "localhost")
            if (FEATURE_ZKPASSPORT in features) {
                // Pairing lets wallets in with a one-time QR code instead (DESIGN 3.10).
                require(zkPassportTokens.isNotEmpty() || pairing) {
                    "The zkpassport feature needs zkpassport_token_sha256 (diw-server hash-token prints it)"
                }
                require(zkPassportTokens.none { t -> tokenHashes.any { it.contentEquals(t) } }) {
                    "zkpassport_token_sha256 must differ from zktls_token_sha256, which may be shared with other wallets"
                }
            }
            // The wallet keeps one address and token for both provers, so the zkPassport tokens stand in; never zkTLS's.
            val zkPdfTokens = hashes("zkpdf_token_sha256").ifEmpty { zkPassportTokens }
            if (FEATURE_ZKPDF in features) {
                require(zkPdfTokens.isNotEmpty() || pairing) {
                    "The zkpdf feature needs zkpdf_token_sha256 or zkpassport_token_sha256 (diw-server hash-token prints it)"
                }
                require(zkPdfTokens.none { t -> tokenHashes.any { it.contentEquals(t) } }) {
                    "zkpdf_token_sha256 must differ from zktls_token_sha256, which may be shared with other wallets"
                }
            }
            val federation = FederationSettings(
                entityId = str("federation_entity_id")?.let { httpsUrl("federation_entity_id", it) },
                authorityHints = list("federation_authority_hints").map { httpsUrl("federation_authority_hints", it) },
                trustAnchorHints = list("federation_trust_anchor_hints").map { httpsUrl("federation_trust_anchor_hints", it) },
                trustMarkSources = list("federation_trust_mark_sources").map { entry ->
                    val parts = entry.split(WHITESPACE)
                    require(parts.size == 2) { "federation_trust_mark_sources must list pairs of an issuer and a Trust Mark type, separated by a space" }
                    TrustMarkSource(httpsUrl("federation_trust_mark_sources", parts[0]), parts[1])
                },
                trustMarks = list("federation_trust_marks").onEach {
                    require(it.count { c -> c == '.' } == 2) { "federation_trust_marks must list compact JWTs" }
                },
                organizationName = str("federation_organization_name")?.filter { !it.isISOControl() }?.take(100),
                keyFile = str("federation_key_file")?.let { File(it) },
                keyPem = str("federation_key_pem")?.replace("\\n", "\n"),
                additionalKeyFile = str("federation_additional_key_file")?.let { File(it) },
                additionalKeyPem = str("federation_additional_key_pem")?.replace("\\n", "\n"),
                subordinatesFile = str("federation_subordinates_file")?.let { File(it) },
                lifetimeHours = int("federation_lifetime_hours", 24, 1..8760),
                trustMarksFile = str("federation_trust_marks_file")?.let { File(it) },
                historicalKeysFile = str("federation_historical_keys_file")?.let { File(it) },
                anchorsFile = str("federation_anchors_file")?.let { File(it) },
                trustChain = bool("federation_trust_chain", false),
                resolve = bool("federation_resolve", false),
                resolvePerAddress = int("federation_resolve_per_address", 60, 1..100_000),
                resolveTotal = int("federation_resolve_total", 1000, 1..1_000_000),
                clientAuth = list("federation_client_auth").toSet(),
                clientAuthRequired = list("federation_client_auth_required").toSet(),
                forward = list("federation_forward").toSet(),
                forwardAnchors = list("federation_forward_anchors").map { httpsUrl("federation_forward_anchors", it) },
                share = list("federation_share").toSet(),
                order = str("federation_forward_order") ?: FederationSettings.ORDER_LOCAL,
            )
            require(federation.order in FederationSettings.ORDERS) { "federation_forward_order must be one of ${FederationSettings.ORDERS.joinToString()}" }
            for ((key, names) in listOf("federation_forward" to federation.forward, "federation_share" to federation.share)) {
                val unknown = names - FORWARDABLE_FEATURES
                require(unknown.isEmpty()) { "$key lists ${unknown.joinToString()}; only ${FORWARDABLE_FEATURES.joinToString()} can be forwarded" }
                require(names.isEmpty() || FEATURE_FEDERATION in features) { "$key needs the federation feature" }
            }
            for ((key, names) in listOf("federation_client_auth" to federation.clientAuth, "federation_client_auth_required" to federation.clientAuthRequired)) {
                val unknown = names.filter { FederationEndpoint.of(it) == null }
                require(unknown.isEmpty()) { "$key lists ${unknown.joinToString()}; the endpoints are ${FederationEndpoint.entries.joinToString { it.id }}" }
            }
            if (FEATURE_FEDERATION in features) {
                for ((key, file) in listOf(
                    "federation_subordinates_file" to federation.subordinatesFile, "federation_trust_marks_file" to federation.trustMarksFile,
                    "federation_historical_keys_file" to federation.historicalKeysFile, "federation_anchors_file" to federation.anchorsFile,
                )) if (file != null) require(file.isFile) { "$key not found: ${file.path}" }
                require(federation.trustAnchorHints.isEmpty() || federation.authorityHints.isNotEmpty()) { "federation_trust_anchor_hints needs federation_authority_hints" }
                for ((key, enabled) in listOf("federation_resolve" to federation.resolve, "federation_trust_chain" to federation.trustChain)) {
                    require(!enabled || federation.authorityHints.isEmpty() || federation.anchorsFile != null) { "$key needs federation_anchors_file, the keys of the Trust Anchor above this server" }
                }
                require(federation.forward.isEmpty() || federation.anchors.isNotEmpty() || federation.subordinatesFile != null) {
                    "federation_forward needs superiors (federation_forward_anchors or federation_authority_hints) or subordinates (federation_subordinates_file)"
                }
            }
            return ServerConfig(
                publicUrl = publicUrl,
                listenHost = listenHost,
                trustForwarded = trustForwarded,
                listenPort = int("listen_port", 8080, 1..65535),
                features = features,
                dataDir = File(str("data_dir") ?: "/var/lib/diw-server"),
                nativeLibrary = str("native_library")?.let { File(it) }?.also { require(it.isFile) { "native_library not found: ${it.path}" } },
                configUpgrade = when (str("config_upgrade")?.lowercase()) {
                    null, "auto" -> true
                    "off" -> false
                    else -> throw IllegalArgumentException("config_upgrade must be auto or off")
                },
                relay = RelayLimits(
                    maxRooms = int("relay_max_rooms", 64, 1..10_000),
                    lifetime = int("relay_lifetime_minutes", 15, 1..120).minutes,
                    maxBytes = int("relay_max_mb", 256, 1..4096).toLong() shl 20,
                    maxFrame = int("relay_max_frame_kb", 128, 1..1024) shl 10,
                    perAddress = int("relay_per_address", 8, 1..1000),
                ),
                bondsAge = BondsAgeLimits(
                    maxSessions = int("bonds_age_max_sessions", 64, 1..10_000),
                    perAddress = int("bonds_age_per_address", 8, 1..1000),
                ),
                bondsAgeVerify = bool("bonds_age_verify", false),
                verifier = VerifierLimits(
                    maxSessions = int("verifier_max_sessions", 64, 1..10_000),
                    perAddress = int("verifier_per_address", 8, 1..1000),
                ),
                verifierName = str("verifier_name")?.filter { !it.isISOControl() }?.take(60)?.takeIf { it.isNotBlank() } ?: DEFAULT_VERIFIER_NAME,
                verifierAccessToken = str("verifier_access_token")?.also {
                    require(it.length >= 8) { "verifier_access_token must be at least 8 characters" }
                },
                verifierKeyDir = str("verifier_key_dir")?.let { File(it) },
                zkTls = ZkTlsLimits(
                    maxSessions = int("zktls_max_sessions", 16, 1..1000),
                    perAddress = int("zktls_per_address", 4, 1..1000),
                    concurrent = int("zktls_concurrent", 1, 1..16),
                ),
                zkTlsTokenHashes = tokenHashes,
                zkTlsTemplatesFile = str("zktls_templates_file")?.let { File(it) },
                zkTlsTemplateKeysFile = str("zktls_template_keys_file")?.let { File(it) },
                zkTlsExtraRootsFile = str("zktls_extra_roots_file")?.let { File(it) },
                signingKeyFile = str("signing_key_file")?.let { File(it) },
                signingGenerate = bool("signing_generate", true),
                // A PEM pasted on one line keeps its line breaks as \n.
                signingKeyPem = str("signing_key_pem")?.replace("\\n", "\n"),
                verifierKeyPem = str("verifier_key_pem")?.replace("\\n", "\n"),
                verifierX509Pem = str("verifier_x509_pem")?.replace("\\n", "\n"),
                verifierAnchorsFile = str("verifier_anchors_file")?.let { File(it) },
                verifierZk = bool("verifier_zk", false),
                twFidoEnvironment = twFidoEnvironment,
                twFidoServiceId = twFidoServiceId,
                twFidoAesKey = twFidoAesKey,
                twFidoTokenHashes = twFidoTokens,
                twFido = TwFidoLimits(
                    maxSessions = int("twfido_max_sessions", 16, 1..1000),
                    perAddress = int("twfido_per_address", 4, 1..1000),
                    perId = int("twfido_per_id", 2, 1..100),
                ),
                acmeEmail = str("acme_email"),
                federation = federation,
                oprfKey = oprfKey,
                oprfKeyId = oprfKeyId,
                oprfTokenHashes = oprfTokens,
                oprf = OprfLimits(
                    perAddress = int("oprf_per_address", 20, 1..10_000),
                    total = int("oprf_total", 2000, 1..1_000_000),
                ),
                playIntegrity = integrity,
                playIntegrityPackage = integrityPackage,
                playIntegrityTokenHashes = integrityTokens,
                playIntegrityPublic = integrityPublic,
                playIntegrityUpstream = integrityUpstream,
                playIntegrityLimits = IntegrityLimits(
                    perAddress = int("play_integrity_per_address", 20, 1..10_000),
                    total = int("play_integrity_total", 2000, 1..1_000_000),
                ),
                oid4vpTokenHashes = oid4vpTokens,
                oid4vp = MailboxLimits(
                    maxSessions = int("oid4vp_max_sessions", 64, 1..10_000),
                    perAddress = int("oid4vp_per_address", 8, 1..1000),
                    maxStoredBytes = int("oid4vp_max_stored_mb", 32, 1..4096).toLong() shl 20,
                ),
                zkPassportTokenHashes = zkPassportTokens,
                zkPassportQueue = int("zkpassport_queue", 2, 0..16),
                pairing = pairing,
                zkPassportRpc = str("zkpassport_rpc")?.let { httpsUrl("zkpassport_rpc", it) },
                zkPassportSepoliaRpc = str("zkpassport_sepolia_rpc")?.let { httpsUrl("zkpassport_sepolia_rpc", it) },
                zkPdfTokenHashes = zkPdfTokens,
            )
        }
    }
}

/** An entity that issues this server a Trust Mark of [type]. */
data class TrustMarkSource(val issuer: String, val type: String)

/** OpenID Federation 1.0 settings: this server's place in a federation, and its subordinates when it is a superior. */
data class FederationSettings(
    val entityId: String? = null,
    val authorityHints: List<String> = emptyList(),
    val trustMarks: List<String> = emptyList(),
    val organizationName: String? = null,
    val keyFile: File? = null,
    val keyPem: String? = null,
    /** Further keys this entity publishes without signing with them, for replacing the key (DESIGN 4.1). */
    val additionalKeyFile: File? = null,
    val additionalKeyPem: String? = null,
    val subordinatesFile: File? = null,
    val lifetimeHours: Int = 24,
    /** The Trust Anchors this server trusts, named for others (trust_anchor_hints). */
    val trustAnchorHints: List<String> = emptyList(),
    /** Trust Marks this server fetches for itself and keeps current. */
    val trustMarkSources: List<TrustMarkSource> = emptyList(),
    /** The Trust Marks this server issues ([TrustMarkRegistry]). */
    val trustMarksFile: File? = null,
    val historicalKeysFile: File? = null,
    /** Trust Anchors this server resolves chains to, for [resolve], [trustChain] and clients that authenticate. */
    val anchorsFile: File? = null,
    /** Whether requests signed as this federation entity carry its Trust Chain. */
    val trustChain: Boolean = false,
    /** Whether others may have entities resolved here. */
    val resolve: Boolean = false,
    val resolvePerAddress: Int = 60,
    val resolveTotal: Int = 1000,
    /** Endpoints ([FederationEndpoint.id]) where clients may authenticate, and those where they must. */
    val clientAuth: Set<String> = emptySet(),
    val clientAuthRequired: Set<String> = emptySet(),
    /** Features answered through the superiors first (DESIGN 4.2); here only when none answers. */
    val forward: Set<String> = emptySet(),
    /** Superiors tried in order for [forward]; empty uses [authorityHints]. */
    val forwardAnchors: List<String> = emptyList(),
    /** Features answered for other federation members, here or through a subordinate. */
    val share: Set<String> = emptySet(),
    /** Whether a feature enabled here is answered here first ([ORDER_LOCAL]) or shared among members first ([ORDER_FEDERATION]). */
    val order: String = ORDER_LOCAL,
) {
    /** The superiors forwarded requests go to, in order. */
    val anchors: List<String> get() = forwardAnchors.ifEmpty { authorityHints }

    companion object {
        const val ORDER_LOCAL = "local"
        const val ORDER_FEDERATION = "federation"
        val ORDERS = listOf(ORDER_LOCAL, ORDER_FEDERATION)
    }
}
