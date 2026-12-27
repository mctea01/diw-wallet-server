package diw.server

import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.sign.MobileMoicaCredentials
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.status.W3cStatusChecker
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.profile.twdiw.TwdiwTrustList
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.zk.LongfellowZk
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.OpenAcProfile
import diw.wallet.core.trust.BuiltInAnchors
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkTemplatePack
import org.multipaz.crypto.EcPublicKey
import diw.wallet.core.zk.ZkNativeStatus
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.FileZkAssetStore
import diw.wallet.core.zk.native.OpenAcAgeNativeVerifier
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.nativeInfo
import diw.wallet.core.zk.native.bindings.ZkCancelToken
import diw.wallet.core.zk.ZkPdfAssets
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.native.ZkPdfNativeEngine
import diw.wallet.core.zkpassport.ZkPassportProver
import diw.wallet.core.zkpassport.JvmZkPassportVerifier
import diw.wallet.core.zkpassport.ZkPassportConfig
import diw.wallet.core.zk.native.BundledZkComponent
import diw.wallet.core.zk.native.bindings.ultrahonkVerify
import diw.wallet.core.zk.native.bindings.zkpassportLegacyBackend
import diw.wallet.core.zkpassport.ZkPassportPlatformApp
import diw.wallet.core.zktls.NativeZkTlsEngine
import diw.wallet.core.zktls.ZkTlsTransport
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import diw.wallet.core.zk.native.bindings.oprfPublicKey
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.cio.CIO
import io.ktor.server.plugins.forwardedheaders.XForwardedHeaders
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.pingPeriod
import io.ktor.server.websocket.timeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlinx.serialization.json.putJsonArray
import org.slf4j.LoggerFactory
import java.io.File
import java.net.URI
import kotlin.system.exitProcess
import kotlin.time.Duration.Companion.seconds

private val log = LoggerFactory.getLogger("diw.server")

/** Version from the jar manifest; "dev" when run from the build directory. */
val serverVersion: String = ServerConfig::class.java.`package`?.implementationVersion ?: "dev"

/**
 * The issuer named in a temporary prover's zkTLS receipts (DESIGN 3.10): a name of the home network (RFC 8375) that
 * resolves nowhere, so a receipt shown to others does not carry the computer's private address.
 */
internal const val PROVER_ISSUER = "https://diw-prover.home.arpa"

/** Features whose work runs in the native library. */
private val NATIVE_FEATURES = setOf(ServerConfig.FEATURE_ZKTLS, ServerConfig.FEATURE_OPRF, ServerConfig.FEATURE_ZKPASSPORT, ServerConfig.FEATURE_ZKPDF, ServerConfig.FEATURE_PLAY_INTEGRITY)

/**
 * Loads the native library (the configured native_library, else the bundled variant that suits this host) and
 * returns what it offers; on failure logs each variant's reason and returns null.
 */
fun loadNative(config: ServerConfig): ZkNativeStatus? {
    config.nativeLibrary?.let { System.setProperty(ZkNative.LIBRARY_PROPERTY, it.absolutePath) }
    val directory = File(config.dataDir, "native").apply { mkdirs() }
    val result = loadZkNative(directory)
    if (result !is ZkResult.Ok) {
        log.warn("Native library not loaded: {}", ZkNative.loadFailure ?: "self test failed")
        return null
    }
    log.info("Native library {} ({})", ZkNative.variant ?: "android", result.value.backends.map { it.name.lowercase() }.sorted())
    return result.value
}

/**
 * Loads the native library from [directory]. JNA unpacks its own libjnidispatch.so as well, by default to /tmp,
 * which a hardened host may mount noexec ("Could not initialize class com.sun.jna.NativeLibrary"); it goes to
 * [directory] instead, which already has to allow running the library, unless jna.tmpdir is set.
 */
fun loadZkNative(directory: File): ZkResult<ZkNativeStatus> {
    if (System.getProperty("jna.tmpdir").isNullOrBlank()) System.setProperty("jna.tmpdir", directory.absolutePath)
    return ZkNative.load(directory)
}

/** What the server runs, built once from [config]. */
class Server(
    val config: ServerConfig,
    /** Replaces the native Bonds age verifier (tests). */
    ageVerifier: OpenAcAgeVerifier? = null,
    /** Replaces the TWDIW trust list and the status list check (tests). */
    didTrust: DidTrust? = null,
    checkStatus: Boolean = true,
    /** Server roots TLSNotary also accepts (tests add their target's CA). */
    private val zkTlsRoots: List<ByteArray> = emptyList(),
    /** Keys a template pack may be signed with; the project's release key unless a test signs its own pack. */
    templateKeys: List<EcPublicKey>? = null,
    /** Pretends the native library has TLSNotary (tests without it). */
    zkTlsAvailable: Boolean? = null,
    /** The TW FidO service address; tests point it at a local stand-in. */
    twFidoBaseUrl: String? = null,
    /** Replaces the zkPassport prover and its availability (tests without the native library). */
    zkPassportProving: ZkPassportProving? = null,
    zkPassportAvailable: Boolean? = null,
    /** Replaces the zkPDF prover (tests without the native library). */
    zkPdfEngine: ZkPdfEngine? = null,
    /** Replaces the native check of one UltraHonk proof for other members (tests without the native library). */
    private val proofVerifier: (suspend (ZkBrowserProof) -> Boolean?)? = null,
    /** SHA-256 of the TLS certificate diw-server prover serves, carried in its pairing codes for the wallet to pin. */
    proverCertificateSha256: ByteArray? = null,
) {
    private val http by lazy { HttpClient(Java) }
    private val didTrust: DidTrust by lazy { didTrust ?: DidTrust(listOf(TwdiwTrustList(http))) }

    val relay: Relay? = if (ServerConfig.FEATURE_RELAY in config.features) Relay(config.relay) else null

    /**
     * Whether an enabled feature proves or verifies with the native library. The others (relay, verifier without
     * verifier_zk, twfido, federation, bonds-age relaying) never load it, so they run on any host whatever its CPU or C library.
     */
    val needsNative: Boolean = config.features.any { it in NATIVE_FEATURES } ||
        (ServerConfig.FEATURE_BONDS_AGE in config.features && config.bondsAgeVerify) ||
        (ServerConfig.FEATURE_VERIFIER in config.features && config.verifierZk) || ServerConfig.FEATURE_ZK_VERIFY in config.federation.share

    private val nativeStatus = if (!needsNative) null else loadNative(config)

    private val native = nativeStatus?.backends.orEmpty()

    /** Native proof backends found at start, by name; empty when the library is absent or not needed. */
    val nativeBackends: List<String> = native.map { it.name.lowercase() }.sorted()

    /** The library variant that loaded (linux-x86_64, linux-x86_64-compat, external, ...); null when none did. */
    val nativeVariant: String? = if (needsNative) ZkNative.variant else null

    /** The server-side age verifier, set once its two verifying keys are installed. */
    @Volatile private var nativeAgeVerifier: OpenAcAgeVerifier? = ageVerifier

    val bondsAge: BondsAge? = if (ServerConfig.FEATURE_BONDS_AGE !in config.features) null else
        BondsAge(config.publicUrl, config.bondsAge, DidResolver(http), this.didTrust) { nativeAgeVerifier }

    /** Keys from zktls_template_keys_file, accepted for template packs besides the release key. */
    private val extraTemplateKeys: List<EcPublicKey> = config.zkTlsTemplateKeysFile?.let { file ->
        require(file.isFile) { "zktls_template_keys_file not found: ${file.path}" }
        Regex("-----BEGIN PUBLIC KEY-----[\\s\\S]+?-----END PUBLIC KEY-----").findAll(file.readText())
            .map { EcPublicKey.fromPem(it.value) }.toList()
            .also { require(it.isNotEmpty()) { "zktls_template_keys_file holds no public key" } }
    }.orEmpty()

    /** Roots from zktls_extra_roots_file (an intranet or test page), read once at start. */
    private val extraRoots: List<ByteArray> = config.zkTlsExtraRootsFile?.let { file ->
        require(file.isFile) { "zktls_extra_roots_file not found: ${file.path}" }
        Regex("-----BEGIN CERTIFICATE-----[\\s\\S]+?-----END CERTIFICATE-----").findAll(file.readText())
            .map { org.multipaz.crypto.X509Cert.fromPem(it.value).encoded.toByteArray() }.toList()
            .also { require(it.isNotEmpty()) { "zktls_extra_roots_file holds no certificate" } }
    }.orEmpty()

    private val verifierZkEnabled: Boolean get() = ServerConfig.FEATURE_VERIFIER in config.features && config.verifierZk

    /** Who zkTLS receipts name as their issuer: a temporary prover's own address is a private one that others could not use. */
    private val issuer = if (config.pairing) PROVER_ISSUER else config.publicUrl

    /** The key that signs zkTLS requests and receipts; only the zktls feature needs it. */
    val signing: SigningIdentity? = if (ServerConfig.FEATURE_ZKTLS !in config.features) null else runBlocking {
        SigningIdentity.load(config.signingKeyFile ?: File(config.dataDir, "signing.pem"), issuer, config.signingGenerate, config.signingKeyPem)
    }

    /** zkTLS pages and zkPDF templates of the signed pack, for zktls and for the web verifier's zkPDF checks. */
    val templates: ZkTemplates? = if (signing == null && !verifierZkEnabled) null else
        ZkTemplates(http, config.dataDir, config.zkTlsTemplatesFile, (templateKeys ?: ZkTemplatePack.trustedKeys()) + extraTemplateKeys)

    private val tlsn = zkTlsAvailable ?: (ZkBackend.TLSN in native)

    val zkTls: ZkTlsHost? = signing?.let { id ->
        ZkTlsHost(
            issuer, id, config.zkTls, { BuiltInAnchors.all.map { it.certificate.encoded.toByteArray() }.distinct() + zkTlsRoots + extraRoots }, { tlsn },
            lan = if (config.pairing) NativeZkTlsEngine(http, { listOf(URI(config.publicUrl).host) }) else null,
        )
    }

    /** Mobile citizen certificate signing with this server's SP account (the SP key never leaves the server). */
    val twFido: TwFidoHost? = if (ServerConfig.FEATURE_TWFIDO !in config.features) null else TwFidoHost(
        http, config.twFidoEnvironment, MobileMoicaCredentials(config.twFidoServiceId!!, config.twFidoAesKey!!), config.twFido,
        twFidoBaseUrl ?: config.twFidoEnvironment.baseUrl,
    )

    /** This server as an OpenID Federation entity (and superior, with a subordinates file). */
    val federation: Federation? = if (ServerConfig.FEATURE_FEDERATION !in config.features) null else
        runBlocking {
            Federation.loadKey(config).let { Federation(config, it, Federation.jwk(it.publicKey), { serverMetadata() }, Federation.loadAdditionalKeys(config)) }
        }

    /** The project OPRF (zkPassport salted identifiers); the key comes from a platform secret. */
    val oprf: OprfHost? = if (ServerConfig.FEATURE_OPRF !in config.features) null else
        OprfHost(config.oprfKey!!, config.oprfKeyId, config.oprf)

    /** Play Integrity for zkPassport's Android FaceMatch circuits; the project number and keys come from platform secrets. */
    val integrity: IntegrityHost? = config.playIntegrity?.let {
        IntegrityHost(
            IntegrityHost.decryptionKey(it.decryptionKey)!!, IntegrityHost.verificationKey(it.verificationKey)!!, it.cloudProject,
            config.playIntegrityPackage, config.playIntegrityLimits,
        )
    }

    /** The forwardable features enabled here, by name (DESIGN 4.2). */
    val localFeatures: Map<String, LocalFeature> = buildMap {
        oprf?.let { put(ServerConfig.FEATURE_OPRF, OprfFeature(it)) }
        integrity?.let { put(ServerConfig.FEATURE_PLAY_INTEGRITY, IntegrityFeature(it)) }
        config.playIntegrityUpstream?.let { put(ServerConfig.FEATURE_PLAY_INTEGRITY, UpstreamIntegrityFeature(it, config.playIntegrityLimits)) }
        // Shared with members only, and only by a server whose library has Barretenberg.
        if (ServerConfig.FEATURE_ZK_VERIFY in config.federation.share && (proofVerifier != null || ZkBackend.NOIR_ULTRAHONK in native)) {
            put(ServerConfig.FEATURE_ZK_VERIFY, ZkVerifyFeature(verify = proofVerifier ?: ::verifyProof))
        }
    }

    /** Request forwarding inside the federation, when this server forwards or shares a feature. */
    val forwarder: FederationForwarder? = federation
        ?.takeIf { config.federation.forward.isNotEmpty() || config.federation.share.isNotEmpty() }
        ?.let { FederationForwarder(config, it, ::localLoad) }

    /** Forwardable features this server runs on their own routes (DESIGN 4.2). */
    val ownRouteFeatures: Set<String> get() = buildSet {
        if (zkPassport != null) add(ServerConfig.FEATURE_ZKPASSPORT)
        if (bondsAge != null) add(ServerConfig.FEATURE_BONDS_AGE)
    }

    /** This server's own `/info` block of a forwardable [feature]; null without one. */
    suspend fun localInfo(feature: String): JsonObject? = when (feature) {
        ServerConfig.FEATURE_ZKPASSPORT -> zkPassport?.let { buildJsonObject { put("available", it.isAvailable); put("pairing", pairing != null) } }
        else -> localFeatures[feature]?.info()
    }

    /** Whether the zkPassport prover has what it proves with; a test's stand-in needs no CRS. */
    private val zkPassportReady: () -> Boolean = if (zkPassportProving != null) ({ true }) else ({ crsDirectory() != null })

    /** How busy a forwardable [feature] is here, for federation members (DESIGN 4.2); null when it does not run here. */
    fun localLoad(feature: String): FeatureLoad? = when (feature) {
        ServerConfig.FEATURE_ZKPASSPORT -> zkPassport?.let { if (it.isAvailable && zkPassportReady()) it.load() else FeatureLoad.FULL }
        ServerConfig.FEATURE_BONDS_AGE -> bondsAge?.load()
        else -> localFeatures[feature]?.load()
    }

    /**
     * The `/info` block of a forwardable [feature]: the federation's for a feature in federation_forward (so every
     * member publishes the same key), otherwise or when no member answers this server's own. A feature this server runs
     * on its own routes always answers locally, so its own block stays.
     */
    suspend fun featureInfo(feature: String): JsonObject? {
        val own = localInfo(feature)
        if (feature in ownRouteFeatures) return own
        val f = forwarder ?: return own
        return if (feature in config.federation.forward) f.infoBlock(feature) ?: own else own
    }

    /** The OpenID4VP mailbox for phone verifiers; requests and encrypted responses stay in memory. */
    val oid4vp: Oid4vpMailboxHost? = if (ServerConfig.FEATURE_OID4VP !in config.features) null else
        Oid4vpMailboxHost(config.publicUrl, config.oid4vp)

    /** The CRS both provers share, installed under the data directory at start. */
    private val zkAssets by lazy { FileZkAssetStore.bundled(File(config.dataDir, "zk-assets"), http) }

    /** The folder of the installed CRS; null until both files are installed. */
    private fun crsDirectory(): File? {
        val paths = ZkPdfAssets.CRS.map { zkAssets.path(it) ?: return null }
        return File(paths.first()).parentFile
    }

    /** Whether this process makes Barretenberg proofs, so every check in it must wait for the full CRS. */
    private val provesHere = ServerConfig.FEATURE_ZKPASSPORT in config.features || ServerConfig.FEATURE_ZKPDF in config.features

    /** One zkPassport or zkPDF proof at a time: each holds up to a few gigabytes. */
    private val proofs = Mutex()

    private val ultraHonk = zkPassportAvailable ?: (ZkBackend.NOIR_ULTRAHONK in native)

    /** Coroutines of zkPassport jobs; they outlive the request that started them. */
    val jobs = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** The trust of the standard web verifier and its zkPassport checks: built-in anchors and verifier_anchors_file. */
    internal val verifierRegistry by lazy { VerifierTrust.registry(config.verifierAnchorsFile) }

    /** Zero-knowledge checks of the web verifier (verifier_zk); zkPDF keeps the full CRS when this server also proves. */
    val verifierZk: VerifierZk? = if (!verifierZkEnabled) null else
        VerifierZk(zkAssets, { ultraHonk }, withCrs = provesHere, statementReady = { statementChecks })

    /** The native library checks everything about a zkPDF or zkPassport answer but the proofs. */
    private val statementChecks = nativeStatus?.statementChecks == true

    /**
     * The web verifier's proofs verified by a federation member (zk-verify in federation_forward), while the library
     * here has no UltraHonk; a server that has it always verifies itself.
     */
    val proofForwarding: ZkProofForwarding? = forwarder?.takeIf { verifierZk != null && !ultraHonk && statementChecks && ServerConfig.FEATURE_ZK_VERIFY in config.federation.forward }
        ?.let { ZkProofForwarding(it) }

    /** How the web verifier can check Bonds' age proofs: here, through a federation member, or (null) not at all. */
    val webAge: WebAge? get() = when {
        verifierIdentity == null -> null
        bondsAge?.serverVerification == true -> WebAge.HERE
        bondsAge == null && forwarder != null && ServerConfig.FEATURE_BONDS_AGE in config.federation.forward -> WebAge.MEMBER
        else -> null
    }

    /** Longfellow for the web verifier's mdoc proofs (`mso_mdoc_zk`); its library loads with verifier_zk only. */
    val longfellow: LongfellowZk? = if (!verifierZkEnabled) null else LongfellowZk(System.getProperty("os.name", "").orEmpty())

    /** Whether one UltraHonk proof verifies under its key; null while its Barretenberg is not ready here. */
    private suspend fun verifyProof(p: ZkBrowserProof): Boolean? = withContext(Dispatchers.IO) {
        val legacy = p.backend == ZkBrowserProof.BB5
        val crs = if (provesHere) crsDirectory() ?: return@withContext null else null
        if (!ultraHonk || (legacy && !legacyReady())) return@withContext null
        runCatching { ultrahonkVerify(legacy, p.vk ?: return@withContext null, p.proof, p.publicInputs, crs?.absolutePath) }
            .onFailure { log.warn("Proof check for a federation member failed: {}", it.javaClass.simpleName) }.getOrNull()
    }

    @Volatile private var legacyOpened = false

    /** Whether Barretenberg 5 (zkPassport circuits before 0.22.0) is open in the native library; bundled as diw_bb5. */
    private fun legacyReady(): Boolean {
        if (legacyOpened) return true
        if (!ultraHonk) return false
        val library = BundledZkComponent(File(config.dataDir, "native"), "diw_bb5").load() ?: return false
        legacyOpened = runCatching { zkpassportLegacyBackend(library) }.isSuccess
        return legacyOpened
    }

    /** The owner's zkPassport prover (DESIGN 3.9): passport data from the owner's wallet, behind the access token. */
    val zkPassport: ZkPassportHost? = if (ServerConfig.FEATURE_ZKPASSPORT !in config.features) null else ZkPassportHost(
        proving = zkPassportProving ?: run {
            val prover = ZkPassportProver(
                http, File(config.dataDir, "zkpassport-cache"),
                crsDirectory = ::crsDirectory,
                nativeReady = { ultraHonk },
            )
            ZkPassportProving { chip, job, progress ->
                proofs.withLock { ZkCancelToken().use { token ->
                    coroutineScope {
                        // Cancelling the job signals the native prover at once (it stops between circuits); the
                        // watcher ends inside this scope, so it never touches a closed token.
                        val watcher = launch {
                            try {
                                awaitCancellation()
                            } finally {
                                token.cancel()
                            }
                        }
                        try {
                            prover.prove(chip, job, token, progress)
                        } finally {
                            watcher.cancel()
                        }
                    }
                } }
            }
        },
        queue = config.zkPassportQueue,
        rpc = { dev -> if (dev) config.zkPassportSepoliaRpc else config.zkPassportRpc },
        available = { ultraHonk },
    )

    /** The owner's zkPDF prover (DESIGN 3.13), with the circuit files installed under the data directory at start. */
    val zkPdf: ZkPdfHost? = if (ServerConfig.FEATURE_ZKPDF !in config.features) null else ZkPdfHost(
        engine = zkPdfEngine ?: ZkPdfNativeEngine(zkAssets),
        install = {
            ZkPdfHost.COMPOSITIONS.flatMap { ZkPdfAssets.required(it, true) }.distinct().all { id ->
                if (zkAssets.path(id) != null) return@all true
                log.info("Installing {}", id)
                (zkAssets.download(id) { _, _ -> } is ZkResult.Ok).also { if (!it) log.warn("Could not install {}; zkPDF proofs fail until it is", id) }
            }
        },
        available = { zkPdfEngine != null || ultraHonk },
        proving = proofs,
    )

    /** One-time QR pairing for wallets on a private network (DESIGN 3.10). */
    val pairing: ProverPairing? = if (config.pairing) ProverPairing(config.publicUrl, proverCertificateSha256) else null

    /** What a wallet paired with this temporary prover can use, for the pairing's answer and the console. */
    val pairedFeatures: List<String> get() = listOfNotNull(
        ServerConfig.FEATURE_ZKPASSPORT.takeIf { zkPassport?.isAvailable == true },
        ServerConfig.FEATURE_ZKPDF.takeIf { zkPdf?.isAvailable == true },
        ServerConfig.FEATURE_ZKTLS.takeIf { zkTls != null && tlsn },
    )

    /**
     * Whether every enabled feature can run: zktls needs TLSNotary, oprf the OPRF, zkpassport and zkpdf UltraHonk and
     * play-integrity the key hash from the native library. A temporary prover offers what its library has, so one is enough.
     */
    val healthy: Boolean get() = if (config.pairing) pairedFeatures.isNotEmpty() else
        (zkTls == null || tlsn) && (oprf == null || oprf.publicKey != null) && (!provesHere || ultraHonk) &&
        (integrity == null || integrity.keyHash != null)

    private val verifierIdentity: TwdiwVerifier.Identity? = if (ServerConfig.FEATURE_VERIFIER !in config.features) null else runBlocking {
        config.verifierKeyPem?.let { TwdiwVerifier.Identity.parse(it) }
            ?: TwdiwVerifier.Identity.load(config.verifierKeyDir ?: File(config.dataDir, "verifier"))
    }

    val verifier: TwdiwVerifier? = verifierIdentity?.let { identity ->
        TwdiwVerifier(
            config.publicUrl, config.verifier, config.verifierName, identity,
            DidResolver(http), this.didTrust,
            if (checkStatus) W3cStatusChecker(http, TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), this.didTrust) else null,
        )
    }

    /** The standard verifier (OpenID4VP 1.0 with DCQL, Digital Credentials API) beside the government wallet's dialect. */
    val standardVerifier: StandardVerifier? = verifierIdentity?.let { identity ->
        // From the secret, else the signing identity the wallet already trusts (zktls), else the file (made on first
        // start); a platform without a disk gets a new one each start, which keeps the x509_san_dns client id but
        // changes x509_hash. Its root is the one /info offers, so a wallet that trusts this server trusts its requests.
        val file = File(config.verifierKeyDir ?: File(config.dataDir, "verifier"), "x509.pem")
        val x509 = config.verifierX509Pem?.let { SigningIdentity.parse(it) } ?: signing ?: runBlocking {
            if (config.signingGenerate || file.isFile) SigningIdentity.load(file, config.publicUrl, generate = true) else SigningIdentity.create(config.publicUrl)
        }
        StandardVerifier(config.publicUrl, config.verifier, x509, identity,
            VerifierTrust.presentationVerifier(http, this.didTrust, verifierRegistry, checkStatus, verifierZk?.zkPdf, longfellow?.repository),
            longfellow?.takeIf { it.unavailableReason == null }, proofForwarding,
            federation?.let { runBlocking { FederatedClient.of(it.entityId, config.verifierName, identity, x509) } },
            trustChain = { if (config.federation.trustChain) federation?.lookup?.ownChain() else null })
    }

    /**
     * zkPassport requests from the web verifier (verifier_zk), verified here with the native checker. While this
     * server also proves, verification waits for the full CRS (Barretenberg keeps the first one it gets).
     */
    val zkPassportWeb: ZkPassportWeb? = if (verifierZk == null || verifierIdentity == null) null else ZkPassportWeb(
        JvmZkPassportVerifier(
            http, File(config.dataDir, "zkpassport-cache"),
            crsDirectory = { if (provesHere) crsDirectory() else null },
            nativeReady = { ultraHonk && (!provesHere || crsDirectory() != null) },
            legacyReady = { legacyReady() },
            statementReady = { statementChecks },
        ),
        config.publicUrl, config.verifierName, config.verifier,
        config = {
            ZkPassportConfig(
                mainnetRpc = config.zkPassportRpc,
                sepoliaRpc = config.zkPassportSepoliaRpc,
                cscaAnchors = listOf(TrustEnvironment.PRODUCTION, TrustEnvironment.USER)
                    .flatMap { env -> runCatching { verifierRegistry.travelDocumentAnchors(env) }.getOrDefault(emptyList()) }
                    .map { it.encoded.toByteArray() }.distinctBy { it.toList() },
                oprfKeyHash = (oprf?.publicKey?.get("hash") as? JsonPrimitive)?.content,
                // This wallet can also answer through this server's relay (DIW extension), besides zkPassport's bridge.
                diwRelay = relay?.let { runCatching { ZkTlsTransport.relayAddress(config.publicUrl) }.getOrNull() },
            )
        },
        jobs,
        available = { ultraHonk || proofForwarding != null },
        forwarding = proofForwarding,
        platformApps = {
            featureInfo(ServerConfig.FEATURE_PLAY_INTEGRITY)?.let { block ->
                val app = (block["appId"] as? JsonPrimitive)?.content
                val hash = (block["keyHash"] as? JsonPrimitive)?.content
                if (app != null && hash != null) listOf(ZkPassportPlatformApp(app, hash)) else null
            }.orEmpty()
        },
    )

    /**
     * The root a wallet trusts for this server after the user compares its SHA-256: the zkTLS signing root, or without
     * zktls the root of the standard web verifier's certificate, so the requests either one signs are trusted.
     */
    val trustRoot: SigningIdentity? get() = signing ?: standardVerifier?.x509

    /**
     * This server's entity types in the federation: `diw_wallet_server`, what a wallet otherwise reads from /info and
     * confirms by hand, so a trusted Trust Anchor vouches for the signing root and the web verifier DID; and
     * `openid_credential_verifier` for the web verifier, whose keys the anchor vouches for in presentation requests.
     */
    fun serverMetadata(): JsonObject = buildJsonObject {
        put(Federation.SERVER_TYPE, buildJsonObject {
            put("public_url", config.publicUrl)
            putJsonArray("features") { config.features.sorted().forEach { add(JsonPrimitive(it)) } }
            trustRoot?.let { put("signing_root_sha256", it.rootSha256) }
            verifier?.let { put("verifier_did", it.did) }
            put("settings_sha256", config.settingsDigest())
            // What this server answers for other members (DESIGN 4.2); superiors route requests by it.
            if (config.federation.share.isNotEmpty()) putJsonArray("shared_features") { config.federation.share.sorted().forEach { add(JsonPrimitive(it)) } }
        })
        standardVerifier?.federated?.let { put(FederationResolver.VERIFIER, it.metadata) }
    }

    /**
     * With bonds_age_verify, installs the OpenAC verifying keys under the data directory (pinned hashes, fetched once)
     * and then verifies here; until then, or without the native library, the age verifier only relays.
     */
    fun prepare(scope: CoroutineScope) {
        templates?.start(scope)
        zkTls?.start(scope)
        twFido?.start(scope)
        oid4vp?.start(scope)
        if (zkTls != null && !tlsn) log.warn("The zktls feature is set but the native library has no TLSNotary backend")
        if (oprf != null && oprf.publicKey == null) log.warn("The oprf feature is set but the native library has no OPRF")
        if (integrity != null && integrity.keyHash == null) log.warn("The play-integrity feature is set but the native library cannot hash its key")
        verifierZk?.let { zk ->
            if (proofForwarding != null) {
                log.info("Zero-knowledge proofs of the web verifier are verified by federation members once its user agrees")
                scope.launch(Dispatchers.IO) { zk.install() }
            } else if (!ultraHonk) log.warn("verifier_zk is set but the native library has no UltraHonk; zero-knowledge proofs are not checked")
            else scope.launch(Dispatchers.IO) { zk.install() }
            if (!ZkWebAssets.available) log.warn("verifier_zk is set but this build has no browser verifiers (web/zk); the page offers no browser check")
        }
        zkPassport?.let { host ->
            host.start(scope)
            if (!ultraHonk) log.warn("The zkpassport feature is set but the native library has no UltraHonk prover")
            else scope.launch(Dispatchers.IO) {
                for (id in ZkPdfAssets.CRS) {
                    if (zkAssets.path(id) != null) continue
                    log.info("Installing {}", id)
                    if (zkAssets.download(id) { _, _ -> } !is ZkResult.Ok) log.warn("Could not install {}; zkPassport proofs fail until it is", id)
                }
            }
        }
        zkPdf?.let { host ->
            if (!host.isAvailable) log.warn("The zkpdf feature is set but the native library has no UltraHonk prover")
            // A temporary prover downloads the circuits (about 100 MB) once a wallet asks for a zkPDF proof.
            host.start(scope, installNow = !config.pairing)
        }
        if (bondsAge == null || !config.bondsAgeVerify || nativeAgeVerifier != null) return
        if (ZkBackend.OPENAC_SPARTAN2 !in native) {
            log.warn("bonds_age_verify is set but the native library has no OpenAC backend; relaying only")
            return
        }
        scope.launch(Dispatchers.IO) {
            val store = FileZkAssetStore.bundled(File(config.dataDir, "zk-assets"), http)
            // Both profiles: zkID 6.0.0 (openac-age-v2), which this wallet proves with, and Bonds' zkID 5.0.0 (openac-age-v1).
            val ready = OpenAcProfile.entries.filter { profile ->
                OpenAcAgeNativeVerifier.KEYS.map(profile::assetId).all { id ->
                    if (store.path(id) != null) return@all true
                    log.info("Installing {}", id)
                    (store.download(id) { _, _ -> } is ZkResult.Ok).also { if (!it) log.warn("Could not install {}", id) }
                }
            }
            if (ready.isEmpty()) {
                log.warn("No OpenAC verifying keys are installed; relaying only")
                return@launch
            }
            val verifier = OpenAcAgeNativeVerifier(store, File(config.dataDir, "zk-verify"))
            nativeAgeVerifier = verifier
            log.info("Bonds age proofs are verified here: {}; requests ask for package version {} at most",
                ready.joinToString { it.group }, verifier.maxPackageVersion)
        }
    }
}

fun Application.module(server: Server) {
    if (server.config.trustForwarded) install(XForwardedHeaders)
    federationIntercept(server)
    install(WebSockets) {
        maxFrameSize = server.config.relay.maxFrame.toLong() + 1024
        pingPeriod = 20.seconds
        timeout = 60.seconds
    }
    routing {
        get("/healthz") {
            if (server.healthy) call.respondText("ok", ContentType.Text.Plain, HttpStatusCode.OK)
            else call.respondText("native library without a backend an enabled feature needs", ContentType.Text.Plain, HttpStatusCode.ServiceUnavailable)
        }
        get("/info") {
            val body = buildJsonObject {
                put("name", "diw-wallet-server")
                put("version", serverVersion)
                // The address wallets are sent to; a wallet that reached /info elsewhere warns about the mismatch.
                put("publicUrl", server.config.publicUrl)
                // Forwarded features count as offered once a superior (or this server) publishes their block.
                val blocks = Forwardable.infoKeys.keys.associateWith { server.featureInfo(it) }
                val offered = server.config.features + server.localFeatures.keys +
                    server.config.federation.forward.filter { it !in Forwardable.infoKeys || blocks[it] != null }
                putJsonArray("features") { offered.sorted().forEach { add(JsonPrimitive(it)) } }
                putJsonArray("native") { server.nativeBackends.forEach { add(JsonPrimitive(it)) } }
                server.nativeVariant?.let { put("nativeVariant", it) }
                // The web verifier's DID, for registering it or recognising it on the holder's consent screen.
                server.verifier?.let { put("verifierDid", it.did) }
                // The root the wallet trusts after the user compares its SHA-256 (DESIGN 3.4).
                server.trustRoot?.let { id ->
                    put("signing", buildJsonObject {
                        put("subject", id.root.subject.name)
                        put("rootSha256", id.rootSha256)
                        put("root", id.root.toPem())
                    })
                }
                server.templates?.version?.let { put("templatesVersion", it) }
                // Which TW FidO service this server's SP account signs with; the account itself stays private.
                server.twFido?.let { put("twfido", buildJsonObject { put("environment", it.environment.name) }) }
                // The OPRF key verifiers accept salted identifiers under (its hash is the circuits' oprf_pk_hash).
                blocks[ServerConfig.FEATURE_OPRF]?.let { put("oprf", it) }
                // The app and key hash verifiers accept zkPassport's Android FaceMatch under; the key itself stays private.
                blocks[ServerConfig.FEATURE_PLAY_INTEGRITY]?.let { block ->
                    put("playIntegrity", buildJsonObject {
                        block["appId"]?.let { put("appId", it) }
                        block["keyHash"]?.let { put("keyHash", it) }
                        // Whether wallets may use it here without an access token is this server's own setting.
                        if (server.config.playIntegrityPublic) put("public", true)
                    })
                }
                // Whether this server can prove zkPassport requests for its owner's wallet (DESIGN 3.9).
                blocks[ServerConfig.FEATURE_ZKPASSPORT]?.let { block ->
                    put("zkpassport", buildJsonObject {
                        block["available"]?.let { put("available", it) }
                        // Pairing is this server's own (diw-server prover); it is never forwarded.
                        put("pairing", server.pairing != null)
                    })
                }
                // Whether this server can prove zkPDF pages for its owner's wallet (DESIGN 3.13).
                server.zkPdf?.let { put("zkpdf", buildJsonObject { put("available", it.isAvailable) }) }
                // Equal on every deployment with the same service settings (ServerConfig.settingsDigest).
                put("settingsSha256", server.config.settingsDigest())
                put("platform", server.config.platform.id)
                // The federation entity, for adding its Trust Anchor or this server in the wallet.
                server.federation?.let { f ->
                    put("federation", buildJsonObject {
                        put("entityId", f.entityId)
                        putJsonArray("authorityHints") { server.config.federation.authorityHints.forEach { add(JsonPrimitive(it)) } }
                        put("superior", f.isSuperior)
                        // What this server and the members it reaches offer (DESIGN 4.2).
                        val settings = server.config.federation
                        val c = FederationCapabilities.of(server)
                        put("forwardOrder", settings.order)
                        put("capabilities", buildJsonObject {
                            putJsonArray("local") { c.local.sorted().forEach { add(JsonPrimitive(it)) } }
                            putJsonArray("available") { c.available(settings.forward).sorted().forEach { add(JsonPrimitive(it)) } }
                            putJsonArray("shared") { c.shared(settings.share, settings.forward).sorted().forEach { add(JsonPrimitive(it)) } }
                            putJsonArray("total") { c.total.sorted().forEach { add(JsonPrimitive(it)) } }
                            putJsonArray("members") {
                                c.members.forEach { m ->
                                    add(buildJsonObject {
                                        put("entityId", m.entityId)
                                        put("role", if (m.superior) "superior" else "subordinate")
                                        putJsonArray("features") { m.features.sorted().forEach { add(JsonPrimitive(it)) } }
                                    })
                                }
                            }
                        })
                    })
                }
            }
            call.respondText(body.toString(), ContentType.Application.Json)
        }
        server.relay?.let { relayRoutes(it) }
        server.bondsAge?.let { bondsAgeRoutes(it, server.config.bondsAge, server.forwarder) }
        server.verifier?.let { verifierRoutes(it, server.standardVerifier, server.config.verifierAccessToken, server.verifierZk, server.zkPassportWeb, server.proofForwarding) { server.webAge } }
        server.zkTls?.let { zkTlsRoutes(it, server.config.zkTlsTokenHashes, server.pairing, server.jobs) }
        server.twFido?.let { twFidoRoutes(it, server.config.twFidoTokenHashes) }
        server.federation?.let { federationRoutes(it) }
        forwardableRoutes(server)
        server.oid4vp?.let { oid4vpMailboxRoutes(it, server.config.oid4vpTokenHashes) }
        server.pairing?.let { pairing -> proverPairingRoutes(pairing) { server.pairedFeatures } }
        server.zkPassport?.let { zkPassportRoutes(it, server.config.zkPassportTokenHashes, server.pairing, server.jobs, server.forwarder) }
        server.zkPdf?.let { zkPdfRoutes(it, server.config.zkPdfTokenHashes, server.pairing, server.jobs) }
    }
}

private const val USAGE = "usage: diw-server [keygen <file> <public_url> [verifier|federation] | hash-token | oprf-keygen | native-check | crypto-check | " +
    "config | config-template | config-upgrade [--check | --auto] [<file> | -] | federation-jwks | federation-enroll <entity_id> | " +
    "federation-retire <pem file> [reason] | federation-delegate <trust mark type> <issuer entity id> [days] | prover [--port <port>] [--address <ip>]]"

internal fun fail(message: String): Nothing {
    System.err.println("diw-server: $message")
    exitProcess(2)
}

private fun loadConfig(): ServerConfig = try {
    ServerConfig.load()
} catch (e: IllegalArgumentException) {
    fail(e.message ?: "invalid settings")
}

/**
 * Commands besides serving:
 * - `keygen <file> <public_url> [verifier|federation]` writes a key file for a platform secret (signing_key_pem,
 *   verifier_key_pem, federation_key_pem);
 * - `hash-token` prints the SHA-256 of stdin's first line;
 * - `oprf-keygen` prints a new OPRF key for oprf_key and, with the native OPRF, its public half;
 * - `native-check` loads the native library as a proving feature would and prints which variant runs, its
 *   backends, and why the others cannot (exit status 1 when none loads); it needs no settings file;
 * - `crypto-check` verifies a made-up travel document security object signed with each algorithm issuing states use,
 *   and an RFC 3161 time stamp, through the code that checks presented documents (exit status 1 when one fails); a
 *   native executable built without the provider's metadata fails here;
 * - `config` prints the effective settings, where each came from (secrets hidden) and the settings digest that
 *   /info also reports, to compare deployments;
 * - `config-template` prints the settings file every deployment uses (deploy/server.conf.example);
 * - `config-upgrade` rewrites a settings file from an earlier version in this version's layout, keeping its values
 *   and comments ([ConfigUpgrade.command]);
 * - `federation-jwks` prints this server's federation keys, for the superior that enrols it;
 * - `federation-enroll <entity_id>` fetches and checks a subordinate's Entity Configuration and prints the entry to
 *   add to federation_subordinates_file (or, for a Trust Anchor, federation_anchors_file) after comparing the key
 *   thumbprints with its operator;
 * - `federation-retire <pem file> [reason]` prints the federation_historical_keys_file entry of a key that no longer
 *   signs, revoked when a reason (unspecified, compromised, superseded) is given;
 * - `federation-delegate <trust mark type> <issuer entity id> [days]` prints this server's delegation to an issuer of
 *   a Trust Mark this server owns;
 * - `prover` runs a temporary zkPassport, zkPDF and zkTLS prover for wallets on this network, paired by a one-time
 *   QR code (DESIGN 3.10, ProverCommand.kt).
 */
private fun command(args: Array<String>): Boolean {
    when (args.firstOrNull()) {
        null -> return false
        "keygen" -> {
            val file = args.getOrNull(1)?.let { File(it) }
            val url = args.getOrNull(2)
            if (file == null || url == null) fail(USAGE)
            if (file.exists()) fail("${file.path} exists; remove it first")
            when (args.getOrNull(3)) {
                "verifier" -> {
                    val identity = runBlocking { TwdiwVerifier.Identity.create() }
                    writePrivateFile(file, TwdiwVerifier.Identity.pem(identity))
                    println("Wrote ${file.path}; verifier DID ${identity.did}")
                }
                "federation" -> {
                    val key = runBlocking { Federation.createKey() }
                    writePrivateFile(file, Federation.pem(key))
                    println("Wrote ${file.path}; federation key ${runBlocking { Federation.jwk(key.publicKey) }["kid"]}")
                }
                null -> {
                    val identity = runBlocking { SigningIdentity.create(url) }
                    SigningIdentity.write(file, identity)
                    println("Wrote ${file.path}; root SHA-256 ${identity.rootSha256}")
                }
                else -> fail(USAGE)
            }
        }
        "hash-token" -> {
            val token = readlnOrNull()?.trim().orEmpty()
            if (token.length < 16) fail("use a token of at least 16 characters")
            println(SigningIdentity.sha256Hex(token.encodeToByteArray()))
        }
        "oprf-keygen" -> {
            // Printed once for the platform secret; the public half is what /oprf/v1/key will show.
            val key = OprfHost.generateKey()
            println("DIW_OPRF_KEY=$key")
            // A fresh owner-only directory, so no other local user can plant the library it loads.
            val directory = java.nio.file.Files.createTempDirectory("diw-server-native").toFile().apply { deleteOnExit() }
            if (loadZkNative(directory) is ZkResult.Ok && "oprf" in nativeInfo().features) {
                println("# public key: " + oprfPublicKey(key))
            } else {
                System.err.println("diw-server: the native library has no OPRF; the public key shows at /oprf/v1/key once the server runs")
            }
        }
        "native-check" -> {
            // The settings file is optional here: only native_library matters, and DIW_NATIVE_LIBRARY works alone.
            val config = runCatching { ServerConfig.load() }.getOrNull()
            (config?.nativeLibrary?.path ?: System.getenv("DIW_NATIVE_LIBRARY")?.takeIf { it.isNotBlank() })?.let {
                System.setProperty(ZkNative.LIBRARY_PROPERTY, File(it).absolutePath)
            }
            println("host: ${System.getProperty("os.name")} ${System.getProperty("os.arch")}")
            val directory = java.nio.file.Files.createTempDirectory("diw-server-native").toFile().apply { deleteOnExit() }
            when (val result = loadZkNative(directory)) {
                is ZkResult.Ok -> {
                    println("loaded: ${ZkNative.variant ?: "android"} (crate ${result.value.version})")
                    println("backends: ${result.value.backends.map { it.name.lowercase() }.sorted().joinToString(", ").ifEmpty { "none" }}")
                    println("features: ${nativeInfo().features.sorted().joinToString(", ")}")
                }
                else -> {
                    println("loaded: none")
                    println("reason: ${ZkNative.loadFailure ?: "self test failed"}")
                    exitProcess(1)
                }
            }
        }
        "crypto-check" -> {
            val results = runBlocking { diw.wallet.core.document.CryptoSelfCheck.run() }
            results.forEach { println((if (it.passed) "ok    " else "FAILED ") + it.name + (it.detail?.let { d -> ": $d" } ?: "")) }
            if (results.any { !it.passed }) exitProcess(1)
        }
        "config" -> {
            val config = loadConfig()
            println("# platform ${config.platform.id}")
            for ((key, value) in config.effective()) {
                val source = config.sources[key] ?: "default"
                println("${ConfigKeys.get(key)!!.env}=${value ?: ""}    # $source")
            }
            println("# settings digest ${config.settingsDigest()}")
        }
        "config-template" -> print(ConfigKeys.template())
        "config-upgrade" -> ConfigUpgrade.command(args.drop(1))
        "prover" -> runProver(args.drop(1))
        "federation-jwks" -> {
            val config = loadConfig()
            if (!config.dataDir.isDirectory && !config.dataDir.mkdirs()) fail("cannot create data directory ${config.dataDir}")
            val keys = runBlocking { Federation.published(Federation.jwk(Federation.loadKey(config).publicKey), Federation.loadAdditionalKeys(config)) }
            println(buildJsonObject { put("keys", kotlinx.serialization.json.JsonArray(keys)) })
        }
        "federation-enroll" -> {
            val id = args.getOrNull(1)?.trimEnd('/') ?: fail(USAGE)
            val http = HttpClient(Java)
            try {
                val ec = runBlocking { FederationResolver(http, { emptyList() }).configuration(id) }
                ec.checkTime(kotlin.time.Clock.System.now().epochSeconds, 120)
                System.err.println("Entity Configuration of $id verified with its own keys; compare these thumbprints with its operator:")
                ec.jwks.forEach { System.err.println("  " + diw.wallet.core.jose.jwkThumbprint(it)) }
                val types = ec.metadata.keys.filter { it != "federation_entity" }
                println(Federation.enrolment(id, ec.jwks, types, intermediate = ec.fetchEndpoint != null))
            } catch (e: Exception) {
                fail("cannot read the Entity Configuration of $id: ${e.message}")
            } finally {
                http.close()
            }
        }
        "federation-retire" -> {
            val file = args.getOrNull(1)?.let { File(it) } ?: fail(USAGE)
            val reason = args.getOrNull(2)
            if (reason != null && reason !in Federation.REVOCATION_REASONS) fail("the reason is one of ${Federation.REVOCATION_REASONS.joinToString()}")
            val key = runCatching { Federation.publicKey(file.readText()) }.getOrElse { fail("cannot read a public key from ${file.path}: ${it.message}") }
            println(runBlocking { Federation.retirement(key, kotlin.time.Clock.System.now().epochSeconds, reason) })
        }
        "federation-delegate" -> {
            val type = args.getOrNull(1) ?: fail(USAGE)
            val issuer = args.getOrNull(2)?.trimEnd('/') ?: fail(USAGE)
            val days = args.getOrNull(3)?.let { d -> d.toLongOrNull()?.takeIf { it in 1..36_500 } ?: fail("days must be between 1 and 36500") }
            val config = loadConfig()
            val now = kotlin.time.Clock.System.now().epochSeconds
            println(runBlocking { Federation.delegation(Federation.loadKey(config), config.federationEntityId, issuer, type, now, days?.let { now + it * 86_400 }) })
        }
        else -> fail(USAGE)
    }
    return true
}

fun main(args: Array<String>) {
    // Command output (the settings template, verifier names) is UTF-8 whatever the locale, so Chinese never turns into ?.
    System.setOut(java.io.PrintStream(java.io.FileOutputStream(java.io.FileDescriptor.out), true, Charsets.UTF_8))
    System.setErr(java.io.PrintStream(java.io.FileOutputStream(java.io.FileDescriptor.err), true, Charsets.UTF_8))
    if (command(args)) return
    // Before reading the settings: a file from an earlier version is rewritten with the new settings listed.
    ConfigUpgrade.atStart(System.getenv())?.let { if (it.warning) log.warn(it.message) else log.info(it.message) }
    val config = loadConfig()
    if (!config.dataDir.isDirectory && !config.dataDir.mkdirs()) {
        System.err.println("diw-server: cannot create data directory ${config.dataDir}")
        exitProcess(2)
    }
    val server = try {
        Server(config)
    } catch (e: IllegalArgumentException) {
        fail(e.message ?: "invalid settings")
    }
    server.prepare(CoroutineScope(SupervisorJob()))
    log.info("diw-wallet-server {} on {}:{} for {}, features {}, native {}, platform {}, settings {}", serverVersion, config.listenHost,
        config.listenPort, config.publicUrl, config.features.sorted(), server.nativeBackends, config.platform.id, config.settingsDigest().take(12))
    // Session links, relay addresses and the web verifier's URLs are all built from public_url, so a name that does
    // not resolve breaks every wallet connection while /info still answers at the address actually used.
    val publicHost = java.net.URI(config.publicUrl).host
    Thread {
        if (runCatching { java.net.InetAddress.getAllByName(publicHost) }.isFailure) {
            log.warn("public_url host {} does not resolve: wallets are sent to this address, set public_url to the name clients use", publicHost)
        }
    }.apply { isDaemon = true }.start()
    embeddedServer(CIO, port = config.listenPort, host = config.listenHost) { module(server) }.start(wait = true)
}
