package diw.server

import diw.wallet.core.document.derived.ZkPdfContext
import diw.wallet.core.document.zkpdf.ZkPdfProfiles
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkPdfAssets
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.FileZkAssetStore
import diw.wallet.core.zk.native.ZkPdfDelegatedEngine
import diw.wallet.core.zk.native.ZkPdfNativeEngine
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.slf4j.LoggerFactory
import java.io.File

private val log = LoggerFactory.getLogger("diw.server.verifier")

/**
 * The web verifier's zero-knowledge checks (DESIGN 3.6, verifier_zk): zkPDF evidence of document-derived credentials
 * through the native verifier, with the verification keys installed under the data directory, and the proofs it
 * checked for the page's optional second check in the browser ([ZkWebAssets]). [ready] reports whether the native
 * library has UltraHonk. [withCrs] keeps the full CRS (installed by the zkpassport or zkpdf prover): Barretenberg keeps the first
 * CRS a process gives it, so a server that also proves must not verify with the ceremony constants alone.
 * Without UltraHonk here, a check that runs with a [RunningProofCheck] still holds everything but the proofs to the
 * statement here ([statementReady]: the library can) and leaves the proofs to it.
 */
class VerifierZk(
    private val store: FileZkAssetStore,
    private val ready: () -> Boolean,
    private val withCrs: Boolean,
    private val statementReady: () -> Boolean = { false },
) {
    private val engine = ZkPdfNativeEngine(store, verifyWithoutCrs = !withCrs)

    /** Templates of the installed signed pack only; test templates are never accepted here. */
    val zkPdf = ZkPdfContext({ id -> ZkPdfProfiles.find(id, false) }) {
        if (ready()) engine else if (!statementReady()) null else currentCoroutineContext()[RunningProofCheck]?.let { ZkPdfDelegatedEngine(store, it.checker) }
    }

    /** Whether the verification keys of every composition are installed (the CRS too when [withCrs]). */
    val installed: Boolean get() = ids().all { store.path(it) != null }

    private fun ids(): List<String> = ZkPdfStatement.COMPOSITIONS.flatMap { ZkPdfAssets.required(it, false) }.distinct()
        .filter { withCrs || it !in ZkPdfAssets.CRS }

    /** Installs the missing keys (pinned hashes, fetched once); the CRS is left to the prover. */
    suspend fun install() {
        for (id in ids()) {
            if (store.path(id) != null || id in ZkPdfAssets.CRS) continue
            log.info("Installing {}", id)
            if (store.download(id) { _, _ -> } !is ZkResult.Ok) log.warn("Could not install {}; zkPDF evidence is not checked until it is", id)
        }
    }

    /** An installed zkPDF verification key by its asset id. */
    private fun vk(id: String): ByteArray? {
        if (!VK.matches(id)) return null
        return store.path(id)?.let { runCatching { File(it).readBytes() }.getOrNull() }
    }

    /** [proofs] as the page's worker takes them, each with its key; a proof whose key is not here is left out. */
    fun json(proofs: List<ZkBrowserProof>): JsonArray = buildJsonArray {
        for (p in proofs) {
            if (ZkWebAssets.directory(p.backend) == null) continue
            val key = p.vk ?: p.vkId?.let(::vk) ?: continue
            add(p.json(key))
        }
    }

    companion object {
        private val VK = Regex("^pdf_[a-z0-9_]{1,40}\\.vk$")
    }
}

/**
 * The browser verifiers built from web/zk (resources under zk-web/): for each Barretenberg release a worker bundle
 * and the single-thread WebAssembly of Barretenberg's own bb.js package, with manifest.json naming their SHA-256.
 * Absent when the build had no Node.js; the page then offers no browser check.
 */
object ZkWebAssets {
    private const val ROOT = "zk-web"
    private val FILES = setOf("verifier.js", "barretenberg.wasm.gz")

    /** The folder of a [ZkBrowserProof.backend]; null for one this server has no build of. */
    fun directory(backend: String): String? = when (backend) {
        ZkBrowserProof.BB6 -> "bb6"
        ZkBrowserProof.BB5 -> "bb5"
        else -> null
    }

    val manifest: JsonObject? by lazy {
        resource("manifest.json")?.let { runCatching { StandardVerifier.parseJson(it.decodeToString()) }.getOrNull() }
    }

    val available: Boolean get() = manifest != null

    /** A file of the build ([FILES] under bb6 or bb5); null for any other name. */
    fun file(release: String, name: String): ByteArray? =
        if (release in setOf("bb6", "bb5") && name in FILES) resource("$release/$name") else null

    private fun resource(path: String): ByteArray? =
        ZkWebAssets::class.java.getResourceAsStream("/$ROOT/$path")?.use { it.readBytes() }

    /** What the page shows of the builds: release, npm package and source tag. */
    fun releases(): JsonArray = buildJsonArray {
        val m = manifest ?: return@buildJsonArray
        for (name in listOf("bb6", "bb5")) {
            val r = m[name] as? JsonObject ?: continue
            add(buildJsonObject {
                put("id", name)
                r["npm"]?.let { put("npm", it) }
                r["version"]?.let { put("version", it) }
                r["tag"]?.let { put("tag", it) }
            })
        }
    }
}
