package diw.server

import diw.wallet.core.util.DiwJson
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zk.ZkProofChecker
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.net.URI
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Verifies UltraHonk proofs for other federation members (feature zk-verify, DESIGN 4.2): only whether each proof
 * verifies under the key sent with it. What was asked, which keys count and whom to trust stays with the member that
 * asks. [verify] answers for one proof, or null when this server cannot tell (the backend is missing or not ready).
 */
class ZkVerifyFeature(
    private val allowance: WindowAllowance = WindowAllowance(PER_CLIENT, TOTAL, 1.minutes),
    private val verify: suspend (ZkBrowserProof) -> Boolean?,
) : LocalFeature {
    /** Barretenberg takes one check at a time. */
    private val lock = Mutex()
    /** The requests held in memory at once, the one being checked included; one more is told this server is busy. */
    private val open = Semaphore(MAX_OPEN)

    override suspend fun answer(method: HttpMethod, path: String, body: String?, rateKey: String): FeatureReply {
        if (path != PATH) return FeatureReply.error(HttpStatusCode.NotFound, "not_found", "Not found")
        if (!open.tryAcquire()) return FeatureReply.error(HttpStatusCode.TooManyRequests, FeatureReply.BUSY, "This server is verifying other proofs")
        try {
            return check(body, rateKey)
        } finally {
            open.release()
        }
    }

    private suspend fun check(body: String?, rateKey: String): FeatureReply {
        val proofs = body?.let(::parse) ?: return FeatureReply.error(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
        FeatureReply.refusal(allowance.admit(rateKey))?.let { return it }
        return lock.withLock {
            for ((i, p) in proofs.withIndex()) {
                val verified = verify(p) ?: return@withLock FeatureReply.error(HttpStatusCode.ServiceUnavailable, "unavailable", "This server cannot verify ${p.backend} proofs now")
                if (!verified) return@withLock FeatureReply.ok(buildJsonObject { put("verified", false); put("failed", i) })
            }
            FeatureReply.ok(buildJsonObject { put("verified", true); put("checked", proofs.size) })
        }
    }

    override suspend fun info(): JsonObject? = null

    override fun load(): FeatureLoad = allowance.load().let { if (open.availablePermits == 0) FeatureLoad(it.capacity, it.capacity) else it }

    companion object {
        const val PATH = "/zk/v1/verify"
        /** A long zkPDF page has about sixty segments, a zkPassport answer at most a dozen proofs. */
        const val MAX_PROOFS = 96
        const val MAX_BODY = 4 shl 20
        /** Requests of up to [MAX_BODY] each, on hosts with a heap of 256 MB. */
        const val MAX_OPEN = 4
        private const val MAX_PROOF = 64 shl 10
        private const val MAX_KEY = 16 shl 10
        private const val PER_CLIENT = 60
        private const val TOTAL = 600

        /** The request body for [proofs]: the proofs, their public inputs and keys, without saying what they are for. */
        fun body(proofs: List<ZkBrowserProof>): String = buildJsonObject {
            putJsonArray("proofs") {
                proofs.forEach { p ->
                    addJsonObject {
                        put("backend", p.backend)
                        put("vk", requireNotNull(p.vk).toBase64Url())
                        put("proof", p.proof.toBase64Url())
                        put("publicInputs", p.publicInputs.toBase64Url())
                    }
                }
            }
        }.toString()

        /** The proofs in a request [body]; null when it is malformed or too much. */
        fun parse(body: String): List<ZkBrowserProof>? = runCatching {
            val list = (DiwJson.parseToJsonElement(body) as JsonObject)["proofs"] as JsonArray
            require(list.size in 1..MAX_PROOFS)
            list.map { e ->
                fun bytes(key: String, max: Int) = ((e as JsonObject)[key] as JsonPrimitive).content.fromBase64Url()
                    .also { require(it.size in 1..max && it.size % 32 == 0) }
                val backend = ((e as JsonObject)["backend"] as JsonPrimitive).content
                require(backend == ZkBrowserProof.BB6 || backend == ZkBrowserProof.BB5)
                ZkBrowserProof(backend, "", null, bytes("vk", MAX_KEY), bytes("proof", MAX_PROOF), bytes("publicInputs", MAX_PROOF))
            }
        }.getOrNull()
    }
}

/** Whether the page lets proofs this server cannot verify go to a federation member. */
enum class ForwardChoice {
    /** The verifier confirms each time, after reading what is sent and what it risks. */
    ASK,
    /** Allowed before the request was made. */
    ALWAYS,
    /** Not allowed; the proofs stay unchecked here. */
    NEVER;

    companion object {
        /** The choice in a session request; [ASK] unless it says otherwise. */
        fun parse(body: JsonObject): ForwardChoice {
            val text = (body["forward"] as? JsonPrimitive)?.contentOrNull ?: return ASK
            return entries.firstOrNull { it.name.equals(text, ignoreCase = true) } ?: throw IllegalArgumentException("forward is ask, always or never")
        }
    }
}

/**
 * The web verifier's way to have proofs verified by a federation member while this server's library has no
 * Barretenberg (DESIGN 3.6): [delegate] sends the request signed with the federation key to the members that share
 * zk-verify and returns the answer once its signature chain checked out.
 */
class ZkProofForwarding(
    private val delegate: suspend (body: String, client: String) -> FeatureReply?,
    /** The members that would be asked, by entity id. */
    private val members: suspend () -> List<String>,
    private val clientId: (String) -> String,
    private val pauses: List<Duration> = listOf(2.seconds, 6.seconds),
) {
    constructor(forwarder: FederationForwarder) : this(
        { body, client -> forwarder.delegate(ServerConfig.FEATURE_ZK_VERIFY, HttpMethod.Post, ZkVerifyFeature.PATH, body, client) },
        { forwarder.members().filter { ServerConfig.FEATURE_ZK_VERIFY in it.features }.map { it.entityId } },
        forwarder::clientId,
    )

    /** The hosts that may be asked, for the page to name before the verifier agrees. */
    suspend fun hosts(): List<String> = members().map(::host).distinct()

    /**
     * Has [proofs] verified for the page at [address]. A member that is starting up or busy is asked again after a
     * pause; without a usable answer the proofs count as unchecked, never as invalid.
     */
    suspend fun check(proofs: List<ZkBrowserProof>, address: String, language: String): ZkProofCheck {
        val body = ZkVerifyFeature.body(proofs)
        val client = clientId(address)
        var busy = false
        for (attempt in 0..pauses.size) {
            if (attempt > 0) delay(pauses[attempt - 1])
            val reply = delegate(body, client) ?: continue
            busy = reply.status == HttpStatusCode.TooManyRequests
            if (reply.status != HttpStatusCode.OK || reply.assigned != null) continue
            val o = runCatching { DiwJson.parseToJsonElement(reply.body) as JsonObject }.getOrNull() ?: continue
            val by = reply.src?.let(::host) ?: continue
            when ((o["verified"] as? JsonPrimitive)?.booleanOrNull) {
                // The answer must be about every proof sent.
                true -> if ((o["checked"] as? JsonPrimitive)?.intOrNull == proofs.size) return ZkProofCheck.Verified(by)
                false -> return ZkProofCheck.Rejected(by, (o["failed"] as? JsonPrimitive)?.intOrNull?.let(proofs::getOrNull)?.label)
                null -> Unit
            }
        }
        return unchecked(if (busy) BUSY else UNAVAILABLE, language)
    }

    companion object {
        /** The verifier has not agreed, or refused. */
        const val DECLINED = "declined"
        const val BUSY = "busy"
        const val UNAVAILABLE = "unavailable"

        fun unchecked(code: String, language: String) = ZkProofCheck.Unchecked(code, VerifierText.text(language, "forward_$code"))

        fun host(entityId: String): String = runCatching { URI(entityId).host }.getOrNull() ?: entityId
    }
}

/** The [ZkProofChecker] for the check running in this coroutine; core's zkPDF engine is picked by it ([VerifierZk]). */
class RunningProofCheck(val checker: ZkProofChecker) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<RunningProofCheck>
}
