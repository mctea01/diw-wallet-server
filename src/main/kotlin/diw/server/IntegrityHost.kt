package diw.server

import diw.wallet.core.util.DiwJson
import diw.wallet.core.zk.native.bindings.zkpassportIntegrityKeyHash
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.request.header
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/** Tokens decoded per client address in each [window], and in all per window. */
data class IntegrityLimits(val perAddress: Int = 20, val total: Int = 2000, val window: Duration = 1.hours)

/**
 * Play Integrity for zkPassport's Android FaceMatch circuits (wallet docs/design/zkpassport.md 5.5). The Cloud project
 * number and the response keys of the owner's app are platform secrets: the wallet asks for the project number behind
 * the server token, requests a classic token bound to its signed statement, and the server opens the token (A256KW and
 * A256GCM) and checks Google's ES256 signature. The answer holds what the circuit proves over: the signed payload, its
 * signature and the verification key, so only the owner's wallet sees the key; `/info` publishes its hash alone.
 * With `play_integrity_public` any wallet may use the endpoints without the token (the project number is then public).
 */
class IntegrityHost(
    private val decryptionKey: ByteArray,
    private val verificationKey: ECPublicKey,
    private val cloudProject: String,
    val packageName: String,
    private val limits: IntegrityLimits,
    private val clock: () -> Instant = { Clock.System.now() },
    keyHash: (String) -> String = ::zkpassportIntegrityKeyHash,
) {
    /** The verification key as the circuits read it: x and y, 32 bytes each. */
    val point: ByteArray = coordinate(verificationKey.w.affineX) + coordinate(verificationKey.w.affineY)

    /** The key's hash for verifiers (the circuits' integrity key hash); null when the native library cannot tell it. */
    val keyHash: String? = runCatching { keyHash(Base64.getEncoder().encodeToString(point)) }.getOrNull()

    private val counts = HashMap<String, Int>()
    private var total = 0
    private var windowStart = clock()

    /** Takes one decoding from [address]'s allowance; false when it or the server's is used up. */
    fun admit(address: String): Boolean = synchronized(counts) {
        val now = clock()
        if (now - windowStart >= limits.window) {
            counts.clear()
            total = 0
            windowStart = now
        }
        val n = counts[address] ?: 0
        if (n >= limits.perAddress || total >= limits.total) return false
        counts[address] = n + 1
        total++
        true
    }

    /** `{cloud_project, package_name}` for the wallet's classic request. */
    fun config(): JsonObject = buildJsonObject {
        put("cloud_project", cloudProject)
        put("package_name", packageName)
    }

    sealed interface Answer {
        data class Ok(val body: JsonObject) : Answer
        data class Invalid(val code: String) : Answer
    }

    /** Opens and checks a token; the answer is `{payload, signature, key}` in base64. */
    fun decode(token: String): Answer {
        val jws = decrypt(token) ?: return Answer.Invalid("integrity_token")
        val parts = jws.split('.')
        if (parts.size != 3) return Answer.Invalid("integrity_token")
        // The circuits rebuild the signed input with this header, so another one could never be proved.
        val header = unbase64url(parts[0]) ?: return Answer.Invalid("integrity_token")
        if (header.decodeToString() != JWS_HEADER) return Answer.Invalid("integrity_header")
        val payload = unbase64url(parts[1]) ?: return Answer.Invalid("integrity_token")
        val signature = unbase64url(parts[2])?.takeIf { it.size == 64 } ?: return Answer.Invalid("integrity_token")
        val valid = runCatching {
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(verificationKey)
                update("${parts[0]}.${parts[1]}".encodeToByteArray())
                verify(signature)
            }
        }.getOrDefault(false)
        if (!valid) return Answer.Invalid("integrity_signature")
        if (payload.size > MAX_PAYLOAD) return Answer.Invalid("integrity_size")
        val o = runCatching { DiwJson.parseToJsonElement(payload.decodeToString()).jsonObject }.getOrNull()
            ?: return Answer.Invalid("integrity_token")
        val details = o["requestDetails"] as? JsonObject ?: return Answer.Invalid("integrity_token")
        fun text(key: String) = (details[key] as? JsonPrimitive)?.contentOrNull
        if (text("requestPackageName") != packageName) return Answer.Invalid("integrity_package")
        // A token is asked for one statement at a time, so an old one is somebody else's or replayed.
        val at = text("timestampMillis")?.toLongOrNull() ?: return Answer.Invalid("integrity_token")
        if (abs(clock().toEpochMilliseconds() - at) > MAX_AGE.inWholeMilliseconds) return Answer.Invalid("integrity_stale")
        val b64 = Base64.getEncoder()
        return Answer.Ok(buildJsonObject {
            put("payload", b64.encodeToString(payload))
            put("signature", b64.encodeToString(signature))
            put("key", b64.encodeToString(point))
        })
    }

    /** The JWS inside a compact JWE with A256KW and A256GCM; null for anything else or a wrong key. */
    private fun decrypt(token: String): String? = runCatching {
        val parts = token.trim().split('.')
        if (parts.size != 5) return null
        val header = DiwJson.parseToJsonElement(unbase64url(parts[0])!!.decodeToString()).jsonObject
        if ((header["alg"] as? JsonPrimitive)?.contentOrNull != "A256KW" || (header["enc"] as? JsonPrimitive)?.contentOrNull != "A256GCM") return null
        val wrapped = unbase64url(parts[1])!!
        val iv = unbase64url(parts[2])!!
        val ciphertext = unbase64url(parts[3])!!
        val tag = unbase64url(parts[4])!!
        val cek = Cipher.getInstance("AESWrap").run {
            init(Cipher.UNWRAP_MODE, SecretKeySpec(decryptionKey, "AES"))
            unwrap(wrapped, "AES", Cipher.SECRET_KEY)
        }
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, cek, GCMParameterSpec(tag.size * 8, iv))
            updateAAD(parts[0].encodeToByteArray())
            doFinal(ciphertext + tag).decodeToString()
        }
    }.getOrNull()

    companion object {
        /** The circuits' integrity token field holds at most this many bytes of payload. */
        const val MAX_PAYLOAD = 1024
        const val JWS_HEADER = """{"alg":"ES256"}"""
        val MAX_AGE = 15.minutes
        private val PACKAGE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
        private val PROJECT = Regex("^[0-9]{1,20}$")

        fun validPackage(value: String) = value.length <= 100 && PACKAGE.matches(value)

        fun validProject(value: String) = PROJECT.matches(value.trim())

        /** The response decryption key from Play Console: base64 of 32 bytes; null otherwise. */
        fun decryptionKey(value: String): ByteArray? =
            runCatching { Base64.getDecoder().decode(value.trim()) }.getOrNull()?.takeIf { it.size == 32 }

        /** The response verification key from Play Console: base64 of a P-256 SubjectPublicKeyInfo; null otherwise. */
        fun verificationKey(value: String): ECPublicKey? = runCatching {
            val der = Base64.getDecoder().decode(value.trim())
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
            key.takeIf { it.params.curve.field.fieldSize == 256 && it.params.order.bitLength() == 256 }
        }.getOrNull()

        private fun unbase64url(value: String): ByteArray? = runCatching { Base64.getUrlDecoder().decode(value.trimEnd('=')) }.getOrNull()

        private fun coordinate(n: BigInteger): ByteArray {
            val bytes = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(32 - bytes.size) + bytes
        }
    }
}

fun Route.integrityRoutes(host: IntegrityHost, tokenHashes: List<ByteArray>, public: Boolean = false) {
    // Public mode lets any wallet in; decode still takes only tokens for the configured package, within the limits.
    fun ApplicationCall.allowed() = public || bearerMatches(request.header("Authorization"), tokenHashes)
    get("/integrity/v1/config") {
        if (!call.allowed()) {
            call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "這台服務端的 Play Integrity 需要存取權杖")
            return@get
        }
        call.respondJson(host.config())
    }
    post("/integrity/v1/decode") {
        if (!call.allowed()) {
            call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "這台服務端的 Play Integrity 需要存取權杖")
            return@post
        }
        val o = call.receiveLimited(16 shl 10)?.let { runCatching { DiwJson.parseToJsonElement(it) as JsonObject }.getOrNull() }
        val token = (o?.get("token") as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        if (token == null) {
            call.respondError(HttpStatusCode.BadRequest, "invalid_request", "Malformed request")
            return@post
        }
        if (!host.admit(call.request.origin.remoteAddress)) {
            call.respondError(HttpStatusCode.TooManyRequests, "rate_limited", "Too many requests")
            return@post
        }
        when (val answer = host.decode(token)) {
            is IntegrityHost.Answer.Ok -> call.respondJson(answer.body)
            is IntegrityHost.Answer.Invalid -> call.respondError(HttpStatusCode.BadRequest, answer.code, "The integrity token was not accepted")
        }
    }
}
