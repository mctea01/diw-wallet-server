package diw.server

import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/** Play Integrity tokens made here as Google makes them: a JWS (ES256) inside a JWE (A256KW, A256GCM). */
class IntegrityHostTest {
    private val token = "integrity-test-token-0123456789"
    private val tokenHash = SigningIdentity.sha256Hex(token.encodeToByteArray())
    private val signing: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val aes = ByteArray(32).also(SecureRandom()::nextBytes)
    private val b64 = Base64.getEncoder()
    private val url = Base64.getUrlEncoder().withoutPadding()
    private val now = Instant.fromEpochSeconds(1_800_000_000)

    private fun payload(packageName: String = "diw.wallet.app", at: Instant = now) =
        """{"requestDetails":{"requestPackageName":"$packageName","timestampMillis":"${at.toEpochMilliseconds()}","nonce":"AAAA"},""" +
            """"appIntegrity":{"appRecognitionVerdict":"PLAY_RECOGNIZED","packageName":"$packageName"},""" +
            """"deviceIntegrity":{"deviceRecognitionVerdict":["MEETS_DEVICE_INTEGRITY"]}}"""

    private fun jws(payload: String, header: String = IntegrityHost.JWS_HEADER, key: KeyPair = signing): String {
        val input = url.encodeToString(header.encodeToByteArray()) + "." + url.encodeToString(payload.encodeToByteArray())
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private)
            update(input.encodeToByteArray())
            sign()
        }
        return input + "." + url.encodeToString(signature)
    }

    private fun jwe(plaintext: String, kek: ByteArray = aes): String {
        val header = url.encodeToString("""{"alg":"A256KW","enc":"A256GCM"}""".encodeToByteArray())
        val cek: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val wrapped = Cipher.getInstance("AESWrap").run {
            init(Cipher.WRAP_MODE, SecretKeySpec(kek, "AES"))
            wrap(cek)
        }
        val iv = ByteArray(12).also(SecureRandom()::nextBytes)
        val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, cek, GCMParameterSpec(128, iv))
            updateAAD(header.encodeToByteArray())
            doFinal(plaintext.encodeToByteArray())
        }
        val ciphertext = sealed.copyOfRange(0, sealed.size - 16)
        val tag = sealed.copyOfRange(sealed.size - 16, sealed.size)
        return listOf(header, url.encodeToString(wrapped), url.encodeToString(iv), url.encodeToString(ciphertext), url.encodeToString(tag)).joinToString(".")
    }

    private fun host(clock: () -> Instant = { now }) = IntegrityHost(
        aes, signing.public as ECPublicKey, "123456789012", "diw.wallet.app", IntegrityLimits(perAddress = 2, total = 3),
        clock = clock, keyHash = { "0x" + "ab".repeat(32) },
    )

    private fun settings(extra: Map<String, String> = emptyMap()) = mapOf(
        "public_url" to "https://diw.example.org", "features" to "play-integrity",
        "play_integrity_cloud_project" to "123456789012",
        "play_integrity_decryption_key" to b64.encodeToString(aes),
        "play_integrity_verification_key" to b64.encodeToString(signing.public.encoded),
        "play_integrity_token_sha256" to tokenHash,
        "data_dir" to kotlin.io.path.createTempDirectory("diw-integrity").toString(),
    ) + extra

    @Test
    fun theFeatureNeedsTheProjectBothKeysAndATokenHash() {
        val full = settings()
        listOf("play_integrity_cloud_project", "play_integrity_decryption_key", "play_integrity_verification_key", "play_integrity_token_sha256").forEach { key ->
            assertFailsWith<IllegalArgumentException>(key) { ServerConfig.from(full - key) }
        }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(full + ("play_integrity_cloud_project" to "project-1")) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(full + ("play_integrity_decryption_key" to b64.encodeToString(ByteArray(16)))) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(full + ("play_integrity_package" to "not a package")) }
        val config = ServerConfig.from(full)
        assertEquals("diw.wallet.app", config.playIntegrityPackage)
        // The values never show in the effective settings or the config's text.
        val shown = config.effective()
        listOf("play_integrity_cloud_project", "play_integrity_decryption_key", "play_integrity_verification_key").forEach {
            assertEquals(ServerConfig.SECRET_SET, shown[it])
        }
        assertFalse("123456789012" in config.toString())
        assertFalse(b64.encodeToString(aes) in config.toString())
    }

    @Test
    fun aGenuineTokenOpensToWhatTheCircuitProves() {
        val host = host()
        val payload = payload()
        val answer = host.decode(jwe(jws(payload)))
        assertIs<IntegrityHost.Answer.Ok>(answer)
        assertEquals(payload, Base64.getDecoder().decode(answer.body["payload"]!!.jsonPrimitive.content).decodeToString())
        assertEquals(64, Base64.getDecoder().decode(answer.body["signature"]!!.jsonPrimitive.content).size)
        assertContentEquals(host.point, Base64.getDecoder().decode(answer.body["key"]!!.jsonPrimitive.content))
        val w = (signing.public as ECPublicKey).w
        assertEquals(w.affineX, java.math.BigInteger(1, host.point.copyOfRange(0, 32)))
        assertEquals(w.affineY, java.math.BigInteger(1, host.point.copyOfRange(32, 64)))
    }

    @Test
    fun otherTokensAreRefused() {
        val host = host()
        fun code(token: String) = (host.decode(token) as IntegrityHost.Answer.Invalid).code
        assertEquals("integrity_token", code(jwe(jws(payload()), kek = ByteArray(32))))
        assertEquals("integrity_token", code("not.a.token"))
        val stranger = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        assertEquals("integrity_signature", code(jwe(jws(payload(), key = stranger))))
        assertEquals("integrity_header", code(jwe(jws(payload(), header = """{"alg":"ES256","kid":"1"}"""))))
        assertEquals("integrity_package", code(jwe(jws(payload(packageName = "other.app")))))
        assertEquals("integrity_stale", code(jwe(jws(payload(at = now - 16.minutes)))))
        assertEquals("integrity_size", code(jwe(jws(payload().replace("\"AAAA\"", "\"" + "A".repeat(1100) + "\"")))))
    }

    @Test
    fun allowancesResetEachWindow() {
        var clock = now
        val host = host { clock }
        assertTrue(host.admit("a"))
        assertTrue(host.admit("a"))
        assertFalse(host.admit("a"))
        assertTrue(host.admit("b"))
        assertFalse(host.admit("c"))
        clock += 61.minutes
        assertTrue(host.admit("a"))
    }

    @Test
    fun theKeysOfPlayConsoleAreRead() {
        assertNull(IntegrityHost.decryptionKey("not base64"))
        assertNull(IntegrityHost.verificationKey(b64.encodeToString(ByteArray(91))))
        val p384 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        assertNull(IntegrityHost.verificationKey(b64.encodeToString(p384.public.encoded)), "the circuits verify P-256 only")
        assertTrue(IntegrityHost.validProject("123456789012"))
        assertFalse(IntegrityHost.validProject("12a"))
    }

    @Test
    fun theWalletGetsTheProjectAndOpensTokensWithItsToken() = testApplication {
        val server = Server(ServerConfig.from(settings()))
        application { module(server) }
        assertEquals(HttpStatusCode.Unauthorized, client.get("/integrity/v1/config").status)
        val config = client.get("/integrity/v1/config") { header("Authorization", "Bearer $token") }
        assertEquals(HttpStatusCode.OK, config.status)
        val o = Json.parseToJsonElement(config.bodyAsText()).jsonObject
        assertEquals("123456789012", o["cloud_project"]!!.jsonPrimitive.content)
        assertEquals("diw.wallet.app", o["package_name"]!!.jsonPrimitive.content)
        // The project number and the key stay off the public page.
        val info = client.get("/info").bodyAsText()
        assertFalse("123456789012" in info)
        assertFalse(b64.encodeToString(server.integrity!!.point) in info)

        suspend fun decode(auth: String?, body: String) = client.post("/integrity/v1/decode") {
            auth?.let { header("Authorization", it) }
            contentType(ContentType.Application.Json)
            setBody(body)
        }
        val body = buildJsonObject { put("token", jwe(jws(payload(at = Clock.System.now())))) }.toString()
        assertEquals(HttpStatusCode.Unauthorized, decode(null, body).status)
        assertEquals(HttpStatusCode.BadRequest, decode("Bearer $token", "{}").status)
        val opened = decode("Bearer $token", body)
        assertEquals(HttpStatusCode.OK, opened.status, opened.bodyAsText())
        val stale = decode("Bearer $token", buildJsonObject { put("token", jwe(jws(payload(at = now)))) }.toString())
        assertEquals(HttpStatusCode.BadRequest, stale.status)
        assertTrue("integrity_stale" in stale.bodyAsText())
    }

    @Test
    fun publicModeTakesNoTokenButOnlyThePackage() = testApplication {
        val config = ServerConfig.from(settings(mapOf("play_integrity_public" to "true")) - "play_integrity_token_sha256")
        assertTrue(config.playIntegrityPublic)
        assertEquals("true", config.effective()["play_integrity_public"])
        val server = Server(config)
        application { module(server) }
        assertEquals(HttpStatusCode.OK, client.get("/integrity/v1/config").status)
        suspend fun decode(payload: String) = client.post("/integrity/v1/decode") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject { put("token", jwe(jws(payload))) }.toString())
        }
        assertEquals(HttpStatusCode.OK, decode(payload(at = Clock.System.now())).status)
        val other = decode(payload(packageName = "other.app", at = Clock.System.now()))
        assertEquals(HttpStatusCode.BadRequest, other.status)
        assertTrue("integrity_package" in other.bodyAsText())
    }
}
