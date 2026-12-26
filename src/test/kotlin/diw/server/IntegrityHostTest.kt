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
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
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
        assertEquals(Admission.OK, host.admit("a"))
        assertEquals(Admission.OK, host.admit("a"))
        assertEquals(Admission.RATE_LIMITED, host.admit("a"))
        assertEquals(Admission.OK, host.admit("b"))
        assertEquals(Admission.BUSY, host.admit("c"))
        clock += 61.minutes
        assertEquals(Admission.OK, host.admit("a"))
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

    /**
     * Federation forwarding (DESIGN 3.13): a member without Play Integrity sends its wallet's request to its anchors in
     * order (the first unreachable), the anchor routes it to the subordinate that shares the feature, and a member that
     * has the feature itself answers on its own when no anchor answers.
     */
    @Test
    fun anotherServerPassesItsWalletsToAPublicOne() = runBlocking<Unit> {
        fun url() = "http://127.0.0.1:" + java.net.ServerSocket(0).use { it.localPort }
        val ownerUrl = url()
        val proxyUrl = url()
        val owner = Server(ServerConfig.from(settings(mapOf("public_url" to ownerUrl, "play_integrity_public" to "true"))))
        val proxy = Server(ServerConfig.from(mapOf(
            "public_url" to proxyUrl, "features" to "relay", "play_integrity_token_sha256" to tokenHash, "play_integrity_upstream" to ownerUrl,
            "data_dir" to kotlin.io.path.createTempDirectory("diw-proxy").toString(),
        )))
        assertFailsWith<IllegalArgumentException> {
            ServerConfig.from(settings(mapOf("play_integrity_upstream" to ownerUrl)))
        }
        val engines = listOf(owner to ownerUrl, proxy to proxyUrl).map { (s, u) ->
            io.ktor.server.engine.embeddedServer(io.ktor.server.cio.CIO, port = io.ktor.http.Url(u).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = io.ktor.client.HttpClient(io.ktor.client.engine.java.Java)
        try {
            suspend fun decode(auth: String?) = http.post("$proxyUrl/integrity/v1/decode") {
                auth?.let { header("Authorization", it) }
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject { put("token", jwe(jws(payload(at = Clock.System.now())))) }.toString())
            }
            // The proxy keeps its own access rule, holds no keys, and answers what the owner's server answers.
            assertEquals(HttpStatusCode.Unauthorized, decode(null).status)
            val opened = decode("Bearer $token")
            assertEquals(HttpStatusCode.OK, opened.status, opened.bodyAsText())
            val config = http.get("$proxyUrl/integrity/v1/config") { header("Authorization", "Bearer $token") }
            assertEquals("123456789012", Json.parseToJsonElement(config.bodyAsText()).jsonObject["cloud_project"]!!.jsonPrimitive.content)
            val proxyInfo = Json.parseToJsonElement(http.get("$proxyUrl/info").bodyAsText()).jsonObject
            val ownerInfo = Json.parseToJsonElement(http.get("$ownerUrl/info").bodyAsText()).jsonObject
            assertTrue("play-integrity" in proxyInfo["features"].toString())
            assertEquals(
                ownerInfo["playIntegrity"]?.jsonObject?.get("keyHash"),
                proxyInfo["playIntegrity"]?.jsonObject?.get("keyHash"),
            )
            // Without the owner's server it says so rather than failing silently.
            engines.first().stop(100, 500)
            assertEquals(HttpStatusCode.BadGateway, decode("Bearer $token").status)
        } finally {
            http.close()
            engines.forEach { runCatching { it.stop(100, 500) } }
        }
    }

    @Test
    fun membersForwardPlayIntegrityThroughTheAnchor() = runBlocking<Unit> {
        fun url() = "http://127.0.0.1:" + java.net.ServerSocket(0).use { it.localPort }
        val anchorUrl = url()
        val leafUrl = url()
        val providerUrl = url()
        val deadUrl = url()
        val provider = Server(ServerConfig.from(settings(mapOf(
            "public_url" to providerUrl, "features" to "play-integrity,federation",
            "federation_authority_hints" to anchorUrl, "federation_share" to "play-integrity",
        ))))
        val leaf = Server(ServerConfig.from(mapOf(
            "public_url" to leafUrl, "features" to "relay,federation", "play_integrity_token_sha256" to tokenHash,
            "data_dir" to kotlin.io.path.createTempDirectory("diw-leaf").toString(),
            "federation_authority_hints" to anchorUrl, "federation_forward_anchors" to "$deadUrl,$anchorUrl", "federation_forward" to "play-integrity",
        )))
        // Has the feature too and lets the federation share requests first, so the anchor may assign some back to it.
        val sharerUrl = url()
        val sharer = Server(ServerConfig.from(settings(mapOf(
            "public_url" to sharerUrl, "features" to "play-integrity,federation", "federation_authority_hints" to anchorUrl,
            "federation_forward" to "play-integrity", "federation_forward_order" to "federation",
        ))))
        val subordinates = java.io.File(kotlin.io.path.createTempDirectory("diw-anchor").toFile(), "subordinates.json")
        subordinates.writeText(buildJsonObject {
            put("subordinates", kotlinx.serialization.json.JsonArray(listOf(
                Federation.enrolment(leafUrl, listOf(leaf.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)),
                Federation.enrolment(providerUrl, listOf(provider.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)),
                Federation.enrolment(sharerUrl, listOf(sharer.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)),
            )))
        }.toString())
        val anchor = Server(ServerConfig.from(mapOf(
            "public_url" to anchorUrl, "features" to "relay,federation", "data_dir" to subordinates.parent,
            "federation_subordinates_file" to subordinates.path, "federation_share" to "play-integrity",
            "federation_forward_order" to "federation",
        )))
        // Falls back to itself: has the feature, forwards it first, and its only anchor is unreachable.
        val alone = Server(ServerConfig.from(settings(mapOf(
            "federation_authority_hints" to deadUrl, "features" to "play-integrity,federation", "federation_forward" to "play-integrity",
            "federation_forward_order" to "federation",
        ))))
        val aloneUrl = url()
        // The default order: a feature enabled here is answered here without asking anyone.
        val nearby = Server(ServerConfig.from(settings(mapOf(
            "federation_authority_hints" to deadUrl, "features" to "play-integrity,federation", "federation_forward" to "play-integrity",
        ))))
        val nearbyUrl = url()
        val engines = listOf(anchor to anchorUrl, leaf to leafUrl, provider to providerUrl, alone to aloneUrl, sharer to sharerUrl, nearby to nearbyUrl).map { (s, u) ->
            io.ktor.server.engine.embeddedServer(io.ktor.server.cio.CIO, port = io.ktor.http.Url(u).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = io.ktor.client.HttpClient(io.ktor.client.engine.java.Java)
        try {
            val body = { buildJsonObject { put("token", jwe(jws(payload(at = Clock.System.now())))) }.toString() }
            suspend fun decode(base: String, auth: String?, extra: Pair<String, String>? = null) = http.post("$base/integrity/v1/decode") {
                auth?.let { header("Authorization", it) }
                extra?.let { header(it.first, it.second) }
                contentType(ContentType.Application.Json)
                setBody(body())
            }
            assertEquals(HttpStatusCode.Unauthorized, http.get("$leafUrl/integrity/v1/config").status)
            val config = http.get("$leafUrl/integrity/v1/config") { header("Authorization", "Bearer $token") }
            assertEquals(HttpStatusCode.OK, config.status, config.bodyAsText())
            assertEquals("123456789012", Json.parseToJsonElement(config.bodyAsText()).jsonObject["cloud_project"]!!.jsonPrimitive.content)
            val opened = decode(leafUrl, "Bearer $token")
            assertEquals(HttpStatusCode.OK, opened.status, opened.bodyAsText())
            assertNull(opened.headers[Forwardable.FALLBACK_HEADER])

            // The leaf checked the anchor's signed answer and signs its own: the provider produced it, and the anchor's
            // answer carries the provider's signed answer with the anchor's Subordinate Statement about the provider.
            suspend fun answer(compact: String?, keys: List<kotlinx.serialization.json.JsonObject>): kotlinx.serialization.json.JsonObject {
                val parsed = diw.wallet.core.jose.Jws.parse(compact!!)
                assertEquals(FederationForwarder.ANSWER_TYPE, parsed.typ)
                assertTrue(keys.any { runCatching { parsed.verify(diw.wallet.core.jose.VerificationKey.fromJwk(it)) }.isSuccess })
                return parsed.payload
            }
            val signedByLeaf = answer(opened.headers[Forwardable.RESPONSE_HEADER], listOf(leaf.federation!!.publicJwk))
            assertEquals(providerUrl, signedByLeaf["src"]!!.jsonPrimitive.content)
            assertEquals(200, signedByLeaf["sts"]!!.jsonPrimitive.content.toInt())
            assertEquals(bodyHash(opened.bodyAsText().encodeToByteArray()), signedByLeaf["bsh"]!!.jsonPrimitive.content)
            val byAnchor = answer(signedByLeaf["via"]!!.jsonObject["response"]!!.jsonPrimitive.content, listOf(anchor.federation!!.publicJwk))
            assertEquals(leafUrl, byAnchor["aud"]!!.jsonPrimitive.content)
            val statement = diw.wallet.core.jose.Jws.parse(byAnchor["via"]!!.jsonObject["statement"]!!.jsonPrimitive.content).payload
            assertEquals(providerUrl, statement["sub"]!!.jsonPrimitive.content)
            val byProvider = answer(byAnchor["via"]!!.jsonObject["response"]!!.jsonPrimitive.content, listOf(provider.federation!!.publicJwk))
            assertEquals(anchorUrl, byProvider["aud"]!!.jsonPrimitive.content)

            // Shared in turn between the provider and the member asking: an assignment back is answered there directly.
            val sources = (1..2).map {
                val r = decode(sharerUrl, "Bearer $token")
                assertEquals(HttpStatusCode.OK, r.status, r.bodyAsText())
                assertNull(r.headers[Forwardable.FALLBACK_HEADER])
                answer(r.headers[Forwardable.RESPONSE_HEADER], listOf(sharer.federation!!.publicJwk))["src"]!!.jsonPrimitive.content
            }
            assertEquals(setOf(sharerUrl, providerUrl), sources.toSet())

            // /info tells what the federation offers through this server.
            val info = Json.parseToJsonElement(http.get("$leafUrl/info").bodyAsText()).jsonObject["federation"]!!.jsonObject
            val capabilities = info["capabilities"]!!.jsonObject
            assertTrue("play-integrity" in capabilities["available"].toString())
            assertEquals("[]", capabilities["local"].toString())
            val viaAnchor = capabilities["members"]!!.jsonArray.map { it.jsonObject }.first { it["entityId"]!!.jsonPrimitive.content == anchorUrl }
            assertEquals("superior", viaAnchor["role"]!!.jsonPrimitive.content)
            assertTrue("play-integrity" in viaAnchor["features"].toString())

            val near = decode(nearbyUrl, "Bearer $token")
            assertEquals(HttpStatusCode.OK, near.status, near.bodyAsText())
            assertNull(near.headers[Forwardable.FALLBACK_HEADER])

            // The provider still wants its own token from wallets, and refuses requests no member signed.
            assertEquals(HttpStatusCode.Unauthorized, decode(providerUrl, null).status)
            assertEquals(HttpStatusCode.Unauthorized, decode(providerUrl, null, Forwardable.HEADER to jws("{}")).status)

            val local = decode(aloneUrl, "Bearer $token")
            assertEquals(HttpStatusCode.OK, local.status, local.bodyAsText())
            assertEquals("local", local.headers[Forwardable.FALLBACK_HEADER])

            // Without the anchor and without the feature itself, the member says so.
            engines.first().stop(100, 500)
            val unavailable = decode(leafUrl, "Bearer $token")
            assertEquals(HttpStatusCode.ServiceUnavailable, unavailable.status)
            assertTrue("federation_unavailable" in unavailable.bodyAsText())
        } finally {
            http.close()
            engines.forEach { runCatching { it.stop(100, 500) } }
        }
    }
}
