package diw.server

import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.native.FileZkAssetStore
import diw.wallet.core.zkpassport.ZkPassportConfig
import diw.wallet.core.zkpassport.ZkPassportDisclosed
import diw.wallet.core.zkpassport.ZkPassportField
import diw.wallet.core.zkpassport.ZkPassportRequest
import diw.wallet.core.zkpassport.ZkPassportResult
import diw.wallet.core.zkpassport.ZkPassportSession
import diw.wallet.core.zkpassport.ZkPassportState
import diw.wallet.core.zkpassport.ZkPassportVerifier
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.client.statement.readRawBytes
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The web verifier's zero-knowledge checks (verifier_zk): zkPassport requests and the browser check of proofs. */
class VerifierZkTest {
    private fun server(zk: Boolean, token: String? = null, ultraHonk: Boolean = true) = Server(
        ServerConfig(
            publicUrl = "https://diw.example.org",
            features = setOf(ServerConfig.FEATURE_VERIFIER),
            dataDir = Files.createTempDirectory("diw-server-test").toFile(),
            verifierAccessToken = token,
            verifierZk = zk,
        ),
        checkStatus = false,
        zkPassportAvailable = ultraHonk,
    )

    private fun hex(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun withoutVerifierZkThePageOffersNoZeroKnowledgeChecks() = testApplication {
        val server = server(zk = false)
        assertFalse(server.needsNative, "the verifier alone never loads the native library")
        application { module(server) }
        val presets = Json.parseToJsonElement(client.get("/api/vp/presets").bodyAsText()).jsonObject
        assertFalse(presets["zkWeb"]!!.jsonPrimitive.content.toBoolean())
        assertFalse(presets["presets"]!!.jsonArray.any { it.jsonObject.str("kind") == "zkpassport" })
        assertEquals(HttpStatusCode.NotFound, client.get("/verify/zk/bb6/verifier.js").status)
        assertEquals(HttpStatusCode.NotFound, client.post("/api/zkpassport/sessions") { contentType(ContentType.Application.Json); setBody("{}") }.status)
    }

    @Test
    fun withVerifierZkThePageGetsTheBrowserVerifiersAndZkPassport() = testApplication {
        val server = server(zk = true, token = "access-code")
        assertTrue(server.needsNative)
        application { module(server) }
        val presets = Json.parseToJsonElement(client.get("/api/vp/presets").bodyAsText()).jsonObject
        assertTrue(presets["presets"]!!.jsonArray.any { it.jsonObject.str("kind") == "zkpassport" })
        assertEquals(ZkWebAssets.available, presets["zkWeb"]!!.jsonPrimitive.content.toBoolean())
        if (ZkWebAssets.available) {
            val files = ZkWebAssets.manifest!!.obj("files")!!
            for (release in listOf("bb6", "bb5")) {
                val js = client.get("/verify/zk/$release/verifier.js")
                assertEquals(HttpStatusCode.OK, js.status)
                assertTrue("'wasm-unsafe-eval'" in js.headers["Content-Security-Policy"].orEmpty(), "the worker may compile WebAssembly")
                assertEquals(files.str("$release/verifier.js"), hex(js.readRawBytes()))
                val wasm = client.get("/verify/zk/$release/barretenberg.wasm.gz")
                assertEquals(HttpStatusCode.OK, wasm.status)
                assertEquals(files.str("$release/barretenberg.wasm.gz"), hex(wasm.readRawBytes()))
            }
            assertEquals(listOf("6", "5"), presets["zkWebReleases"]!!.jsonArray.map { it.jsonObject.str("version")!!.substringBefore('.') })
        }
        for (path in listOf("/verify/zk/bb6/manifest.json", "/verify/zk/bb7/verifier.js", "/verify/zk/bb6/barretenberg.wasm")) {
            assertEquals(HttpStatusCode.NotFound, client.get(path).status, path)
        }
        suspend fun create(body: String, auth: String? = "Bearer access-code") = client.post("/api/zkpassport/sessions") {
            auth?.let { header("Authorization", it) }
            contentType(ContentType.Application.Json)
            setBody(body)
        }
        assertEquals(HttpStatusCode.Unauthorized, create("""{"minAge":18}""", auth = null).status)
        for (bad in listOf("{}", """{"minAge":500}""", """{"nationalityIn":["TW"]}""", """{"disclose":["face"]}""", """{"disclose":"fullname"}""")) {
            assertEquals(HttpStatusCode.BadRequest, create(bad).status, bad)
        }
        assertEquals(HttpStatusCode.NotFound, client.get("/api/zkpassport/sessions/x?token=y").status)
    }

    @Test
    fun zkPassportIsOnlyOfferedWhenTheNativeLibraryCanVerifyIt() = testApplication {
        application { module(server(zk = true, ultraHonk = false)) }
        val presets = Json.parseToJsonElement(client.get("/api/vp/presets").bodyAsText()).jsonObject
        assertFalse(presets["presets"]!!.jsonArray.any { it.jsonObject.str("kind") == "zkpassport" })
        val r = client.post("/api/zkpassport/sessions") { contentType(ContentType.Application.Json); setBody("""{"minAge":18}""") }
        assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
    }

    @Test
    fun theAskIsParsedStrictly() {
        val ask = ZkPassportAsk.parse(buildJsonObject {
            putJsonArray("disclose") { add(kotlinx.serialization.json.JsonPrimitive("fullname")) }
            put("minAge", 18)
            putJsonArray("nationalityIn") { add(kotlinx.serialization.json.JsonPrimitive("twn")) }
            put("purpose", "入場\u0000查驗")
        }).getOrThrow()
        assertEquals(setOf(ZkPassportField.FULLNAME), ask.disclose)
        assertEquals(18, ask.minAge)
        assertEquals(listOf("TWN"), ask.nationalityIn)
        assertEquals("入場查驗", ask.purpose)
        assertFalse(ask.devMode)
        assertTrue(ZkPassportAsk.parse(buildJsonObject { put("minAge", "18") }).isFailure, "a number, not a string")
    }

    private class FakeSession : ZkPassportSession {
        override val state = MutableStateFlow<ZkPassportState>(ZkPassportState.Connecting)
        @Volatile var closed = false
        override fun close() { closed = true }
    }

    private class FakeVerifier : ZkPassportVerifier {
        val opened = ArrayList<Pair<ZkPassportRequest, FakeSession>>()
        override fun open(request: ZkPassportRequest, config: ZkPassportConfig, scope: CoroutineScope): ZkPassportSession =
            FakeSession().also { synchronized(opened) { opened += request to it } }
    }

    private fun result(proofs: List<ZkBrowserProof>, devMode: Boolean = false) = ZkPassportResult(
        verified = true, errors = emptyList(), version = "0.23.0", proofDate = 1_800_000_000, uniqueIdentifier = "0x01", identifierType = "nullifier",
        disclosed = ZkPassportDisclosed("P", "TWN", "TWN", "WANG", "XIAO MING", null, null, null, null, "td3"),
        minAge = 18, maxAge = null, nationalityIn = emptyList(), nationalityOut = emptyList(), issuingCountryIn = emptyList(),
        issuingCountryOut = emptyList(), boundData = null, devMode = devMode, proofs = proofs,
    )

    @Test
    fun aZkPassportRequestGoesFromLinksToAVerdictWithItsProofs() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeVerifier()
            val web = ZkPassportWeb(fake, "https://diw.example.org", "DIW 網頁查驗", VerifierLimits(maxSessions = 4, perAddress = 2), { ZkPassportConfig() }, scope)
            val ask = ZkPassportAsk(setOf(ZkPassportField.NATIONALITY), 18, emptyList(), emptyList(), "入場", devMode = false, faceMatch = true, strict = true)
            suspend fun opened(n: Int) = withTimeout(5.seconds) {
                while (synchronized(fake.opened) { fake.opened.size } < n) delay(10)
                synchronized(fake.opened) { fake.opened[n - 1] }
            }
            val created = assertIs<ZkPassportWeb.Created.Ok>(web.create(ask, "10.0.0.1")).session
            val (request, session) = opened(1)
            assertIs<ZkPassportWeb.Created.Ok>(web.create(ask, "10.0.0.1"))
            opened(2)
            assertIs<ZkPassportWeb.Created.Refused>(web.create(ask, "10.0.0.1"), "one address holds at most perAddress requests")
            assertEquals("diw.example.org", request.domain)
            assertEquals("DIW 網頁查驗", request.name)
            assertEquals(18, request.minAge)
            assertTrue(request.faceMatch!!.strict)
            assertNull(web.session(created.id, "wrong"), "the token guards the session")
            val s = web.session(created.id, created.token)!!
            assertEquals("connecting", web.json(s).str("state"))

            val url = "https://zkpassport.id/r?d=diw.example.org&t=abc&c=x&s=y"
            session.state.value = ZkPassportState.Waiting(url)
            val waiting = web.json(s)
            assertEquals("waiting", waiting.str("state"))
            val links = waiting["links"]!!.jsonArray.associate { it.jsonObject.str("id")!! to it.jsonObject.str("url")!! }
            assertEquals(url, links["zkpassport"])
            assertEquals("intent:///r?d=diw.example.org&t=abc&c=x&s=y#Intent;scheme=zkpassport;package=diw.wallet.app;end", links["diw"])
            assertEquals("zkpassport:///r?d=diw.example.org&t=abc&c=x&s=y", links["scheme"])
            assertEquals(url, web.url(s))
            assertTrue(web.proofs(s).isEmpty())

            val proof = ZkBrowserProof(ZkBrowserProof.BB6, "zkPassport disclose_bytes", null, byteArrayOf(1, 2), byteArrayOf(3), ByteArray(32))
            session.state.value = ZkPassportState.Done(result(listOf(proof)))
            val done = web.json(s)
            assertEquals("done", done.str("state"))
            val r = done.obj("result")!!
            assertTrue(r["accepted"]!!.jsonPrimitive.content.toBoolean(), r.toString())
            assertEquals(1, r["browserProofs"]!!.jsonPrimitive.content.toInt())
            assertTrue(r["disclosed"]!!.jsonArray.any { it.jsonObject.str("value") == "XIAO MING" })
            assertTrue(r["conditions"]!!.jsonArray.any { "18" in it.jsonObject.str("value")!! })
            assertEquals(listOf(proof), web.proofs(s))
            assertNull(web.url(s), "an answered request has no link")

            session.state.value = ZkPassportState.Done(result(emptyList(), devMode = true))
            assertFalse(web.json(s).obj("result")!!["accepted"]!!.jsonPrimitive.content.toBoolean(), "a mock document is never accepted")

            val other = assertIs<ZkPassportWeb.Created.Ok>(web.create(ask, "10.0.0.2")).session
            val otherSession = opened(3).second
            web.cancel(other)
            assertTrue(otherSession.closed)
            assertEquals("failed", web.json(other).str("state"))
            assertEquals("cancelled", web.json(other).str("code"))
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aRequestCancelledWhileConnectingIsClosedOnceItOpens() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val fake = FakeVerifier()
            val release = kotlinx.coroutines.CompletableDeferred<Unit>()
            val web = ZkPassportWeb(fake, "https://diw.example.org", "DIW 網頁查驗", VerifierLimits(), { release.await(); ZkPassportConfig() }, scope)
            val s = assertIs<ZkPassportWeb.Created.Ok>(web.create(ZkPassportAsk(emptySet(), 18, emptyList(), emptyList(), "test", devMode = false, faceMatch = false, strict = false), "10.0.0.1")).session
            web.cancel(s)
            assertEquals("cancelled", web.json(s).str("code"))
            release.complete(Unit)
            val opened = withTimeout(5.seconds) {
                while (synchronized(fake.opened) { fake.opened.isEmpty() }) delay(10)
                synchronized(fake.opened) { fake.opened.single().second }
            }
            withTimeout(5.seconds) { while (!opened.closed) delay(10) }
            assertEquals("cancelled", web.json(s).str("code"))
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun onlyProofsWithAKeyAndAKnownReleaseGoToTheBrowser() {
        val store = FileZkAssetStore.bundled(Files.createTempDirectory("diw-zk").toFile(), HttpClient(Java))
        val zk = VerifierZk(store, { false }, withCrs = false)
        val carried = ZkBrowserProof(ZkBrowserProof.BB6, "a", null, byteArrayOf(7), byteArrayOf(1), ByteArray(32))
        val missing = ZkBrowserProof(ZkBrowserProof.BB6, "b", "pdf_claim_v1.vk", null, byteArrayOf(1), ByteArray(32))
        val unknown = ZkBrowserProof("bb-9.0.0", "c", null, byteArrayOf(7), byteArrayOf(1), ByteArray(32))
        val json = zk.json(listOf(carried, missing, unknown))
        assertEquals(listOf("a"), json.map { (it as JsonObject).str("label") })
        assertNotNull((json.single() as JsonObject).str("vk"))
        assertFalse(zk.installed)
    }
}
