package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.profile.bonds.BondsAgePackage
import diw.wallet.core.profile.bonds.BondsAgeRequest
import diw.wallet.core.profile.bonds.BondsAgeVerdict
import diw.wallet.core.profile.bonds.BondsAgeVerifier
import diw.wallet.core.profile.bonds.BondsCredentialSource
import diw.wallet.core.zk.OpenAcAgeCheck
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.OpenAcProfile
import diw.wallet.core.zk.ZkResult
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

/** The Bonds-compatible age verifier: relay round trip, server verification, limits and the trust rule. */
class BondsAgeTest {
    private val seen = mutableListOf<OpenAcAgeCheck>()
    private val fake = object : OpenAcAgeVerifier {
        override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> {
            seen += check
            return ZkResult.Ok(check.prepareProof.contentEquals(byteArrayOf(1, 2, 3)))
        }
    }

    private fun server(engine: OpenAcAgeVerifier?, limits: BondsAgeLimits = BondsAgeLimits()) = Server(
        ServerConfig(
            publicUrl = "https://diw.example.org",
            features = setOf(ServerConfig.FEATURE_BONDS_AGE),
            dataDir = Files.createTempDirectory("diw-server-test").toFile(),
            bondsAge = limits,
        ),
        ageVerifier = engine,
    )

    private suspend fun HttpClient.session(source: String, mode: String, z: String? = null): Pair<HttpStatusCode, JsonObject?> {
        val r = post("/api/zkp/sessions") {
            contentType(ContentType.Application.Json)
            val zField = z?.let { ",\"z\":$it" }.orEmpty()
            setBody("""{"credentialSource":"$source","minimumAge":20,"purpose":"test","mode":"$mode"$zField}""")
        }
        return r.status to (if (r.status == HttpStatusCode.OK) Json.parseToJsonElement(r.bodyAsText()).jsonObject else null)
    }

    private fun JsonObject.text(name: String) = this[name]!!.jsonPrimitive.content

    private fun request(s: JsonObject) = BondsAgeRequest.parse(s.text("request"))

    private suspend fun issuerDid() = DidKeys.didKeyJwkJcs(Crypto.createEcPrivateKey(EcCurve.P256).publicKey)

    private fun pkg(request: BondsAgeRequest, issuer: String, prepare: ByteArray = byteArrayOf(1, 2, 3),
                    profile: OpenAcProfile = OpenAcProfile.BONDS_V1) =
        BondsAgePackage(request, "birthdate", BondsAgeRequest.FORMAT_ROC, issuer, prepare, byteArrayOf(4, 5), 1200, 300,
            Clock.System.now(), profile)

    /** Posts to the response URL's path on the test host (the URL names the public address). */
    private suspend fun HttpClient.answer(request: BondsAgeRequest, body: String): HttpResponse =
        post(Url(request.responseUrl!!).encodedPath) { contentType(ContentType.Application.Json); setBody(body) }

    @Test
    fun relayReturnsTheCreatorsVerdictToTheHolder() = testApplication {
        val server = server(null)
        application { module(server) }
        val config = client.get("/api/zkp/config").bodyAsText()
        assertTrue("\"relay\"" in config && "\"server\"" !in config)
        assertEquals(HttpStatusCode.ServiceUnavailable, client.session("selfIssued", "server").first)

        val s = client.session("selfIssued", "relay").second!!
        val request = request(s)
        assertTrue(request.responseUrl!!.startsWith("https://diw.example.org/api/zkp/response/"))
        val status = "/api/zkp/sessions/${s.text("sessionId")}?token=${s.text("token")}"
        coroutineScope {
        val holder = async { client.answer(request, pkg(request, issuerDid()).encode()) }
        var posted: String? = null
        repeat(50) {
            if (posted == null) {
                posted = Json.parseToJsonElement(client.get(status).bodyAsText()).jsonObject["package"]?.jsonPrimitive?.content
                if (posted == null) delay(100)
            }
        }
        assertTrue(BondsAgePackage.parse(posted!!, request).prepareProof.contentEquals(byteArrayOf(1, 2, 3)))
        val verdictUrl = "/api/zkp/sessions/${s.text("sessionId")}/verdict?token=${s.text("token")}"
        assertEquals(HttpStatusCode.NotFound, client.post(verdictUrl.replaceAfter("token=", "wrong")) { setBody("{}") }.status)
        val answer = BondsAgeVerdict("accepted", true, null, 20, 4321)
        assertEquals(HttpStatusCode.OK, client.post(verdictUrl) { setBody(answer.encode()) }.status)
        val response = holder.await()
        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals(answer, BondsAgeVerdict.parse(response.bodyAsText()))
        assertEquals(HttpStatusCode.Conflict, client.post(verdictUrl) { setBody(answer.encode()) }.status)
        assertNull(Json.parseToJsonElement(client.get(status).bodyAsText()).jsonObject["package"], "an answered package is dropped")
        }
    }

    @Test
    fun theSamePackagePostedAgainGetsTheSameVerdict() = testApplication {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val slow = object : OpenAcAgeVerifier {
            override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> {
                started.complete(Unit)
                finish.await()
                return fake.verify(check)
            }
        }
        application { module(server(slow)) }
        val request = request(client.session("selfIssued", "server").second!!)
        val body = pkg(request, issuerDid()).encode()
        coroutineScope {
            val first = async { client.answer(request, body) }
            started.await()
            // The holder lost the connection and asks again while the check still runs.
            val again = async { client.answer(request, body) }
            assertEquals(HttpStatusCode.Conflict, client.answer(request, pkg(request, issuerDid()).encode()).status)
            finish.complete(Unit)
            for (r in listOf(first.await(), again.await(), client.answer(request, body))) {
                assertEquals(HttpStatusCode.OK, r.status)
                assertTrue(BondsAgeVerdict.parse(r.bodyAsText())!!.accepted)
            }
        }
        assertEquals(1, seen.size, "checked once")
        assertEquals(HttpStatusCode.Conflict, client.answer(request, pkg(request, issuerDid()).encode()).status)

        // Relayed: both posts wait for the creator, and a later one still reads the verdict.
        val s = client.session("selfIssued", "relay").second!!
        val relayed = request(s)
        val relayedBody = pkg(relayed, issuerDid()).encode()
        val status = "/api/zkp/sessions/${s.text("sessionId")}?token=${s.text("token")}"
        val answer = BondsAgeVerdict("accepted", true, null, 20, 4321)
        coroutineScope {
            val posts = List(2) { async { client.answer(relayed, relayedBody) } }
            while ("\"package\"" !in client.get(status).bodyAsText()) delay(50)
            assertEquals(HttpStatusCode.OK, client.post(status.replace("?", "/verdict?")) { setBody(answer.encode()) }.status)
            posts.forEach { assertEquals(answer, BondsAgeVerdict.parse(it.await().bodyAsText())) }
        }
        assertEquals(answer, BondsAgeVerdict.parse(client.answer(relayed, relayedBody).bodyAsText()))
        assertNull(Json.parseToJsonElement(client.get(status).bodyAsText()).jsonObject["package"])
    }

    /** A check that breaks down answers every post of the package at once and lets the session take another. */
    @Test
    fun aFailedCheckAnswersEveryWaitingPost() = testApplication {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        var broken = true
        val engine = object : OpenAcAgeVerifier {
            override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> {
                if (!broken) return fake.verify(check)
                started.complete(Unit)
                finish.await()
                throw IllegalStateException("backend down")
            }
        }
        application { module(server(engine)) }
        val request = request(client.session("selfIssued", "server").second!!)
        val body = pkg(request, issuerDid()).encode()
        withTimeout(30.seconds) {
            coroutineScope {
                val first = async { client.answer(request, body) }
                started.await()
                val again = async(start = CoroutineStart.UNDISPATCHED) { client.answer(request, body) }
                delay(300)
                finish.complete(Unit)
                assertEquals(HttpStatusCode.BadGateway, first.await().status)
                assertEquals(HttpStatusCode.BadGateway, again.await().status)
            }
        }
        broken = false
        assertTrue(BondsAgeVerdict.parse(client.answer(request, body).bodyAsText())!!.accepted)
    }

    /** Identical posts racing for a session share one answer: none is refused, and the proof is checked once. */
    @Test
    fun identicalPostsAtOnceShareOneAnswer() = runBlocking<Unit> {
        val engine = object : OpenAcAgeVerifier {
            override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> {
                delay(20)
                return fake.verify(check)
            }
        }
        val service = server(engine).bondsAge!!
        repeat(20) { round ->
            val session = (service.create(BondsCredentialSource.SELF_ISSUED, 20, "test", false, "address $round") as BondsAge.Created.Ok).session
            val body = pkg(session.request, issuerDid()).encode()
            val answers = withContext(Dispatchers.Default) { List(8) { async { service.respond(session.id, body) } }.awaitAll() }
            assertTrue(answers.all { it.first == HttpStatusCode.OK && it.second.accepted }, answers.toString())
        }
        assertEquals(20, seen.size)
    }

    @Test
    fun aCancelledSessionTakesNoAnswerAndFreesItsPlace() = testApplication {
        application { module(server(fake, BondsAgeLimits(perAddress = 1))) }
        val s = client.session("selfIssued", "server").second!!
        assertEquals(HttpStatusCode.TooManyRequests, client.session("selfIssued", "server").first)
        val cancel = "/api/zkp/sessions/${s.text("sessionId")}/cancel?token="
        assertEquals(HttpStatusCode.NotFound, client.post(cancel + "wrong").status)
        assertEquals(HttpStatusCode.OK, client.post(cancel + s.text("token")).status)
        assertEquals(HttpStatusCode.Gone, client.answer(request(s), pkg(request(s), issuerDid()).encode()).status)
        assertTrue(seen.isEmpty())

        // A holder already waiting for a relaying creator hears of it at once.
        val relayed = client.session("selfIssued", "relay").second!!
        coroutineScope {
            val holder = async { client.answer(request(relayed), pkg(request(relayed), issuerDid()).encode()) }
            val status = "/api/zkp/sessions/${relayed.text("sessionId")}?token=${relayed.text("token")}"
            while ("\"received\"" !in client.get(status).bodyAsText()) delay(50)
            assertEquals(HttpStatusCode.OK, client.post(status.replace("?", "/cancel?")).status)
            assertFalse(BondsAgeVerdict.parse(holder.await().bodyAsText())!!.accepted)
        }
        assertEquals(HttpStatusCode.OK, client.session("selfIssued", "server").first)
    }

    @Test
    fun serverModeChecksProofsAndNeedsAListedGovernmentIssuer() = testApplication {
        application { module(server(fake)) }
        assertTrue("\"server\"" in client.get("/api/zkp/config").bodyAsText())

        val self = request(client.session("selfIssued", "server").second!!)
        val other = BondsAgeRequest.create(20, self.source, "x", self.responseUrl)
        assertEquals(HttpStatusCode.BadRequest, client.answer(self, pkg(other, issuerDid()).encode()).status)
        val ok = client.answer(self, pkg(self, issuerDid()).encode())
        assertTrue(BondsAgeVerdict.parse(ok.bodyAsText())!!.accepted)
        assertEquals(self.nonce, seen.single().nonce)
        assertEquals(HttpStatusCode.Conflict, client.answer(self, pkg(self, issuerDid()).encode()).status)

        val bad = request(client.session("government", "server").second!!)
        val badVerdict = BondsAgeVerdict.parse(client.answer(bad, pkg(bad, issuerDid(), byteArrayOf(9)).encode()).bodyAsText())!!
        assertEquals(BondsAgeVerifier.PROOF_INVALID, badVerdict.reason)

        // Production accepts a government card only from an issuer on the TWDIW trust list (T2 or better).
        val gov = request(client.session("government", "server").second!!)
        val unlisted = BondsAgeVerdict.parse(client.answer(gov, pkg(gov, issuerDid()).encode()).bodyAsText())!!
        assertFalse(unlisted.accepted)
        assertEquals(BondsAgeVerifier.UNTRUSTED_ISSUER, unlisted.reason)
    }

    @Test
    fun relayRequestsAskForTheRelayingWalletsNewestProof() = testApplication {
        application { module(server(null)) }
        val config = Json.parseToJsonElement(client.get("/api/zkp/config").bodyAsText()).jsonObject
        assertEquals("[1,2]", config["packageVersions"].toString())
        assertNull(config["serverMaxPackageVersion"], "a relaying server checks nothing itself")
        assertEquals(OpenAcProfile.DEFAULT.packageVersion, request(client.session("selfIssued", "relay").second!!).maxPackageVersion)
        assertEquals(2, request(client.session("selfIssued", "relay", "2").second!!).maxPackageVersion)
        val bonds = client.session("selfIssued", "relay", "1").second!!
        assertEquals(1, request(bonds).maxPackageVersion)
        assertFalse("\"z\"" in bonds.text("request"), "a version 1 request is Bonds' own, without z")
        for (bad in listOf("0", "3", "\"2\"", "1.5", "null")) {
            assertEquals(HttpStatusCode.BadRequest, client.session("selfIssued", "relay", bad).first, "z=$bad")
        }
    }

    @Test
    fun serverRequestsFollowTheInstalledKeys() = testApplication {
        val bondsOnly = object : OpenAcAgeVerifier by fake {
            override val maxPackageVersion: Int get() = 1
        }
        application { module(server(bondsOnly)) }
        val config = Json.parseToJsonElement(client.get("/api/zkp/config").bodyAsText()).jsonObject
        assertEquals("1", config["serverMaxPackageVersion"].toString())
        // The wallet's own z does not matter in server mode: this server cannot check a newer proof.
        assertEquals(1, request(client.session("selfIssued", "server", "2").second!!).maxPackageVersion)
    }

    @Test
    fun aBondsProofIsAcceptedAndNoted() = testApplication {
        application { module(server(fake)) }
        suspend fun answered(profile: OpenAcProfile): JsonObject {
            val s = client.session("selfIssued", "server").second!!
            val request = request(s)
            assertEquals(2, request.maxPackageVersion)
            val verdict = BondsAgeVerdict.parse(client.answer(request, pkg(request, issuerDid(), profile = profile).encode()).bodyAsText())!!
            assertTrue(verdict.accepted)
            assertEquals(profile, seen.last().profile, "the package version picks the verifying keys")
            return Json.parseToJsonElement(client.get("/api/zkp/sessions/${s.text("sessionId")}?token=${s.text("token")}").bodyAsText()).jsonObject
        }
        val v2 = answered(OpenAcProfile.V2)
        assertEquals("2", v2["packageVersion"].toString())
        assertNull(v2["notice"])
        val v1 = answered(OpenAcProfile.BONDS_V1)
        assertEquals("1", v1["packageVersion"].toString())
        assertEquals(BondsAge.LEGACY_NOTICE, v1.text("notice"))
    }

    @Test
    fun sessionsAndPackagesAreBounded() = testApplication {
        application { module(server(fake, BondsAgeLimits(maxSessions = 3, perAddress = 2, maxPackageBytes = 64))) }
        repeat(2) { assertEquals(HttpStatusCode.OK, client.session("selfIssued", "relay").first) }
        assertEquals(HttpStatusCode.TooManyRequests, client.session("selfIssued", "relay").first)
        val r = client.post("/api/zkp/response/unknown") { setBody("x".repeat(65)) }
        assertEquals(HttpStatusCode.PayloadTooLarge, r.status)
        assertEquals(HttpStatusCode.Gone, client.post("/api/zkp/response/unknown") { setBody("{}") }.status)
    }
}
