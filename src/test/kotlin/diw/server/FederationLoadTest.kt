package diw.server

import diw.wallet.core.jose.Jws
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.cio.CIO
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.header
import io.ktor.server.request.httpMethod
import io.ktor.server.request.uri
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** Requests shared among federation members by how busy each is (DESIGN 4.2). */
class FederationLoadTest {
    private val token = "federation-load-token-0123456789"
    private val tokenHash = SigningIdentity.sha256Hex(token.encodeToByteArray())
    private val b64 = Base64.getEncoder()

    private fun url() = "http://127.0.0.1:" + ServerSocket(0).use { it.localPort }

    private fun dir(): File = Files.createTempDirectory("diw-load").toFile()

    /** Jobs that prove until they are cancelled, so a prover stays as busy as it was made. */
    private val endless = ZkPassportProving { _, _, _ -> awaitCancellation() }

    private fun server(url: String, features: String, extra: Map<String, String> = emptyMap()) = Server(
        ServerConfig.from(mapOf(
            "public_url" to url, "features" to "$features,federation", "data_dir" to dir().path, "zkpassport_token_sha256" to tokenHash, "zkpassport_queue" to "1",
        ) + extra),
        zkPassportProving = endless, zkPassportAvailable = true,
    )

    private fun subordinates(vararg members: Pair<String, Server>): String = File(dir(), "subordinates.json").apply {
        writeText(buildJsonObject {
            put("subordinates", JsonArray(members.map { (url, s) -> Federation.enrolment(url, listOf(s.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)) }))
        }.toString())
    }.path

    private fun engine(url: String, module: Application.() -> Unit): EmbeddedServer<*, *> =
        embeddedServer(CIO, port = Url(url).port, host = "127.0.0.1", module = module).start(wait = false)

    private suspend fun running(vararg servers: Pair<String, Application.() -> Unit>, block: suspend (HttpClient) -> Unit) {
        val engines = servers.map { (url, module) -> engine(url, module) }
        val http = HttpClient(Java)
        try {
            block(http)
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }

    private fun run(s: Server): Application.() -> Unit = { module(s) }

    private suspend fun HttpResponse.json() = Json.parseToJsonElement(bodyAsText()).jsonObject

    private suspend fun HttpResponse.error() = json()["error"]!!.jsonPrimitive.content

    /** The member that produced an answer. */
    private fun HttpResponse.source() = Jws.parse(headers[Forwardable.RESPONSE_HEADER]!!).payload["src"]!!.jsonPrimitive.content

    private val job = buildJsonObject {
        put("sod", b64.encodeToString(byteArrayOf(0x77, 1)))
        put("dg1", b64.encodeToString(byteArrayOf(0x61, 3)))
        put("query", buildJsonObject { put("age", buildJsonObject { put("gte", 18) }) })
        put("domain", "demo.example.org")
    }.toString()

    private suspend fun HttpClient.prove(base: String) = post("$base/zkpassport/v1/jobs") {
        header("Authorization", "Bearer $token")
        contentType(ContentType.Application.Json)
        setBody(job)
    }

    private val integrity = run {
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        mapOf(
            "play_integrity_cloud_project" to "123456789012", "play_integrity_public" to "true",
            "play_integrity_decryption_key" to b64.encodeToString(ByteArray(32) { 7 }),
            "play_integrity_verification_key" to b64.encodeToString(key.public.encoded),
        )
    }

    /** A token the server cannot open: counted like any other and answered 400, which shows who answered. */
    private suspend fun HttpClient.decode(base: String) = post("$base/integrity/v1/decode") {
        contentType(ContentType.Application.Json)
        setBody("""{"token":"a.b.c"}""")
    }

    @Test
    fun aNewJobGoesToTheProverWithRoom() = runBlocking<Unit> {
        val (anchorUrl, firstUrl, secondUrl) = List(3) { url() }
        val share = mapOf("federation_authority_hints" to anchorUrl, "federation_share" to "zkpassport")
        val first = server(firstUrl, "zkpassport", share)
        val second = server(secondUrl, "zkpassport", share)
        val anchor = server(anchorUrl, "relay", mapOf(
            "federation_subordinates_file" to subordinates(firstUrl to first, secondUrl to second), "federation_forward" to "zkpassport",
        ))
        running(anchorUrl to run(anchor), firstUrl to run(first), secondUrl to run(second)) { http ->
            // The first prover is full before the anchor hears of it.
            repeat(2) { assertEquals(HttpStatusCode.Accepted, http.prove(firstUrl).status) }
            assertEquals("busy", http.prove(firstUrl).error())
            assertEquals(FeatureLoad(2, 2), first.localLoad("zkpassport"))
            val jobs = List(2) {
                val r = http.prove(anchorUrl)
                assertEquals(HttpStatusCode.Accepted, r.status, r.bodyAsText())
                assertEquals(secondUrl, r.source())
                // Loads are for members: neither the wallet's headers nor the signed chain tells one.
                assertNull(r.headers[Forwardable.LOAD_HEADER])
                val chain = Jws.parse(r.headers[Forwardable.RESPONSE_HEADER]!!).payload["via"]!!.jsonObject["response"]!!.jsonPrimitive.content
                assertFalse("lod" in Jws.parse(chain).payload)
                r.json()["id"]!!.jsonPrimitive.content
            }
            // Every prover is full: the wallet hears so, not that the federation is down.
            val full = http.prove(anchorUrl)
            assertEquals(HttpStatusCode.TooManyRequests, full.status)
            assertEquals("busy", full.error())
            // A job stays with the member that took it, and room there is found again.
            val cancelled = http.delete("$anchorUrl/zkpassport/v1/jobs/${jobs.first()}") { header("Authorization", "Bearer $token") }
            assertEquals(HttpStatusCode.OK, cancelled.status)
            assertEquals(secondUrl, cancelled.source())
            assertEquals(secondUrl, http.prove(anchorUrl).source())
        }
    }

    @Test
    fun aFullAllowanceMovesOnButAWalletsOwnLimitDoesNot() = runBlocking<Unit> {
        val (anchorUrl, firstUrl, secondUrl) = List(3) { url() }
        val share = integrity + mapOf("federation_authority_hints" to anchorUrl, "federation_share" to "play-integrity", "play_integrity_per_address" to "3")
        val first = server(firstUrl, "play-integrity", share + ("play_integrity_total" to "1"))
        val second = server(secondUrl, "play-integrity", share + ("play_integrity_total" to "100"))
        val anchor = server(anchorUrl, "relay", mapOf(
            "federation_subordinates_file" to subordinates(firstUrl to first, secondUrl to second), "federation_forward" to "play-integrity",
            "play_integrity_public" to "true",
        ))
        running(anchorUrl to run(anchor), firstUrl to run(first), secondUrl to run(second)) { http ->
            // One request makes the anchor ask both; whoever answered, the first is then filled behind its back.
            assertEquals(HttpStatusCode.BadRequest, http.decode(anchorUrl).status)
            http.decode(firstUrl)
            assertEquals("busy", http.decode(firstUrl).error())
            val sources = List(2) { http.decode(anchorUrl) }.map { r ->
                assertEquals(HttpStatusCode.BadRequest, r.status, r.bodyAsText())
                r.source()
            }
            assertEquals(setOf(secondUrl), sources.toSet())
            // The same wallet reaches its own limit at the second member and is told so.
            val last = generateSequence { runBlocking { http.decode(anchorUrl) } }.take(3).first { it.status != HttpStatusCode.BadRequest }
            assertEquals(HttpStatusCode.TooManyRequests, last.status)
            assertEquals("rate_limited", last.error())
            assertEquals(secondUrl, last.source())
        }
    }

    /** A member from before loads: it does not read the question's signature and tells no load with its answers. */
    private fun older(target: String): Application.() -> Unit = {
        val http = HttpClient(Java)
        intercept(ApplicationCallPipeline.Call) {
            val question = call.request.uri.startsWith(Forwardable.CAPABILITIES_PATH)
            val sent = if (call.request.httpMethod == HttpMethod.Post) call.receiveLimited(1 shl 20) else null
            val r = http.request(target + call.request.uri) {
                method = call.request.httpMethod
                call.request.header("Authorization")?.let { header("Authorization", it) }
                call.request.header(Forwardable.HEADER)?.takeIf { !question }?.let { header(Forwardable.HEADER, it) }
                if (sent != null) {
                    contentType(ContentType.Application.Json)
                    setBody(sent)
                }
            }
            r.headers[Forwardable.RESPONSE_HEADER]?.let { call.response.header(Forwardable.RESPONSE_HEADER, it) }
            call.respondText(r.bodyAsText(), r.headers["Content-Type"]?.let(ContentType::parse) ?: ContentType.Application.Json, r.status)
            finish()
        }
    }

    @Test
    fun aMemberThatTellsNoLoadStillTakesPart() = runBlocking<Unit> {
        val (anchorUrl, oldUrl, newUrl, behindUrl) = List(4) { url() }
        val share = mapOf("federation_authority_hints" to anchorUrl, "federation_share" to "zkpassport")
        val old = server(oldUrl, "zkpassport", share)
        val new = server(newUrl, "zkpassport", share)
        val anchor = server(anchorUrl, "relay", mapOf(
            "federation_subordinates_file" to subordinates(oldUrl to old, newUrl to new), "federation_forward" to "zkpassport",
        ))
        val behind = engine(behindUrl, run(old))
        try {
            running(anchorUrl to run(anchor), oldUrl to older(behindUrl), newUrl to run(new)) { http ->
                val sources = List(4) {
                    val r = http.prove(anchorUrl)
                    assertEquals(HttpStatusCode.Accepted, r.status, r.bodyAsText())
                    r.source()
                }
                // The one with known room first, the other once that is full.
                assertEquals(listOf(newUrl, newUrl, oldUrl, oldUrl), sources)
                assertEquals("busy", http.prove(anchorUrl).error())
            }
        } finally {
            behind.stop(100, 500)
        }
    }

    @Test
    fun aFullServerLetsTheFederationTakeWhatItCannot() = runBlocking<Unit> {
        val (ownUrl, helperUrl) = List(2) { url() }
        val helper = server(helperUrl, "zkpassport,bonds-age,play-integrity", integrity + mapOf(
            "federation_authority_hints" to ownUrl, "federation_share" to "zkpassport,bonds-age,play-integrity",
        ))
        val own = server(ownUrl, "zkpassport,bonds-age,play-integrity", integrity + mapOf(
            "federation_subordinates_file" to subordinates(helperUrl to helper), "federation_forward" to "zkpassport,bonds-age,play-integrity",
            "bonds_age_max_sessions" to "1", "play_integrity_total" to "1",
        ))
        running(ownUrl to run(own), helperUrl to run(helper)) { http ->
            val jobs = List(3) {
                val r = http.prove(ownUrl)
                assertEquals(HttpStatusCode.Accepted, r.status, r.bodyAsText())
                r.source() to r.json()["id"]!!.jsonPrimitive.content
            }
            assertEquals(listOf(ownUrl, ownUrl, helperUrl), jobs.map { it.first })
            // The wallet keeps asking its own server, which reaches the job where it is; without the token nobody does.
            val away = "$ownUrl/zkpassport/v1/jobs/${jobs.last().second}"
            assertEquals(HttpStatusCode.Unauthorized, http.get(away).status)
            val state = http.get(away) { header("Authorization", "Bearer $token") }
            assertEquals(HttpStatusCode.OK, state.status, state.bodyAsText())
            assertEquals(helperUrl, state.source())
            assertEquals(ownUrl, http.get("$ownUrl/zkpassport/v1/jobs/${jobs.first().second}") { header("Authorization", "Bearer $token") }.source())
            assertEquals(HttpStatusCode.OK, http.delete(away) { header("Authorization", "Bearer $token") }.status)
            assertEquals(FeatureLoad(0, 2), helper.localLoad("zkpassport"))

            suspend fun session() = http.post("$ownUrl/api/zkp/sessions") {
                contentType(ContentType.Application.Json)
                setBody("""{"credentialSource":"government","minimumAge":20,"purpose":"test","mode":"relay"}""")
            }
            assertEquals(ownUrl, session().source())
            val second = session()
            assertEquals(helperUrl, second.source(), second.bodyAsText())
            val o = second.json()
            val polled = http.get("$ownUrl/api/zkp/sessions/${o["sessionId"]!!.jsonPrimitive.content}?token=${o["token"]!!.jsonPrimitive.content}")
            assertEquals("waiting", polled.json()["state"]!!.jsonPrimitive.content)
            val verdict = http.post("$ownUrl/api/zkp/sessions/${o["sessionId"]!!.jsonPrimitive.content}/verdict?token=${o["token"]!!.jsonPrimitive.content}") {
                contentType(ContentType.Application.Json)
                setBody("""{"status":"verified","accepted":true}""")
            }
            assertEquals(helperUrl, verdict.source())
            assertEquals(HttpStatusCode.Conflict, verdict.status, "no package came yet")

            assertEquals(ownUrl, http.decode(ownUrl).source())
            assertEquals(helperUrl, http.decode(ownUrl).source())
        }
    }

    /** The upstream counts the server in between as one client, so its limit is that server's and not the wallet's. */
    @Test
    fun anUpstreamsLimitIsTheServersOwn() = runBlocking<Unit> {
        val (ownerUrl, proxyUrl) = List(2) { url() }
        val owner = server(ownerUrl, "play-integrity", integrity + ("play_integrity_per_address" to "1"))
        val proxy = server(proxyUrl, "relay", mapOf("play_integrity_upstream" to ownerUrl, "play_integrity_public" to "true", "play_integrity_per_address" to "3"))
        running(ownerUrl to run(owner), proxyUrl to run(proxy)) { http ->
            assertEquals(HttpStatusCode.BadRequest, http.decode(proxyUrl).status)
            assertEquals("busy", http.decode(proxyUrl).error())
            assertEquals("rate_limited", http.decode(ownerUrl).error())
            http.decode(proxyUrl)
            assertEquals("rate_limited", http.decode(proxyUrl).error())
        }
    }

    @Test
    fun onlyMembersReadLoads() = runBlocking<Unit> {
        val (anchorUrl, midUrl, proverUrl) = List(3) { url() }
        val prover = server(proverUrl, "zkpassport", mapOf("federation_authority_hints" to midUrl, "federation_share" to "zkpassport"))
        val mid = server(midUrl, "relay", mapOf(
            "federation_authority_hints" to anchorUrl, "federation_share" to "zkpassport", "federation_subordinates_file" to subordinates(proverUrl to prover),
        ))
        val anchor = server(anchorUrl, "relay", mapOf("federation_forward" to "zkpassport", "federation_subordinates_file" to subordinates(midUrl to mid)))
        running(anchorUrl to run(anchor), midUrl to run(mid), proverUrl to run(prover)) { http ->
            assertEquals(HttpStatusCode.Accepted, http.prove(proverUrl).status)
            val public = http.get(proverUrl + Forwardable.CAPABILITIES_PATH).json()
            assertEquals(setOf("entity_id", "features"), public.keys)
            assertEquals(HttpStatusCode.Unauthorized, http.get(proverUrl + Forwardable.CAPABILITIES_PATH) { header(Forwardable.HEADER, "a.b.c") }.status)
            assertFalse("\"load\"" in http.get("$anchorUrl/info").bodyAsText())
            assertFalse("\"load\"" in http.get("$proverUrl/info").bodyAsText())
            // A member that only passes the feature on tells what the members below it have.
            val asking = FederationForwarder.Caller(anchorUrl, "client", 1, "", "id", false)
            assertEquals(mapOf("zkpassport" to FeatureLoad(1, 2)), mid.forwarder!!.loadsFor(asking, setOf("zkpassport")))
            // Nothing for the member the load would come from.
            assertTrue(mid.forwarder.loadsFor(asking.copy(entityId = proverUrl), setOf("zkpassport")).isEmpty())
        }
    }

    @Test
    fun aMemberIsAskedOnceWhileItsLoadIsRecent() = runBlocking<Unit> {
        var now = Instant.fromEpochSeconds(1_800_000_000)
        val loads = MemberLoads(object : Clock { override fun now() = now })
        var asked = 0
        suspend fun of(answer: FeatureLoad?) = loads.of("m", "oprf", 1.seconds) { asked++; answer?.let { mapOf("oprf" to it) } }
        assertEquals(FeatureLoad(1, 4), of(FeatureLoad(1, 4)))
        assertEquals(FeatureLoad(1, 4), of(FeatureLoad(2, 4)))
        assertEquals(1, asked)
        now += MemberLoads.KEEP
        assertNull(loads.known("m", "oprf"))
        assertEquals(FeatureLoad(3, 4), of(FeatureLoad(3, 4)))
        // No answer is not asked again for a minute, but what the member tells by itself counts at once.
        now += MemberLoads.KEEP
        assertNull(of(null))
        now += 59.seconds
        assertNull(of(FeatureLoad(0, 4)))
        assertEquals(3, asked)
        loads.note("m", "oprf", FeatureLoad.FULL)
        assertTrue(of(FeatureLoad(0, 4))!!.full)
        now += 1.minutes
        assertNull(loads.of("m", "oprf", 20.milliseconds) { delay(5.seconds); mapOf("oprf" to FeatureLoad(0, 4)) })
    }

    @Test
    fun loadsAreReadStrictly() {
        assertEquals(FeatureLoad(2, 3), FeatureLoad.parse(FeatureLoad(2, 3).toJson()))
        listOf("""{"used":-1,"capacity":3}""", """{"used":"1","capacity":3}""", """{"used":1}""", """{"used":1,"capacity":99999999999}""", "[]").forEach {
            assertNull(FeatureLoad.parse(Json.parseToJsonElement(it)), it)
        }
        assertNull(FeatureLoad.parse(null))
        assertTrue(FeatureLoad.FULL.full)
        assertEquals(1.0, FeatureLoad.FULL.ratio)
        assertEquals(FeatureLoad(Int.MAX_VALUE, 5), FeatureLoad.sum(listOf(FeatureLoad(Int.MAX_VALUE, 2), FeatureLoad(9, 3))))
        assertNotNull(FeatureReply.refusal(Admission.BUSY)).let { assertTrue(it.busy) }
        assertFalse(FeatureReply.refusal(Admission.RATE_LIMITED)!!.busy)
        assertNull(FeatureReply.refusal(Admission.OK))
    }
}
