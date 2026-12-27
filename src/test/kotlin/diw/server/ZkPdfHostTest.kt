package diw.server

import diw.wallet.core.zk.RemoteZkPdfEngine
import diw.wallet.core.zk.ZkPdfCost
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPdfProofOutput
import diw.wallet.core.zk.ZkPdfRemote
import diw.wallet.core.zk.ZkPdfSegment
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkPdfVerifiedOutput
import diw.wallet.core.zk.ZkPdfWitness
import diw.wallet.core.zk.ZkProverHost
import diw.wallet.core.zk.ZkResult
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The owner's zkPDF prover against the wallet core's own client (fictional page data, a stand-in for the native prover). */
class ZkPdfHostTest {
    private val token = "zkpdf-test-token-0123456789abcdef"
    private val tokenHash = SigningIdentity.sha256Hex(token.encodeToByteArray())
    private val witness = ZkPdfWitness(listOf("private page".encodeToByteArray()), listOf(ByteArray(16) { 3 }))

    private fun statement(binding: Byte = 7) = ZkPdfStatement(
        ZkPdfStatement.DESKTOP, ByteArray(32) { binding },
        listOf(ZkPdfStatement.Window("content", ByteArray(32) { 1 }, 2, byteArrayOf(1, 2), byteArrayOf(3), null)),
        emptyList(), listOf(ZkPdfStatement.Slot(0, 0, 1)),
        listOf(ZkPdfStatement.DigitTable(byteArrayOf(70, 49), 1, IntArray(10) { it + 48 })),
        listOf(ZkPdfStatement.Predicate(0, 0, 0, 20260101)),
    )

    private val output = ZkPdfProofOutput(
        listOf(ZkPdfSegment("sha_content", 0, ByteArray(64) { 9 }, ByteArray(32) { 8 })),
        listOf(ByteArray(32) { 5 }), listOf("record".encodeToByteArray()), listOf(ByteArray(32) { 4 }), 12,
    )

    /** Proves by returning [output]; attests it only for the statement whose binding byte is 7. */
    private inner class FakeEngine(val gate: CompletableDeferred<Unit>? = null, @Volatile var installed: Boolean = true) : ZkPdfEngine {
        @Volatile var proved: ZkPdfStatement? = null
        override fun ready(composition: String, prover: Boolean) = installed
        override suspend fun check(statement: ZkPdfStatement, witness: ZkPdfWitness) = ZkResult.Ok(ZkPdfCost(1, 14656))
        override suspend fun prove(statement: ZkPdfStatement, witness: ZkPdfWitness, progress: (String, Int, Int) -> Unit): ZkResult<ZkPdfProofOutput> {
            assertContentEquals("private page".encodeToByteArray(), witness.privateData.single())
            proved = statement
            progress("sha_content", 0, 1)
            gate?.await()
            return ZkResult.Ok(output)
        }
        override suspend fun verify(statement: ZkPdfStatement, segments: List<ZkPdfSegment>): ZkResult<ZkPdfVerifiedOutput?> =
            ZkResult.Ok(if (statement.binding[0] == 7.toByte()) ZkPdfVerifiedOutput(output.midOuts, output.claimDigests) else null)
    }

    private fun config(extra: Map<String, String> = emptyMap()) = ServerConfig.from(
        mapOf(
            "public_url" to "https://diw.example.org", "features" to "zkpdf", "zkpdf_token_sha256" to tokenHash,
            "data_dir" to kotlin.io.path.createTempDirectory("diw-zkpdf").toString(),
        ) + extra,
    )

    private fun body() = ZkPdfRemote.encodeRequest(ZkPdfRemote.Request(ZkPdfRemote.newId(), statement(), witness)).toString().encodeToByteArray()

    private suspend fun until(condition: suspend () -> Boolean) = withContext(Dispatchers.Default) {
        withTimeout(10_000) { while (!condition()) delay(10) }
    }

    private fun JsonObject.state() = getValue("state").jsonPrimitive.content

    @Test
    fun theWalletProvesHereAndChecksTheResult() = testApplication {
        val engine = FakeEngine()
        application { module(Server(config(), zkPdfEngine = engine)) }
        val host = ZkProverHost("test", "http://localhost", token)
        val remote = RemoteZkPdfEngine(host, FakeEngine(), client, pollMillis = 10)
        assertEquals(ZkPdfHost.COMPOSITIONS, (remote.compositions() as ZkResult.Ok).value)
        val accepted = remote.prove(statement(), witness) { _, _, _ -> }
        assertTrue(accepted is ZkResult.Ok, accepted.toString())
        assertContentEquals(ByteArray(32) { 7 }, engine.proved!!.binding)
        // The prover checks its own proof before it hands it out.
        assertTrue(remote.prove(statement(binding = 6), witness) { _, _, _ -> } is ZkResult.Failed)
        val info = Json.parseToJsonElement(client.get("/info").bodyAsText()).jsonObject
        assertEquals("true", info.getValue("zkpdf").jsonObject.getValue("available").jsonPrimitive.content)
    }

    @Test
    fun everyRouteNeedsTheTokenAndOneProofRunsAtATime() = testApplication {
        val gate = CompletableDeferred<Unit>()
        application { module(Server(config(), zkPdfEngine = FakeEngine(gate))) }
        val jobs = "/v1/zkpdf/jobs"
        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/health").status)
        assertEquals(HttpStatusCode.Unauthorized, client.post(jobs) { bearerAuth("wrong-token-0123456789abcdef"); setBody(body()) }.status)
        assertEquals(HttpStatusCode.Unauthorized, client.get("$jobs/unknown").status)
        assertEquals(HttpStatusCode.Unauthorized, client.delete("$jobs/unknown").status)
        assertEquals(HttpStatusCode.BadRequest, client.post(jobs) { bearerAuth(token); setBody("{}") }.status)
        assertEquals(HttpStatusCode.NotFound, client.get("$jobs/unknown") { bearerAuth(token) }.status)

        val first = client.post(jobs) { bearerAuth(token); setBody(body()) }
        assertEquals(HttpStatusCode.Accepted, first.status)
        val id = Json.parseToJsonElement(first.bodyAsText()).jsonObject.getValue("id").jsonPrimitive.content
        suspend fun state() = Json.parseToJsonElement(client.get("$jobs/$id") { bearerAuth(token) }.bodyAsText()).jsonObject.state()
        assertEquals(HttpStatusCode.TooManyRequests, client.post(jobs) { bearerAuth(token); setBody(body()) }.status)
        assertEquals(HttpStatusCode.OK, client.delete("$jobs/$id") { bearerAuth(token) }.status)
        assertEquals("cancelled", state())
        gate.complete(Unit)
        // A result can be read again, for a poll whose answer was lost; deleting it drops it.
        val second = Json.parseToJsonElement(client.post(jobs) { bearerAuth(token); setBody(body()) }.bodyAsText()).jsonObject.getValue("id").jsonPrimitive.content
        suspend fun read() = client.get("$jobs/$second") { bearerAuth(token) }
        until { Json.parseToJsonElement(read().bodyAsText()).jsonObject.state() == "done" }
        assertEquals("done", Json.parseToJsonElement(read().bodyAsText()).jsonObject.state())
        assertEquals(HttpStatusCode.OK, client.delete("$jobs/$second") { bearerAuth(token) }.status)
        assertEquals(HttpStatusCode.NotFound, read().status)
    }

    /** The prover cannot stop at once: what it still reports, or even finishes, must not bring a cancelled job back. */
    @Test
    fun aCancelledJobStaysCancelled() = runBlocking<Unit> {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val started = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            val reported = CompletableDeferred<Unit>()
            val read = CompletableDeferred<Unit>()
            val engine = object : ZkPdfEngine by FakeEngine() {
                override suspend fun prove(statement: ZkPdfStatement, witness: ZkPdfWitness, progress: (String, Int, Int) -> Unit) =
                    withContext(NonCancellable) {
                        started.complete(Unit)
                        cancelled.await()
                        progress("sha_content", 0, 1)
                        reported.complete(Unit)
                        read.await()
                        ZkResult.Ok(output)
                    }
            }
            val host = ZkPdfHost(engine, { true }, { true })
            val id = (host.submit(ZkPdfRemote.parse(body()), scope) as ZkPdfHost.Submitted.Ok).id
            withTimeout(10_000) { started.await() }
            assertTrue(host.cancel(id))
            cancelled.complete(Unit)
            withTimeout(10_000) { reported.await() }
            assertEquals("cancelled", host.status(id)!!.state())
            read.complete(Unit)
            until { scope.coroutineContext.job.children.none() }
            assertEquals("cancelled", host.status(id)!!.state())
        } finally {
            scope.cancel()
        }
    }

    /** A server that just started takes jobs while the circuit files download; a failed download is reported and retried. */
    @Test
    fun jobsWaitForTheCircuitFiles() = runBlocking<Unit> {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val engine = FakeEngine(installed = false)
            val downloads = List(2) { CompletableDeferred<Boolean>() }
            var attempt = 0
            val host = ZkPdfHost(engine, { downloads[attempt++].await().also { engine.installed = it } }, { true })
            assertEquals(ZkPdfHost.COMPOSITIONS, host.compositions(scope))
            val first = (host.submit(ZkPdfRemote.parse(body()), scope) as ZkPdfHost.Submitted.Ok).id
            assertEquals("queued", host.status(first)!!.state())
            downloads[0].complete(false)
            until { host.status(first)!!.state() == "failed" }
            // After a failure the files count as missing, and asking starts the next attempt.
            assertEquals(emptyList(), host.compositions(scope))
            val second = (host.submit(ZkPdfRemote.parse(body()), scope) as ZkPdfHost.Submitted.Ok).id
            downloads[1].complete(true)
            until { host.status(second)!!.state() == "done" }
            assertEquals(2, attempt)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun theTokenIsTheOwnersNeverTheSharedOne() {
        val base = mapOf("public_url" to "https://diw.example.org", "features" to "zkpdf")
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(base) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(base + ("zktls_token_sha256" to tokenHash)) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(base + mapOf("zktls_token_sha256" to tokenHash, "zkpdf_token_sha256" to tokenHash)) }
        // The zkPassport prover's token serves both, as the wallet keeps one address and token for them.
        assertContentEquals(
            ServerConfig.from(base + ("zkpdf_token_sha256" to tokenHash)).zkPdfTokenHashes.single(),
            ServerConfig.from(base + ("zkpassport_token_sha256" to tokenHash)).zkPdfTokenHashes.single(),
        )
        assertNull(Server(ServerConfig.from(mapOf("public_url" to "https://diw.example.org"))).zkPdf)
    }
}
