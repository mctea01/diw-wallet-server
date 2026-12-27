package diw.server

import diw.testservers.zktls.ZkTlsRecordPage
import diw.testservers.zktls.ZkTlsTarget
import diw.wallet.core.did.DidResolver
import diw.wallet.core.zk.RemoteZkPdfEngine
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkPairedProver
import diw.wallet.core.zk.ZkPdfCost
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPdfProofOutput
import diw.wallet.core.zk.ZkPdfSegment
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkPdfVerifiedOutput
import diw.wallet.core.zk.ZkPdfWitness
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ZkTemplatePack
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zkpassport.ZkPassportPairedClient
import diw.wallet.core.zktls.NativeZkTlsEngine
import diw.wallet.core.zktls.WebProofCredentials
import diw.wallet.core.zktls.ZkTlsPlanner
import diw.wallet.core.zktls.ZkTlsProfiles
import diw.wallet.core.zktls.ZkTlsSessionRequest
import diw.wallet.core.zktls.ZkTlsTransport
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.request.get
import io.ktor.http.HttpStatusCode
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.add
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock

/** A temporary prover's zkPDF and zkTLS (DESIGN 3.10) against the wallet core's own paired client, through the TLS front. */
class PairedProverTest {
    private val packKey = runBlocking { Crypto.createEcPrivateKey(EcCurve.P256) }

    private fun freePort() = ServerSocket(0, 0, InetAddress.getLoopbackAddress()).use { it.localPort }

    private fun dir(): File = Files.createTempDirectory("diw-paired").toFile()

    private suspend fun packFile(port: Int): File {
        val pack = ZkTemplatePack(packVersion.incrementAndGet(), Clock.System.now(), listOf(ZkTlsRecordPage.profile(port)), emptyList())
        return File(dir(), "pack.jwt").apply { writeText(ZkTemplatePack.sign(pack, AsymmetricKey.AnonymousExplicit(packKey, Algorithm.ES256))) }
    }

    private class Running(val server: Server, val inner: Int, val data: File)

    private suspend fun <T> withProver(
        pagePort: Int, zkPdf: ZkPdfEngine? = null, tlsn: Boolean? = true, roots: List<ByteArray> = emptyList(), block: suspend (Running) -> T,
    ): T {
        val front = freePort()
        val inner = freePort()
        val data = dir()
        val url = "https://127.0.0.1:$front"
        val config = ServerConfig.from(
            mapOf(
                "public_url" to url, "features" to "zkpassport,zkpdf,zktls", "listen_host" to "127.0.0.1", "listen_port" to inner.toString(),
                "trust_forwarded" to "false", "data_dir" to data.path, "zktls_templates_file" to packFile(pagePort).path,
            ),
            pairing = true,
        )
        val tls = ProverTls.create(url)
        val server = Server(
            config, zkPdfEngine = zkPdf, zkPassportAvailable = false, zkTlsAvailable = tlsn, zkTlsRoots = roots,
            templateKeys = listOf(packKey.publicKey), proverCertificateSha256 = tls.certificateSha256,
        )
        server.templates!!.refresh()
        val engine = embeddedServer(CIO, port = inner, host = "127.0.0.1") { module(server) }.start(wait = false)
        val listener = tls.serve(front, inner)
        try {
            return block(Running(server, inner, data))
        } finally {
            listener.close()
            engine.stop(0, 0)
        }
    }

    private fun session(vararg fields: String) = buildJsonObject {
        put("profile", ZkTlsRecordPage.PROFILE_ID)
        putJsonArray("fields") { fields.forEach { add(it) } }
        put("purpose", "入學查核")
    }

    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.content

    @Test
    fun aPairedWalletMakesAZkPdfProofWithoutAToken() = runBlocking {
        val statement = ZkPdfStatement(
            ZkPdfStatement.PHONE, ByteArray(32) { 7 }, listOf(ZkPdfStatement.Window("content", ByteArray(32) { 1 }, 2, byteArrayOf(1, 2), byteArrayOf(3), null)),
            emptyList(), listOf(ZkPdfStatement.Slot(0, 0, 1)), listOf(ZkPdfStatement.DigitTable(byteArrayOf(70, 49), 1, IntArray(10) { it + 48 })),
            listOf(ZkPdfStatement.Predicate(0, 0, 0, 20260101)),
        )
        val witness = ZkPdfWitness(listOf("private page".encodeToByteArray()), listOf(ByteArray(16) { 3 }))
        // As large as a real desktop proof, so the sealed answer is one too.
        val output = ZkPdfProofOutput(listOf(ZkPdfSegment("sha_content", 0, ByteArray(200_000) { 9 }, ByteArray(32) { 8 })),
            listOf(ByteArray(32) { 5 }), listOf("record".encodeToByteArray()), listOf(ByteArray(32) { 4 }), 12)
        val engine = object : ZkPdfEngine {
            override fun ready(composition: String, prover: Boolean) = true
            override suspend fun check(statement: ZkPdfStatement, witness: ZkPdfWitness) = ZkResult.Ok(ZkPdfCost(1, 14656))
            override suspend fun prove(statement: ZkPdfStatement, witness: ZkPdfWitness, progress: (String, Int, Int) -> Unit): ZkResult<ZkPdfProofOutput> {
                assertEquals("private page", witness.privateData.single().decodeToString())
                progress("sha_content", 0, 1)
                delay(200)
                return ZkResult.Ok(output)
            }
            override suspend fun verify(statement: ZkPdfStatement, segments: List<ZkPdfSegment>): ZkResult<ZkPdfVerifiedOutput?> =
                ZkResult.Ok(ZkPdfVerifiedOutput(output.midOuts, output.claimDigests))
        }
        withProver(8443, zkPdf = engine, tlsn = false) { p ->
            val client = ZkPassportPairedClient.pair(p.server.pairing!!.newLink())
            assertEquals(setOf(ZkPairedProver.ZKPDF), client.features, "only what this build can do is offered")
            val remote = RemoteZkPdfEngine(client, engine, pollMillis = 5)
            assertEquals(ZkPdfHost.COMPOSITIONS, assertIs<ZkResult.Ok<List<String>>>(remote.compositions()).value)
            // Calls made at the same time keep their order, which the prover's replay check needs.
            val busy = async { (1..20).map { async { client.call("GET", "/v1/health", null).first } }.awaitAll() }
            val proved = assertIs<ZkResult.Ok<ZkPdfProofOutput>>(remote.prove(statement, witness) { _, _, _ -> })
            assertEquals(200_000, proved.value.segments.single().proof.size)
            assertTrue(busy.await().all { it == 200 })
            assertEquals(503, client.call("POST", "/zktls/sessions", session("name")).first)
            HttpClient(Java).use { http ->
                assertEquals(HttpStatusCode.Unauthorized, http.get("http://127.0.0.1:${p.inner}/v1/health").status)
            }
            client.end()
            val ended = assertIs<ZkResult.Failed>(remote.prove(statement, witness) { _, _, _ -> })
            assertTrue("配對" in ended.reason, ended.reason)
        }
    }

    @Test
    fun zkTlsSessionsListenOnTheLanForTheirOwnWalletOnly() = runBlocking {
        withProver(8443) { p ->
            val client = ZkPassportPairedClient.pair(p.server.pairing!!.newLink())
            val other = ZkPassportPairedClient.pair(p.server.pairing!!.newLink())
            assertTrue(ZkPairedProver.ZKTLS in client.features)
            assertEquals(400, client.call("POST", "/zktls/sessions", session("unknown")).first)
            val (code, first) = client.call("POST", "/zktls/sessions", session("name"))
            assertEquals(200, code, first.toString())
            HttpClient(Java).use { http ->
                val verified = ZkTlsSessionRequest.verify(ZkTlsSessionRequest.jwsOf(first!!.text("request")), DidResolver(http))
                assertEquals("127.0.0.1", assertIs<ZkTlsTransport.Lan>(verified.request.transports.single()).host)
                // Signed with a key of the prover's own that names no private address.
                val leaf = verified.chain!!.first()
                assertTrue("diw-prover.home.arpa" in leaf.subject.name, leaf.subject.name)
                val path = "/zktls/sessions/" + first.text("sessionId")
                assertEquals("waiting", client.call("GET", path, null).second!!.text("status"))
                assertEquals(404, other.call("GET", path, null).first)
                assertEquals(HttpStatusCode.NotFound, http.get("http://127.0.0.1:${p.inner}$path").status)
                // The next query replaces the one still waiting, and another wallet's stays.
                val others = other.call("POST", "/zktls/sessions", session("name")).second!!
                assertEquals(200, client.call("POST", "/zktls/sessions", session("name")).first)
                assertEquals(404, client.call("GET", path, null).first)
                assertEquals("waiting", other.call("GET", "/zktls/sessions/" + others.text("sessionId"), null).second!!.text("status"))
            }
        }
    }

    private fun tlsn(): Boolean {
        val status = (ZkNative.load(dir()) as? ZkResult.Ok)?.value
        return status != null && ZkBackend.TLSN in status.backends
    }

    /** The whole query of a paired wallet with TLSNotary: the page is read over the LAN session and a receipt issued. */
    @Test
    fun aPairedWalletProvesAPageAndGetsAReceipt() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        ZkTlsTarget(responder = ZkTlsRecordPage::respond).use { target ->
            withProver(target.port, tlsn = null, roots = listOf(target.caDer)) { p ->
                val client = ZkPassportPairedClient.pair(p.server.pairing!!.newLink())
                val created = assertNotNull(client.call("POST", "/zktls/sessions", session("name", "date")).second)
                HttpClient(Java).use { http ->
                    val verified = ZkTlsSessionRequest.verify(ZkTlsSessionRequest.jwsOf(created.text("request")), DidResolver(http))
                    val profile = ZkTlsProfiles.resolve(verified.request, allowInline = false)
                    val request = ZkTlsPlanner.request(profile, mapOf("serial" to ZkTlsRecordPage.SERIAL, "code" to ZkTlsRecordPage.CODE))
                    val holder = Crypto.createEcPrivateKey(EcCurve.P256).publicKey.toJwk()
                    val proved = NativeZkTlsEngine(http, { emptyList() }).prove(verified, profile, request, listOf(target.caDer), holder) {}
                    assertTrue(proved is ZkResult.Ok, proved.toString())
                    WebProofCredentials.checkReceipt(assertNotNull(proved.value.receipt), verified, DidResolver(http), holder, proved.value.outcome)
                    val path = "/zktls/sessions/" + created.text("sessionId")
                    val state = withTimeout(30_000) {
                        var s: JsonObject
                        do {
                            delay(100)
                            s = client.call("GET", path, null).second!!
                        } while (s.text("status") in setOf("waiting", "verifying"))
                        s
                    }
                    assertEquals("done", state.text("status"), state.toString())
                    assertEquals("true", state.text("receipt"))
                    assertTrue(ZkTlsRecordPage.NAME in state.toString() && ZkTlsRecordPage.SERIAL !in state.toString())
                }
            }
        }
    }
}
