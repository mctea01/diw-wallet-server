package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.signJws
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.DidTrustSource
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.BundledZkComponent
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.ultrahonkVerify
import diw.wallet.core.zk.native.bindings.zkpassportLegacyBackend
import diw.wallet.core.zkpassport.ZkPassportConfig
import diw.wallet.core.zkpassport.ZkPassportFaceMatchKind
import diw.wallet.core.zkpassport.ZkPassportRequest
import diw.wallet.core.zkpassport.ZkPassportSession
import diw.wallet.core.zkpassport.ZkPassportState
import diw.wallet.core.zkpassport.ZkPassportVerifier
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.http.formUrlEncode
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64Url
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** Zero-knowledge proofs of the web verifier verified by a federation member, once its user agrees (DESIGN 3.6). */
class ZkProofForwardingTest {
    private fun proof(n: Int, backend: String = ZkBrowserProof.BB6) = ZkBrowserProof(backend, "proof $n", null, ByteArray(64) { n.toByte() }, ByteArray(96) { 1 }, ByteArray(32) { 2 })

    /** A member that answers [replies] in turn, the last one for good, and keeps what it was sent. */
    private class Member(vararg val replies: FeatureReply?) {
        val sent = ArrayList<String>()
        val forwarding = ZkProofForwarding({ body, _ -> synchronized(sent) { sent += body; replies[minOf(sent.size, replies.size) - 1] } }, { listOf("https://run.example.org") }, { "client" }, emptyList())
    }

    private fun verified(n: Int) = FeatureReply(HttpStatusCode.OK, """{"verified":true,"checked":$n}""", src = "https://run.example.org")

    @Test
    fun onlyTheProofsTheirInputsAndKeysAreSent() {
        val sent = Json.parseToJsonElement(ZkVerifyFeature.body(listOf(proof(1)))).jsonObject
        assertEquals(setOf("proofs"), sent.keys)
        assertEquals(setOf("backend", "vk", "proof", "publicInputs"), sent["proofs"]!!.jsonArray.single().jsonObject.keys, "no label, request or disclosed value")
        val parsed = ZkVerifyFeature.parse(sent.toString())!!.single()
        assertContentEquals(proof(1).vk, parsed.vk)
        assertContentEquals(proof(1).proof, parsed.proof)
        listOf("{}", """{"proofs":[]}""", ZkVerifyFeature.body(listOf(proof(1, "bb-9"))), ZkVerifyFeature.body(List(ZkVerifyFeature.MAX_PROOFS + 1) { proof(1) }), "x")
            .forEach { assertNull(ZkVerifyFeature.parse(it), it.take(60)) }
    }

    @Test
    fun aMemberSaysWhichProofFailedAndNothingWhenItCannotTell() = runBlocking<Unit> {
        suspend fun answer(verify: suspend (ZkBrowserProof) -> Boolean?) =
            ZkVerifyFeature(verify = verify).answer(HttpMethod.Post, ZkVerifyFeature.PATH, ZkVerifyFeature.body(listOf(proof(1), proof(2))), "a")
        assertEquals("""{"verified":true,"checked":2}""", answer { true }.body)
        assertEquals("""{"verified":false,"failed":1}""", answer { it.vk!![0] != 2.toByte() }.body)
        assertEquals(HttpStatusCode.ServiceUnavailable, answer { null }.status)
        assertEquals(HttpStatusCode.BadRequest, ZkVerifyFeature { true }.answer(HttpMethod.Post, ZkVerifyFeature.PATH, "{}", "a").status)
    }

    @Test
    fun aFullMemberSaysItIsBusyInsteadOfKeepingMoreProofs() = runBlocking<Unit> {
        val gate = CompletableDeferred<Unit>()
        val feature = ZkVerifyFeature { gate.await(); true }
        suspend fun answer() = feature.answer(HttpMethod.Post, ZkVerifyFeature.PATH, ZkVerifyFeature.body(listOf(proof(1))), "a")
        val held = List(ZkVerifyFeature.MAX_OPEN) { async(start = CoroutineStart.UNDISPATCHED) { answer() } }
        assertTrue(feature.load().full)
        assertTrue(answer().busy)
        gate.complete(Unit)
        held.forEach { assertEquals(HttpStatusCode.OK, it.await().status) }
        assertFalse(feature.load().full)
        assertEquals(HttpStatusCode.OK, answer().status)
    }

    @Test
    fun anAnswerCountsOnlyWhenItCoversEveryProof() = runBlocking<Unit> {
        val proofs = listOf(proof(1), proof(2))
        suspend fun check(vararg replies: FeatureReply?) = Member(*replies).forwarding.check(proofs, "10.0.0.1", "en")
        assertEquals("run.example.org", assertIs<ZkProofCheck.Verified>(check(verified(2))).by)
        assertEquals("proof 2", assertIs<ZkProofCheck.Rejected>(check(FeatureReply(HttpStatusCode.OK, """{"verified":false,"failed":1}""", src = "https://run.example.org"))).label)
        assertEquals("unavailable", assertIs<ZkProofCheck.Unchecked>(check(verified(1))).code, "an answer about fewer proofs is none")
        assertEquals("unavailable", assertIs<ZkProofCheck.Unchecked>(check(FeatureReply(HttpStatusCode.OK, """{"verified":true,"checked":2}"""))).code, "nobody signed it")
        assertEquals("unavailable", assertIs<ZkProofCheck.Unchecked>(check(null)).code)
        assertEquals("busy", assertIs<ZkProofCheck.Unchecked>(check(FeatureReply.error(HttpStatusCode.TooManyRequests, "busy", ""))).code)
    }

    /**
     * What a member with the full library does with real proofs, of both Barretenberg releases (web/zk's fixture,
     * made by bb.js itself). Skipped where the library is left out or has no Barretenberg; CI builds it.
     */
    @Test
    fun realProofsVerifyUnderTheirKeysOnly() = runBlocking<Unit> {
        val fixture = Json.parseToJsonElement(File("web/zk/test/fixture.json").readText()).jsonObject
        fun real(release: String, backend: String): ZkBrowserProof {
            fun bytes(key: String) = fixture.getValue(release).jsonObject.str(key)!!.fromBase64Url()
            return ZkBrowserProof(backend, release, null, bytes("vk"), bytes("proof"), bytes("publicInputs"))
        }
        val bb6Proof = real("bb6", ZkBrowserProof.BB6)
        val bb5Proof = real("bb5", ZkBrowserProof.BB5)
        assertEquals(2, ZkVerifyFeature.parse(ZkVerifyFeature.body(listOf(bb6Proof, bb5Proof)))?.size, "real sizes fit the request")
        val dir = Files.createTempDirectory("diw-forward").toFile()
        val native = ZkNative.load(File(dir, "native"))
        assumeTrue(native is ZkResult.Ok && ZkBackend.NOIR_ULTRAHONK in native.value.backends, "no Barretenberg in this build")
        val bb5 = BundledZkComponent(File(dir, "native"), "diw_bb5").takeIf { it.present() }?.load()?.let { zkpassportLegacyBackend(it) }
        val feature = ZkVerifyFeature { p -> ultrahonkVerify(p.backend == ZkBrowserProof.BB5, p.vk!!, p.proof, p.publicInputs, null) }
        suspend fun answer(vararg proofs: ZkBrowserProof) = feature.answer(HttpMethod.Post, ZkVerifyFeature.PATH, ZkVerifyFeature.body(proofs.toList()), "a").body
        for (good in listOfNotNull(bb6Proof, bb5Proof.takeIf { bb5 != null })) {
            assertEquals("""{"verified":true,"checked":1}""", answer(good), good.label)
            val changed = good.publicInputs.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
            assertEquals("""{"verified":false,"failed":1}""", answer(good, ZkBrowserProof(good.backend, "", null, good.vk, good.proof, changed)), good.label)
        }
    }

    private class Asked(val config: ZkPassportConfig) : ZkPassportSession {
        override val state = MutableStateFlow<ZkPassportState>(ZkPassportState.Connecting)
        @Volatile var closed = false
        override fun close() { closed = true }
    }

    private class Holder : ZkPassportVerifier {
        val opened = CompletableDeferred<Asked>()
        override fun open(request: ZkPassportRequest, config: ZkPassportConfig, scope: CoroutineScope) = Asked(config).also { opened.complete(it) }
    }

    /** A zkPassport request whose holder has answered: its proofs wait for [block]'s decisions. */
    private fun zkPassport(member: Member, choice: String?, clock: () -> Instant = { Clock.System.now() }, block: suspend CoroutineScope.(ZkPassportWeb, ZkPassportWeb.Session, Asked) -> Unit) = runBlocking<Unit> {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val holder = Holder()
            val web = ZkPassportWeb(holder, "https://diw.example.org", "test", VerifierLimits(), { ZkPassportConfig() }, scope, forwarding = member.forwarding, clock = clock)
            val ask = ZkPassportAsk.parse(buildJsonObject { put("minAge", 18); choice?.let { put("forward", it) } }, "en").getOrThrow()
            val s = assertIs<ZkPassportWeb.Created.Ok>(web.create(ask, "10.0.0.1")).session
            block(web, s, withTimeout(5.seconds) { holder.opened.await() }.also { withTimeout(5.seconds) { while (s.session == null) delay(5) } })
        } finally {
            scope.cancel()
        }
    }

    private suspend fun ZkPassportWeb.until(s: ZkPassportWeb.Session, state: String): JsonObject = withTimeout(5.seconds) {
        while (json(s).str("state") != state) delay(5)
        json(s)
    }

    @Test
    fun zkPassportProofsWaitForTheVerifierBeforeTheyLeave() {
        val member = Member(null, verified(1))
        zkPassport(member, null) { web, s, holder ->
            assertFalse(web.forward(s, true), "nothing is asked yet")
            holder.state.value = ZkPassportState.Verifying
            val answer = async(Dispatchers.Default) { holder.config.proofChecker!!.check(listOf(proof(1))) }
            assertNull(web.until(s, "confirm").str("problem"))
            assertTrue(member.sent.isEmpty(), "nothing is sent before the verifier agrees")
            assertTrue(web.forward(s, true))
            // The first member gave no answer: the verifier is asked again, with the reason.
            withTimeout(5.seconds) { while (web.json(s).str("problem") == null) delay(5) }
            assertEquals(VerifierText.text("en", "forward_unavailable"), web.json(s).str("problem"))
            assertTrue(web.forward(s, true))
            assertEquals("run.example.org", assertIs<ZkProofCheck.Verified>(withTimeout(5.seconds) { answer.await() }).by)
            assertEquals(2, member.sent.size)
        }
    }

    @Test
    fun aVerifierCanRefuseOrDecideBeforehand() {
        val refused = Member(verified(1))
        zkPassport(refused, "ask") { web, s, holder ->
            holder.state.value = ZkPassportState.Verifying
            val answer = async(Dispatchers.Default) { holder.config.proofChecker!!.check(listOf(proof(1))) }
            web.until(s, "confirm")
            web.forward(s, false)
            assertEquals("declined", assertIs<ZkProofCheck.Unchecked>(withTimeout(5.seconds) { answer.await() }).code)
        }
        val never = Member(verified(1))
        zkPassport(never, "never") { _, _, holder -> assertEquals("declined", assertIs<ZkProofCheck.Unchecked>(holder.config.proofChecker!!.check(listOf(proof(1)))).code) }
        assertTrue(refused.sent.isEmpty() && never.sent.isEmpty(), "a refusal sends nothing")
        zkPassport(Member(verified(1)), "always") { _, _, holder -> assertIs<ZkProofCheck.Verified>(holder.config.proofChecker!!.check(listOf(proof(1)))) }
        assertTrue(ZkPassportAsk.parse(buildJsonObject { put("minAge", 18); put("forward", "yes") }).isFailure)
    }

    @Test
    fun aHolderThatAnsweredHasTimeToProveAndTheCheckIsNeverCutShort() {
        var now = Instant.fromEpochSeconds(1_800_000_000)
        zkPassport(Member(verified(1)), "always", { now }) { web, s, holder ->
            holder.state.value = ZkPassportState.Generating
            withTimeout(5.seconds) { while (s.connected == null) delay(20) }
            now += 25.minutes
            assertEquals("generating", web.json(s).str("state"), "the ten minutes are for scanning")
            holder.state.value = ZkPassportState.Verifying
            now += 25.minutes
            delay(700)
            assertEquals("verifying", web.json(s).str("state"))
            assertFalse(holder.closed)
            holder.state.value = ZkPassportState.Failed("connection")
            assertEquals("connection_lost", web.until(s, "failed").str("code"), "it was connected before")
        }
        zkPassport(Member(verified(1)), "always", { now }) { web, s, holder ->
            holder.state.value = ZkPassportState.Waiting("https://zkpassport.id/r?d=x")
            now += 11.minutes
            withTimeout(5.seconds) { while (!holder.closed) delay(20) }
            assertEquals("expired", web.json(s).str("state"), "nobody came")
        }
    }

    @Test
    fun theProjectsFaceMatchKindsAreAskedForByName() {
        fun ask(kinds: List<String>, apps: List<String> = emptyList(), face: Boolean = true) = ZkPassportAsk.parse(buildJsonObject {
            put("minAge", 18); put("faceMatch", face)
            put("faceKinds", JsonArray(kinds.map(::JsonPrimitive))); put("faceApps", JsonArray(apps.map(::JsonPrimitive)))
        })
        val key = ask(listOf("keyattest", "self"), listOf("com.example.wallet " + "AB:".repeat(31) + "AB")).getOrThrow()
        assertEquals(setOf(ZkPassportFaceMatchKind.KEY_ATTESTATION, ZkPassportFaceMatchKind.SELF), key.faceKinds)
        assertEquals("ab".repeat(32), key.faceApps.single().signers.single())
        assertTrue(ask(listOf("keyattest")).isFailure, "a key attested comparison names its apps")
        assertTrue(ask(listOf("self"), face = false).isFailure)
        assertTrue(ask(listOf("other")).isFailure)
    }

    /**
     * The standard verifier on its own routes, with a check that needs a zero-knowledge proof verified before it
     * trusts an issuer, as the zkPDF check of a document-derived credential does.
     */
    @Test
    fun aStandardAnswerIsCheckedAgainOnceTheVerifierAgrees() = testApplication {
        val member = Member(verified(1))
        val issuer = Crypto.createEcPrivateKey(EcCurve.P256)
        val iss = DidKeys.didKeyJwkJcs(issuer.publicKey)
        val trust = DidTrust(listOf(object : DidTrustSource {
            override suspend fun decide(d: String, role: TrustRole): TrustDecision? {
                if (d != iss || role != TrustRole.ISSUER) return null
                val answer = currentCoroutineContext()[RunningProofCheck]?.checker?.check(listOf(proof(1)))
                return if (answer is ZkProofCheck.Verified) TrustDecision(TrustTier.T1, TrustEnvironment.PRODUCTION, true, "issuer", emptySet()) else null
            }
        }))
        val url = "https://diw.example.org"
        val server = Server(ServerConfig(publicUrl = url, features = setOf(ServerConfig.FEATURE_VERIFIER), dataDir = Files.createTempDirectory("diw-forward").toFile()), checkStatus = false)
        val http = HttpClient(Java)
        val identity = TwdiwVerifier.Identity.load(Files.createTempDirectory("diw-forward").toFile())
        val standard = StandardVerifier(url, VerifierLimits(), SigningIdentity.create(url), identity,
            VerifierTrust.presentationVerifier(http, trust, TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), false), forwarding = member.forwarding)
        application { routing { verifierRoutes(server.verifier!!, standard, null, null, null, member.forwarding) } }

        val presets = Json.parseToJsonElement(client.get("/api/vp/presets").bodyAsText()).jsonObject
        assertEquals("run.example.org", presets.obj("forward")!!["hosts"]!!.jsonArray.single().jsonPrimitive.content)

        val holder = Crypto.createEcPrivateKey(EcCurve.P256)
        val did = DidKeys.didKeyJwkJcs(holder.publicKey)
        suspend fun sign(key: org.multipaz.crypto.EcPrivateKey, kid: String, payload: JsonObject) =
            signJws(buildJsonObject { put("alg", "ES256"); put("typ", "JWT"); put("kid", DidKeys.verificationMethod(kid)) }, payload, AsymmetricKey.AnonymousExplicit(key, Algorithm.ES256))
        suspend fun HttpResponse.json() = Json.parseToJsonElement(bodyAsText()).jsonObject
        suspend fun answered(choice: String): Pair<JsonObject, String> {
            val s = client.post("/api/vp/sessions") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject {
                    putJsonObject("dcql") {
                        putJsonArray("credentials") {
                            add(buildJsonObject {
                                put("id", "card"); put("format", "jwt_vc_json")
                                putJsonObject("meta") { putJsonArray("type_values") { add(buildJsonArray { add("VerifiableCredential") }) } }
                            })
                        }
                    }
                    put("responseMode", "direct_post"); put("forward", choice)
                }.toString())
            }.json()
            val link = s["links"]!!.jsonArray.first { it.jsonObject.str("id") == "openid4vp" }.jsonObject.str("url")!!
            val requestUri = java.net.URLDecoder.decode(link.substringAfter("request_uri=").substringBefore('&'), Charsets.UTF_8)
            val r = Jws.parse(client.get(Url(requestUri).encodedPath).bodyAsText()).payload
            val now = Clock.System.now().epochSeconds
            val vc = sign(issuer, iss, buildJsonObject {
                put("iss", iss); put("sub", did); put("nbf", now - 60); put("exp", now + 86_400)
                putJsonObject("vc") {
                    putJsonArray("@context") { add("https://www.w3.org/2018/credentials/v1") }
                    putJsonArray("type") { add("VerifiableCredential") }
                    putJsonObject("credentialSubject") { put("id", did); put("name", "test") }
                }
            })
            val vp = sign(holder, did, buildJsonObject {
                put("iss", did); put("aud", r.str("client_id")); put("nonce", r.str("nonce")); put("iat", now); put("nbf", now); put("exp", now + 300)
                putJsonObject("vp") {
                    putJsonArray("@context") { add("https://www.w3.org/2018/credentials/v1") }
                    putJsonArray("type") { add("VerifiablePresentation") }
                    put("holder", did)
                    putJsonArray("verifiableCredential") { add(vc) }
                }
            })
            client.post(Url(r.str("response_uri")!!).encodedPath) {
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(listOf("vp_token" to buildJsonObject { putJsonArray("card") { add(vp) } }.toString(), "state" to r.str("state")!!).formUrlEncode())
            }
            val path = "/api/vp/sessions/${s.str("sessionId")}"
            val query = "?token=${s.str("token")}"
            return client.get(path + query).json().obj("result")!! to "$path/forward$query"
        }
        suspend fun forward(path: String, allow: String = "true") = client.post(path) { contentType(ContentType.Application.Json); setBody("""{"allow":$allow}""") }
        fun JsonObject.accepted() = this["accepted"]!!.jsonPrimitive.content.toBoolean()

        val (first, path) = answered("ask")
        assertFalse(first.accepted())
        assertEquals("declined", first.obj("forward")!!.str("unchecked"))
        assertEquals("true", first.obj("forward")!!["ask"]!!.jsonPrimitive.content)
        assertTrue(member.sent.isEmpty(), "nothing is sent before the verifier agrees")
        assertEquals(HttpStatusCode.NotFound, forward(path.dropLast(2)).status)
        assertEquals(HttpStatusCode.BadRequest, forward(path, "false").status)
        val again = forward(path)
        assertEquals(HttpStatusCode.OK, again.status, again.bodyAsText())
        val result = again.json().obj("result")!!
        assertTrue(result.accepted(), result.toString())
        assertEquals("run.example.org", result.obj("forward")!!.str("by"))
        assertEquals(result, client.get(path.replace("/forward", "")).json().obj("result"), "the page's next poll reads the new result")
        val sent = member.sent.size
        assertEquals(result, forward(path).json().obj("result"))
        assertEquals(sent, member.sent.size, "a checked answer is not sent again")

        val (never, neverPath) = answered("never")
        assertEquals("false", never.obj("forward")!!["ask"]!!.jsonPrimitive.content)
        assertFalse(forward(neverPath).json().obj("result")!!.accepted())
        assertEquals(sent, member.sent.size)
        assertTrue(answered("always").first.accepted())
    }

    @Test
    fun aServerHasItsProofsVerifiedByTheMemberThatSharesIt() = runBlocking<Unit> {
        fun url() = "http://127.0.0.1:" + ServerSocket(0).use { it.localPort }
        fun dir(): File = Files.createTempDirectory("diw-forward").toFile()
        val anchorUrl = url()
        val memberUrl = url()
        val member = Server(ServerConfig.from(mapOf(
            "public_url" to memberUrl, "features" to "relay,federation", "data_dir" to dir().path,
            "federation_authority_hints" to anchorUrl, "federation_share" to "zk-verify",
        )), proofVerifier = { it.vk!![0] == 1.toByte() })
        val subordinates = File(dir(), "subordinates.json").apply {
            writeText(buildJsonObject {
                put("subordinates", JsonArray(listOf(Federation.enrolment(memberUrl, listOf(member.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)))))
            }.toString())
        }
        val anchor = Server(ServerConfig.from(mapOf(
            "public_url" to anchorUrl, "features" to "relay,federation", "data_dir" to dir().path,
            "federation_subordinates_file" to subordinates.path, "federation_forward" to "zk-verify",
        )))
        val engines = listOf(anchor to anchorUrl, member to memberUrl).map { (s, url) ->
            embeddedServer(CIO, port = Url(url).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = HttpClient(Java)
        try {
            val forwarding = ZkProofForwarding(assertNotNull(anchor.forwarder))
            assertEquals(listOf("127.0.0.1"), forwarding.hosts())
            assertEquals("127.0.0.1", assertIs<ZkProofCheck.Verified>(forwarding.check(listOf(proof(1), proof(1)), "10.0.0.1", "en")).by)
            assertEquals("proof 2", assertIs<ZkProofCheck.Rejected>(forwarding.check(listOf(proof(1), proof(2)), "10.0.0.1", "en")).label)
            // Only members may have proofs verified; a wallet or a stranger is refused at both.
            for (base in listOf(anchorUrl, memberUrl)) {
                val r = http.post(base + ZkVerifyFeature.PATH) { contentType(ContentType.Application.Json); setBody(ZkVerifyFeature.body(listOf(proof(1)))) }
                assertTrue(r.status == HttpStatusCode.Unauthorized || r.status == HttpStatusCode.Forbidden, "$base ${r.status}")
            }
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }
}
