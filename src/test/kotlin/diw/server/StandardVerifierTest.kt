package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.signJws
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.DidTrustSource
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.http.formUrlEncode
import io.ktor.server.testing.testApplication
import kotlinx.io.bytestring.encodeToByteString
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
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock

/** The standard web verifier: OpenID4VP 1.0 with DCQL by link, and Digital Credentials API requests. */
class StandardVerifierTest {
    private class Holder(val key: EcPrivateKey, val did: String)

    private suspend fun holder() = Crypto.createEcPrivateKey(EcCurve.P256).let { Holder(it, DidKeys.didKeyJwkJcs(it.publicKey)) }

    private fun trusted(did: () -> String) = DidTrust(listOf(object : DidTrustSource {
        override suspend fun decide(d: String, role: TrustRole): TrustDecision? =
            if (d == did()) TrustDecision(TrustTier.T1, TrustEnvironment.PRODUCTION, true, "測試發證者", emptySet()) else null
    }))

    private fun server(trust: DidTrust, token: String? = null) = Server(
        ServerConfig(
            publicUrl = "https://diw.example.org",
            features = setOf(ServerConfig.FEATURE_VERIFIER),
            dataDir = Files.createTempDirectory("diw-server-test").toFile(),
            verifierAccessToken = token,
        ),
        didTrust = trust, checkStatus = false,
    )

    /** A W3C VCDM 1.1 credential as a JWT, issued by a fresh did:key to [subject]. */
    private suspend fun credential(issuer: EcPrivateKey, subject: String, type: String = "EmployeeCard"): String {
        val iss = DidKeys.didKeyJwkJcs(issuer.publicKey)
        val now = Clock.System.now().epochSeconds
        return signJws(
            buildJsonObject { put("alg", "ES256"); put("typ", "JWT"); put("kid", DidKeys.verificationMethod(iss)) },
            buildJsonObject {
                put("iss", iss); put("sub", subject); put("nbf", now - 60); put("exp", now + 86_400)
                putJsonObject("vc") {
                    putJsonArray("@context") { add("https://www.w3.org/2018/credentials/v1") }
                    putJsonArray("type") { add("VerifiableCredential"); add(type) }
                    putJsonObject("credentialSubject") { put("id", subject); put("name", "王小明"); put("employeeId", "E-001") }
                }
            },
            AsymmetricKey.AnonymousExplicit(issuer, Algorithm.ES256),
        )
    }

    /** The holder's jwt_vp for [request], carrying [vc]. */
    private suspend fun presentation(h: Holder, vc: String, request: JsonObject, aud: String = request.str("client_id")!!): String {
        val now = Clock.System.now().epochSeconds
        return signJws(
            buildJsonObject { put("alg", "ES256"); put("typ", "JWT"); put("kid", DidKeys.verificationMethod(h.did)) },
            buildJsonObject {
                put("iss", h.did); put("aud", aud); put("nonce", request.str("nonce")); put("iat", now); put("nbf", now); put("exp", now + 300)
                putJsonObject("vp") {
                    putJsonArray("@context") { add("https://www.w3.org/2018/credentials/v1") }
                    putJsonArray("type") { add("VerifiablePresentation") }
                    put("holder", h.did)
                    putJsonArray("verifiableCredential") { add(vc) }
                }
            },
            AsymmetricKey.AnonymousExplicit(h.key, Algorithm.ES256),
        )
    }

    private fun w3cAsk(mode: String? = null, responseMode: String = "direct_post", prefix: String = "x509_san_dns") = buildJsonObject {
        putJsonObject("dcql") {
            putJsonArray("credentials") {
                add(buildJsonObject {
                    put("id", "employee"); put("format", "jwt_vc_json")
                    putJsonObject("meta") { putJsonArray("type_values") { add(buildJsonArray { add("VerifiableCredential"); add("EmployeeCard") }) } }
                    putJsonArray("claims") { add(buildJsonObject { putJsonArray("path") { add("credentialSubject"); add("name") } }) }
                })
            }
        }
        put("responseMode", responseMode); put("clientIdPrefix", prefix); put("purpose", "員工查驗")
        mode?.let { put("mode", it) }
    }

    private fun mdocAsk(mode: String? = null) = buildJsonObject {
        putJsonObject("dcql") {
            putJsonArray("credentials") {
                add(buildJsonObject {
                    put("id", "mdl"); put("format", "mso_mdoc")
                    putJsonObject("meta") { put("doctype_value", "org.iso.18013.5.1.mDL") }
                    putJsonArray("claims") { add(buildJsonObject { putJsonArray("path") { add("org.iso.18013.5.1"); add("age_over_18") } }) }
                })
            }
        }
        mode?.let { put("mode", it) }
    }

    private suspend fun HttpClient.create(body: JsonObject, token: String? = null) = post("/api/vp/sessions") {
        contentType(ContentType.Application.Json); token?.let { header("Authorization", "Bearer $it") }; setBody(body.toString())
    }

    private suspend fun HttpClient.json(path: String) = Json.parseToJsonElement(get(path).bodyAsText()).jsonObject

    private fun links(s: JsonObject) = s["links"]!!.jsonArray.associate { it.jsonObject.str("id")!! to it.jsonObject.str("url")!! }

    private suspend fun HttpClient.requestOf(s: JsonObject): Jws {
        val url = links(s)["openid4vp"]!!
        val requestUri = java.net.URLDecoder.decode(url.substringAfter("request_uri=").substringBefore('&'), Charsets.UTF_8)
        val r = get(Url(requestUri).encodedPath)
        assertEquals(HttpStatusCode.OK, r.status)
        return Jws.parse(r.bodyAsText())
    }

    @Test
    fun thePageListsEveryCredentialTheWalletHoldsAndMayCallTheDigitalCredentialsApi() = testApplication {
        application { module(server(trusted { "x" })) }
        val page = client.get("/verify")
        assertEquals("digital-credentials-get=(self)", page.headers["Permissions-Policy"])
        val presets = client.json("/api/vp/presets")
        assertTrue(presets["standard"]!!.jsonPrimitive.content.toBoolean())
        val ids = presets["presets"]!!.jsonArray.map { it.jsonObject.str("id") }
        listOf("eudi-pid-sdjwt", "eudi-pid-mdoc", "mdl-identity", "photo-id", "travel-derived", "document-derived", "identity-bundle", "bonds-household", "bonds-income", "bonds-insurance", "w3c-jwt", "w3c-ldp", "twdiw", "moica")
            .forEach { assertTrue(it in ids, "$it is offered") }
    }

    @Test
    fun theVerdictIsInTheLanguageThePageShowsWhenTheHolderAnswers() = testApplication {
        val issuer = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerDid = DidKeys.didKeyJwkJcs(issuer.publicKey)
        application { module(server(trusted { issuerDid })) }
        val h = holder()
        suspend fun answer(create: String, poll: String?): JsonObject {
            val s = Json.parseToJsonElement(client.create(JsonObject(w3cAsk() + ("lang" to JsonPrimitive(create)))).bodyAsText()).jsonObject
            assertEquals(VerifierText.text(create, "link_diw"), s["links"]!!.jsonArray.first().jsonObject.str("label"))
            val session = "/api/vp/sessions/${s.str("sessionId")}?token=${s.str("token")}"
            poll?.let { client.json("$session&lang=$it") }
            val r = client.requestOf(s).payload
            val vp = buildJsonObject { putJsonArray("employee") { add(presentation(h, credential(issuer, h.did), r)) } }
            client.post(Url(r.str("response_uri")!!).encodedPath) {
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(listOf("vp_token" to vp.toString(), "state" to r.str("state")!!).formUrlEncode())
            }
            return client.json(session).obj("result")!!
        }
        val english = answer("en", null)
        assertEquals(VerifierText.text("en", "sum_passed"), english.str("summary"))
        assertEquals("sum_passed", english.obj("summaryMsg")!!.str("key"), "the page can word it in another language")
        assertEquals("en", english.str("language"))
        val rule = english["credentials"]!!.jsonArray.single().jsonObject.obj("rule")!!.str("detail")!!
        assertFalse(Regex("\\p{IsHan}").containsMatchIn(rule.replace("測試發證者", "")), rule)
        val switched = answer("en", "ja")
        assertEquals("ja", switched.str("language"))
        assertEquals(VerifierText.text("ja", "sum_passed"), switched.str("summary"))
        assertTrue(rule != switched["credentials"]!!.jsonArray.single().jsonObject.obj("rule")!!.str("detail"), "core's wording follows as well")
    }

    @Test
    fun aW3cJwtCredentialIsVerifiedThroughALinkAndAnEncryptedResponse() = testApplication {
        val issuer = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerDid = DidKeys.didKeyJwkJcs(issuer.publicKey)
        application { module(server(trusted { issuerDid })) }
        val h = holder()
        val vc = credential(issuer, h.did)

        // Plain direct_post with the x509_san_dns client id.
        val s1 = Json.parseToJsonElement(client.create(w3cAsk()).bodyAsText()).jsonObject
        assertEquals("x509_san_dns:diw.example.org", s1.str("clientId"))
        val l1 = links(s1)
        assertTrue(l1["diw"]!!.startsWith("intent://?client_id=") && "package=diw.wallet.app" in l1["diw"]!!, l1.toString())
        assertFalse("haip" in l1, "W3C credentials are not part of HAIP")
        val jws1 = client.requestOf(s1)
        assertEquals("oauth-authz-req+jwt", jws1.header.str("typ"))
        assertNotNull(jws1.x5c, "an x509 client id carries its certificate")
        jws1.verify(diw.wallet.core.jose.VerificationKey.fromCertificate(jws1.x5c!!.certificates.first()))
        val r1 = jws1.payload
        assertEquals("direct_post", r1.str("response_mode"))
        assertTrue("jwt_vc_json" in (r1.obj("client_metadata")?.obj("vp_formats_supported")?.keys ?: emptySet()), r1.toString())
        val vpToken1 = buildJsonObject { putJsonArray("employee") { add(presentation(h, vc, r1)) } }
        val answered = client.post(Url(r1.str("response_uri")!!).encodedPath) {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(listOf("vp_token" to vpToken1.toString(), "state" to r1.str("state")!!).formUrlEncode())
        }
        assertEquals(HttpStatusCode.OK, answered.status, answered.bodyAsText())
        val done = client.json("/api/vp/sessions/${s1.str("sessionId")}?token=${s1.str("token")}")
        assertEquals("done", done.str("state"))
        val result = done.obj("result")!!
        assertTrue(result["accepted"]!!.jsonPrimitive.content.toBoolean(), result.toString())
        assertEquals(0, result["browserProofs"]!!.jsonPrimitive.content.toInt(), "no zero-knowledge proof to check again")
        assertEquals(HttpStatusCode.NotFound, client.get("/api/vp/sessions/${s1.str("sessionId")}/proofs?token=${s1.str("token")}").status,
            "without verifier_zk there is no browser check")
        val cred = result["credentials"]!!.jsonArray.single().jsonObject
        assertEquals("TRUSTED_ISSUER", cred.str("assurance"))
        assertTrue(cred["claims"]!!.jsonArray.any { it.jsonObject.str("value") == "王小明" }, cred.toString())
        assertEquals(HttpStatusCode.NotFound, client.get(Url(client.requestOfUri(s1)).encodedPath).status, "an answered request is not served again")

        // Encrypted direct_post.jwt with the x509_hash client id; a presentation to another audience fails.
        val s2 = Json.parseToJsonElement(client.create(w3cAsk(responseMode = "direct_post.jwt", prefix = "x509_hash")).bodyAsText()).jsonObject
        assertTrue(s2.str("clientId")!!.startsWith("x509_hash:"))
        val r2 = client.requestOf(s2).payload
        assertEquals("direct_post.jwt", r2.str("response_mode"))
        val jwk = r2.obj("client_metadata")!!.obj("jwks")!!["keys"]!!.jsonArray.first().jsonObject
        val plain = buildJsonObject {
            putJsonObject("vp_token") { putJsonArray("employee") { add(presentation(h, vc, r2, aud = "x509_san_dns:other.example")) } }
            put("state", r2.str("state"))
        }
        val jwe = JsonWebEncryption.encrypt(
            claimsSet = plain,
            recipientPublicKey = EcPublicKey.fromJwk(jwk),
            encAlg = Algorithm.A128GCM,
            apu = "wallet-nonce".encodeToByteString(),
            apv = r2.str("nonce")!!.encodeToByteString(),
            kid = jwk.str("kid"),
        )
        client.post(Url(r2.str("response_uri")!!).encodedPath) {
            contentType(ContentType.Application.FormUrlEncoded); setBody(listOf("response" to jwe).formUrlEncode())
        }
        val refused = client.json("/api/vp/sessions/${s2.str("sessionId")}?token=${s2.str("token")}").obj("result")!!
        assertFalse(refused["accepted"]!!.jsonPrimitive.content.toBoolean(), refused.toString())
        assertTrue("aud" in refused.toString(), refused.toString())
    }

    private suspend fun HttpClient.requestOfUri(s: JsonObject): String =
        java.net.URLDecoder.decode(links(s)["openid4vp"]!!.substringAfter("request_uri=").substringBefore('&'), Charsets.UTF_8)

    @Test
    fun anUntrustedIssuerOrAnotherHoldersCredentialIsNotAccepted() = testApplication {
        val issuer = Crypto.createEcPrivateKey(EcCurve.P256)
        application { module(server(trusted { "did:key:nobody" })) }
        val h = holder()
        suspend fun answer(vc: String): JsonObject {
            val s = Json.parseToJsonElement(client.create(w3cAsk()).bodyAsText()).jsonObject
            val r = client.requestOf(s).payload
            client.post(Url(r.str("response_uri")!!).encodedPath) {
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(listOf("vp_token" to buildJsonObject { putJsonArray("employee") { add(presentation(h, vc, r)) } }.toString(), "state" to r.str("state")!!).formUrlEncode())
            }
            return client.json("/api/vp/sessions/${s.str("sessionId")}?token=${s.str("token")}").obj("result")!!
        }
        val untrusted = answer(credential(issuer, h.did))
        assertFalse(untrusted["accepted"]!!.jsonPrimitive.content.toBoolean(), untrusted.toString())
        val other = answer(credential(issuer, holder().did))
        assertFalse(other["accepted"]!!.jsonPrimitive.content.toBoolean())
        assertTrue("not the presentation holder" in other.toString(), other.toString())
    }

    @Test
    fun aKeyInTheHeaderThatIsNotTheClaimedHoldersIsRefused() = testApplication {
        val issuer = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerDid = DidKeys.didKeyJwkJcs(issuer.publicKey)
        application { module(server(trusted { issuerDid })) }
        val victim = holder()
        val vc = credential(issuer, victim.did)
        val attacker = Crypto.createEcPrivateKey(EcCurve.P256)
        val s = Json.parseToJsonElement(client.create(w3cAsk()).bodyAsText()).jsonObject
        val r = client.requestOf(s).payload
        val now = Clock.System.now().epochSeconds
        // Someone else's credential, signed with the presenter's own key carried in the header and the victim as iss.
        val forged = signJws(
            buildJsonObject { put("alg", "ES256"); put("typ", "JWT"); put("jwk", attacker.publicKey.toJwk()) },
            buildJsonObject {
                put("iss", victim.did); put("aud", r.str("client_id")); put("nonce", r.str("nonce")); put("iat", now)
                putJsonObject("vp") {
                    putJsonArray("type") { add("VerifiablePresentation") }
                    putJsonArray("verifiableCredential") { add(vc) }
                }
            },
            AsymmetricKey.AnonymousExplicit(attacker, Algorithm.ES256),
        )
        client.post(Url(r.str("response_uri")!!).encodedPath) {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(listOf("vp_token" to buildJsonObject { putJsonArray("employee") { add(forged) } }.toString(), "state" to r.str("state")!!).formUrlEncode())
        }
        val result = client.json("/api/vp/sessions/${s.str("sessionId")}?token=${s.str("token")}").obj("result")!!
        assertFalse(result["accepted"]!!.jsonPrimitive.content.toBoolean(), result.toString())
        assertTrue("not a key of" in result.toString(), result.toString())
    }

    @Test
    fun digitalCredentialsApiRequestsCarryEveryProtocolTheQueryAllows() = testApplication {
        application { module(server(trusted { "x" })) }
        fun protocols(s: JsonObject) = s.obj("dcApi")!!.obj("digital")!!["requests"]!!.jsonArray.map { it.jsonObject.str("protocol") }

        val mdoc = Json.parseToJsonElement(client.create(mdocAsk("dcapi")).bodyAsText()).jsonObject
        assertEquals("https://diw.example.org", mdoc.str("origin"))
        assertEquals(listOf("openid4vp-v1-signed", "openid4vp-v1-unsigned", "org-iso-mdoc"), protocols(mdoc))
        val signed = mdoc.obj("dcApi")!!.obj("digital")!!["requests"]!!.jsonArray.first().jsonObject.obj("data")!!.str("request")!!
        val payload = Jws.parse(signed).payload
        assertEquals(listOf("https://diw.example.org"), payload["expected_origins"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("dc_api.jwt", payload.str("response_mode"))

        val w3c = Json.parseToJsonElement(client.create(w3cAsk("dcapi")).bodyAsText()).jsonObject
        assertEquals(listOf("openid4vp-v1-signed", "openid4vp-v1-unsigned"), protocols(w3c), "Annex C only carries mdoc")
        val mixedAsk = buildJsonObject {
            putJsonObject("dcql") {
                put("credentials", JsonArray(mdocAsk().obj("dcql")!!["credentials"]!!.jsonArray + w3cAsk().obj("dcql")!!["credentials"]!!.jsonArray))
            }
            put("mode", "dcapi")
        }
        val mixed = Json.parseToJsonElement(client.create(mixedAsk).bodyAsText()).jsonObject
        assertEquals(listOf("openid4vp-v1-signed", "openid4vp-v1-unsigned"), protocols(mixed), "Annex C is not offered when it cannot answer every query")

        // A response in no known protocol, or garbage, is refused and leaves the session open.
        val path = "/api/vp/sessions/${mdoc.str("sessionId")}/dcapi?token=${mdoc.str("token")}"
        val unknown = client.post(path) { contentType(ContentType.Application.Json); setBody("""{"protocol":"other","data":{}}""") }
        assertEquals(HttpStatusCode.BadRequest, unknown.status)
        val broken = client.post(path) { contentType(ContentType.Application.Json); setBody("""{"protocol":"org-iso-mdoc","data":{"response":"AAAA"}}""") }
        assertEquals(HttpStatusCode.OK, broken.status, "a response that cannot be read ends the session with a verdict")
        assertFalse(Json.parseToJsonElement(broken.bodyAsText()).jsonObject.obj("result")!!["accepted"]!!.jsonPrimitive.content.toBoolean())
    }

    @Test
    fun aDeclinedCancelledOrAnsweredSessionNoLongerHoldsAPlace() = testApplication {
        application { module(server(trusted { "x" })) }
        val open = (1..8).map { Json.parseToJsonElement(client.create(w3cAsk()).bodyAsText()).jsonObject }
        assertEquals(HttpStatusCode.TooManyRequests, client.create(w3cAsk()).status, "eight sessions wait for a holder")

        // The holder's wallet will not answer: its error response with the request's state ends the session.
        val first = open[0]
        val r = client.requestOf(first).payload
        assertEquals("scanned", client.json("/api/vp/sessions/${first.str("sessionId")}?token=${first.str("token")}").str("state"))
        val forged = client.post(Url(r.str("response_uri")!!).encodedPath) {
            contentType(ContentType.Application.FormUrlEncoded); setBody(listOf("error" to "access_denied", "state" to "other").formUrlEncode())
        }
        assertEquals(HttpStatusCode.BadRequest, forged.status, "an error without the request's state is not the holder's answer")
        val declined = client.post(Url(r.str("response_uri")!!).encodedPath) {
            contentType(ContentType.Application.FormUrlEncoded); setBody(listOf("error" to "access_denied", "state" to r.str("state")!!).formUrlEncode())
        }
        assertEquals(HttpStatusCode.OK, declined.status, declined.bodyAsText())
        val done = client.json("/api/vp/sessions/${first.str("sessionId")}?token=${first.str("token")}")
        assertEquals("done", done.str("state"))
        assertEquals("access_denied", done.obj("result")!!.str("error"))
        assertTrue("持卡人拒絕出示" in done.obj("result")!!.str("summary")!!, done.toString())
        assertEquals(HttpStatusCode.OK, client.create(w3cAsk()).status, "the declined session gave its place back")

        // The page cancels a session: the wallet can no longer fetch it and the place is free.
        val second = open[1]
        assertEquals(HttpStatusCode.OK, client.post("/api/vp/sessions/${second.str("sessionId")}/cancel?token=${second.str("token")}").status)
        assertEquals(HttpStatusCode.NotFound, client.get(Url(client.requestOfUri(second)).encodedPath).status)
        assertEquals(HttpStatusCode.NotFound, client.get("/api/vp/sessions/${second.str("sessionId")}?token=${second.str("token")}").status)
        assertEquals(HttpStatusCode.OK, client.create(w3cAsk()).status, "the cancelled session gave its place back")
        assertEquals(HttpStatusCode.TooManyRequests, client.create(w3cAsk()).status)
    }

    @Test
    fun keptResultsHaveTheirOwnBound() = testApplication {
        application { module(server(trusted { "x" })) }
        // Eight places per address keep at most 32 finished sessions; older ones are dropped first.
        val declined = (1..34).map {
            val s = Json.parseToJsonElement(client.create(w3cAsk()).bodyAsText()).jsonObject
            val r = client.requestOf(s).payload
            val answer = client.post(Url(r.str("response_uri")!!).encodedPath) {
                contentType(ContentType.Application.FormUrlEncoded); setBody(listOf("error" to "access_denied", "state" to r.str("state")!!).formUrlEncode())
            }
            assertEquals(HttpStatusCode.OK, answer.status)
            s
        }
        client.create(w3cAsk())
        fun status(s: JsonObject) = suspend { client.get("/api/vp/sessions/${s.str("sessionId")}?token=${s.str("token")}").status }
        assertEquals(HttpStatusCode.NotFound, status(declined.first())())
        assertEquals(HttpStatusCode.OK, status(declined.last())())
    }

    @Test
    fun thePageOffersTheClaimsOfEachCredentialType() = testApplication {
        application { module(server(trusted { "x" })) }
        val presets = client.json("/api/vp/presets")
        val catalog = presets["catalog"]!!.jsonArray.associateBy { it.jsonObject.str("id")!! }
        presets["presets"]!!.jsonArray.map { it.jsonObject }.filter { "catalog" in it }.forEach { p ->
            assertTrue(p.str("catalog") in catalog, "${p.str("id")} names a catalog type")
        }
        val mdl = catalog["mdl"]!!.jsonObject["fields"]!!.jsonArray.map { it.jsonObject }
        assertTrue(mdl.any { f -> f["path"]!!.jsonArray.map { it.jsonPrimitive.content } == listOf("org.iso.18013.5.1", "family_name") && f.str("label") == "姓氏" }, mdl.toString())
    }

    @Test
    fun malformedQueriesAndMissingAccessCodesAreRefused() = testApplication {
        application { module(server(trusted { "x" }, token = "code")) }
        assertEquals(HttpStatusCode.Unauthorized, client.create(w3cAsk()).status)
        assertEquals(HttpStatusCode.OK, client.create(w3cAsk(), "code").status)
        fun ask(query: JsonObject) = buildJsonObject { putJsonObject("dcql") { put("credentials", JsonArray(listOf(query))) } }
        assertEquals(HttpStatusCode.BadRequest, client.create(ask(buildJsonObject { put("id", "q"); put("format", "unknown") }), "code").status)
        assertEquals(HttpStatusCode.BadRequest, client.create(ask(buildJsonObject { put("id", "q"); put("format", "mso_mdoc") }), "code").status)
        assertEquals(HttpStatusCode.BadRequest, client.create(ask(buildJsonObject { put("id", "bad id"); put("format", "dc+sd-jwt") }), "code").status)
        val noLevel = buildJsonObject { (w3cAsk() as Map<String, kotlinx.serialization.json.JsonElement>).forEach { (k, v) -> put(k, v) }; put("accept", JsonArray(emptyList())) }
        assertEquals(HttpStatusCode.BadRequest, client.create(noLevel, "code").status, "an explicit empty policy is refused, not replaced by the default")
        // The government wallet's dialect offers its own app and this wallet.
        val twdiw = Json.parseToJsonElement(client.post("/api/oidvp/sessions") {
            contentType(ContentType.Application.Json); header("Authorization", "Bearer code")
            setBody("""{"kind":"twdiw","cardType":"00000000_test_card","fields":["name"]}""")
        }.bodyAsText()).jsonObject
        val urls = twdiw["links"]!!.jsonArray.map { it.jsonObject.str("url")!! }
        assertTrue(urls.any { "package=tw.gov.moda.diw" in it }, urls.toString())
        assertTrue(urls.any { "package=diw.wallet.app" in it }, urls.toString())
    }
}
