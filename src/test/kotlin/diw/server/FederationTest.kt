package diw.server

import diw.wallet.core.did.DidResolver
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.federation.EntityStatement
import diw.wallet.core.federation.FederationAnchor
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.oid4vp.PresentationPolicy
import diw.wallet.core.oid4vp.RequestResolver
import diw.wallet.core.oid4vp.RequestValidator
import diw.wallet.core.oid4vp.compat.TwdiwPresentationDialect
import diw.wallet.core.oid4vp.ext.LegacyRequestValidator
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustTier
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** This server in an OpenID Federation, checked with the wallet's own resolver: a leaf under a Trust Anchor that is another server. */
class FederationTest {
    private val tokenHash = SigningIdentity.sha256Hex("test-token-0123456789".encodeToByteArray())

    private fun port() = ServerSocket(0).use { it.localPort }

    private fun dir(): File = Files.createTempDirectory("diw-federation").toFile()

    @Test
    fun aWalletResolvesTheServerThroughATrustAnchorServer() = runBlocking<Unit> {
        val anchorUrl = "http://127.0.0.1:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val leaf = Server(ServerConfig.from(mapOf(
            "public_url" to leafUrl, "features" to "relay,zktls,verifier,federation", "zktls_token_sha256" to tokenHash,
            "data_dir" to dir().path, "federation_authority_hints" to anchorUrl, "federation_organization_name" to "Leaf operator",
        )), zkTlsAvailable = true)
        val leafFederation = leaf.federation!!
        val subordinates = File(dir(), "subordinates.json")
        subordinates.writeText(Json.encodeToString(kotlinx.serialization.json.JsonObject.serializer(), kotlinx.serialization.json.buildJsonObject {
            put("subordinates", JsonArray(listOf(Federation.enrolment(leafUrl, listOf(leafFederation.publicJwk), listOf(Federation.SERVER_TYPE)))))
        }))
        val anchor = Server(ServerConfig.from(mapOf(
            "public_url" to anchorUrl, "features" to "relay,federation", "data_dir" to dir().path,
            "federation_subordinates_file" to subordinates.path,
        )))
        val engines = listOf(leaf to leafUrl, anchor to anchorUrl).map { (s, url) ->
            embeddedServer(CIO, port = io.ktor.http.Url(url).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = HttpClient(Java)
        try {
            val trusted = FederationAnchor(anchorUrl, anchor.federation!!.jwks.toString(), "Test federation", "user", addedAt = 0)
            val resolver = FederationResolver(http, { listOf(trusted) }, allowInsecureLoopback = true)
            val resolved = resolver.resolve(leafUrl, Federation.SERVER_TYPE)
            assertEquals(listOf(leafUrl, anchorUrl), resolved.path)
            assertEquals(leaf.signing!!.rootSha256, resolved.metadata["signing_root_sha256"]!!.jsonPrimitive.content)
            assertEquals(leaf.verifier!!.did, resolved.metadata["verifier_did"]!!.jsonPrimitive.content)
            assertEquals(leaf.config.settingsDigest(), resolved.metadata["settings_sha256"]!!.jsonPrimitive.content)
            assertEquals("Leaf operator", resolved.displayName)

            // The superior lists and fetches only its enrolled subordinates.
            assertEquals(listOf(leafUrl), Json.parseToJsonElement(http.get("$anchorUrl/federation/list").bodyAsText()).jsonArray.map { it.jsonPrimitive.content })
            assertEquals(HttpStatusCode.NotFound, http.get("$anchorUrl/federation/fetch?sub=https://other.example").status)
            assertEquals(HttpStatusCode.NotFound, http.get("$leafUrl/federation/fetch?sub=$anchorUrl").status)
            val statement = EntityStatement.parse(http.get("$anchorUrl/federation/fetch?sub=$leafUrl").bodyAsText())
            assertEquals(anchorUrl, statement.iss)
            assertEquals(leafUrl, statement.sub)

            // /info names the federation entity.
            val info = Json.parseToJsonElement(http.get("$leafUrl/info").bodyAsText()).jsonObject
            assertEquals(leafUrl, info["federation"]!!.jsonObject["entityId"]!!.jsonPrimitive.content)

            // A wallet that trusts another anchor does not resolve the server.
            val stranger = FederationAnchor("https://elsewhere.example", leafFederation.jwks.toString(), "Other", "user", addedAt = 0)
            assertFailsWith<Exception> { FederationResolver(http, { listOf(stranger) }, allowInsecureLoopback = true).resolve(leafUrl, Federation.SERVER_TYPE) }

            // Removing the leaf from the subordinates file breaks the chain without a restart.
            subordinates.writeText("""{"subordinates":[]}""")
            subordinates.setLastModified(System.currentTimeMillis() + 2000)
            assertFailsWith<Exception> { resolver.resolve(leafUrl, Federation.SERVER_TYPE) }
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }

    /**
     * Requests of /verify reach a wallet that only trusts the federation's anchor: each kind is trusted through the
     * keys the server publishes as openid_credential_verifier, whichever identifier it uses, for a subordinate and for
     * the anchor itself.
     */
    @Test
    fun theWebVerifierIsTrustedThroughTheFederation() = runBlocking<Unit> {
        val anchorUrl = "http://localhost:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val leaf = Server(ServerConfig.from(mapOf(
            "public_url" to leafUrl, "features" to "verifier,federation", "data_dir" to dir().path, "verifier_name" to "Leaf verifier",
            "federation_authority_hints" to anchorUrl, "federation_organization_name" to "Leaf operator",
        )))
        val subordinates = File(dir(), "subordinates.json")
        subordinates.writeText(kotlinx.serialization.json.buildJsonObject {
            put("subordinates", JsonArray(listOf(Federation.enrolment(leafUrl, listOf(leaf.federation!!.publicJwk), listOf(Federation.SERVER_TYPE, FederationResolver.VERIFIER)))))
        }.toString())
        val anchor = Server(ServerConfig.from(mapOf(
            "public_url" to anchorUrl, "features" to "verifier,federation", "data_dir" to dir().path,
            "federation_organization_name" to "Anchor operator", "federation_subordinates_file" to subordinates.path,
        )))
        val engines = listOf(leaf to leafUrl, anchor to anchorUrl).map { (s, url) ->
            embeddedServer(CIO, port = io.ktor.http.Url(url).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = HttpClient(Java)
        try {
            val trusted = FederationAnchor(anchorUrl, anchor.federation!!.jwks.toString(), "Test federation", "user", addedAt = 0)
            val requests = RequestResolver(http, PresentationPolicy(), allowInsecureLoopback = true)
            fun registry() = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
            fun federation(anchors: List<FederationAnchor>) = FederationResolver(http, { anchors }, allowInsecureLoopback = true)
            fun standard(anchors: List<FederationAnchor>) =
                RequestValidator(registry(), DidResolver(http), PresentationPolicy(), true, federation = federation(anchors))
            fun dialect(anchors: List<FederationAnchor>) = LegacyRequestValidator(
                http, registry(), DidResolver(http), DidTrust.NONE, PresentationPolicy(), true, listOf(TwdiwPresentationDialect()), federation(anchors),
            )
            suspend fun created(url: String, path: String, body: String) = http.post(url + path) { contentType(ContentType.Application.Json); setBody(body) }.let {
                assertEquals(HttpStatusCode.OK, it.status, it.bodyAsText())
                Json.parseToJsonElement(it.bodyAsText()).jsonObject
            }
            val dcql = """{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]}}]}"""
            suspend fun raw(url: String, prefix: String) =
                created(url, "/api/vp/sessions", """{"dcql":$dcql,"clientIdPrefix":"$prefix"}""").let { s ->
                    val link = s["links"]!!.jsonArray.map { it.jsonObject }.first { it["id"]!!.jsonPrimitive.content == "openid4vp" }["url"]!!.jsonPrimitive.content
                    requests.fromUri(link)
                }
            for ((url, name) in listOf(leafUrl to "Leaf operator", anchorUrl to "Anchor operator")) {
                for (prefix in StandardAsk.PREFIXES) {
                    val request = raw(url, prefix)
                    val v = standard(listOf(trusted)).validate(request)
                    assertTrue(v.verifier.effectiveClientId.startsWith(prefix), v.verifier.effectiveClientId)
                    assertEquals(TrustTier.T2, v.verifier.trust.tier, "$prefix at $url")
                    assertTrue(TrustLabel.OPENID_FEDERATION in v.verifier.trust.labels, prefix)
                    if (prefix == FederatedClient.PREFIX) {
                        assertEquals("$prefix:$url", v.verifier.effectiveClientId)
                        // The response goes to the key of the federation metadata, whatever client_metadata says.
                        val published = standardKeys(if (url == leafUrl) leaf else anchor).single { it["use"]!!.jsonPrimitive.content == "enc" }
                        assertTrue(published in (v.clientMetadata!!["jwks"]!!.jsonObject["keys"]!!.jsonArray))
                        assertFailsWith<Exception> { standard(emptyList()).validate(request) }
                    } else {
                        // Without the anchor the same request is as unknown as before.
                        assertEquals(TrustTier.T3, standard(emptyList()).validate(request).verifier.trust.tier, prefix)
                    }
                }
                // The Digital Credentials API: the wallet knows the page's origin.
                val dc = created(url, "/api/vp/sessions", """{"dcql":$dcql,"clientIdPrefix":"x509_san_dns","mode":"dcapi"}""")
                val signed = dc["dcApi"]!!.jsonObject["digital"]!!.jsonObject["requests"]!!.jsonArray.map { it.jsonObject }.first { it["protocol"]!!.jsonPrimitive.content == "openid4vp-v1-signed" }
                val overDcApi = standard(listOf(trusted)).validate(requests.fromDcApi("openid4vp-v1-signed", signed["data"]!!.jsonObject, url))
                assertEquals(TrustTier.T2, overDcApi.verifier.trust.tier)

                // The government wallet's dialect names a bare DID.
                val twdiw = created(url, "/api/oidvp/sessions", """{"kind":"twdiw","cardType":"some_card","fields":["name"]}""")
                val link = twdiw["links"]!!.jsonArray.map { it.jsonObject }.first { it["id"]!!.jsonPrimitive.content == "openid4vp" }["url"]!!.jsonPrimitive.content
                val bare = requests.fromUri(link)
                val v = dialect(listOf(trusted)).validate(bare).verifier
                assertEquals(TrustTier.T2, v.trust.tier)
                assertEquals(TrustTier.T3, dialect(emptyList()).validate(bare).verifier.trust.tier)
                assertEquals(FederationResolver(http, { listOf(trusted) }, allowInsecureLoopback = true).resolve(url, FederationResolver.VERIFIER).displayName, v.displayName)
                assertEquals(name, FederationResolver(http, { listOf(trusted) }, allowInsecureLoopback = true).resolve(url, Federation.SERVER_TYPE).displayName)
            }
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }

    private fun standardKeys(server: Server) =
        server.standardVerifier!!.federated!!.metadata["jwks"]!!.jsonObject["keys"]!!.jsonArray.map { it.jsonObject }

    @Test
    fun theFederationClientIsOfferedOnlyInAFederation() = testApplication {
        val alone = Server(ServerConfig.from(mapOf("public_url" to "https://diw.example.org", "features" to "verifier", "data_dir" to dir().path)))
        application { module(alone) }
        val option = "<option value=\"openid_federation\""
        assertTrue(option !in client.get("/verify").bodyAsText())
        val created = client.post("/api/vp/sessions") {
            contentType(ContentType.Application.Json)
            setBody("""{"dcql":{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]}}]},"clientIdPrefix":"openid_federation"}""")
        }
        assertEquals("x509_san_dns:diw.example.org", Json.parseToJsonElement(created.bodyAsText()).jsonObject["clientId"]!!.jsonPrimitive.content)
        val member = Server(ServerConfig.from(mapOf("public_url" to "https://diw.example.org", "features" to "verifier,federation", "data_dir" to dir().path)))
        assertTrue(option in VerifierPage.html("en", false, member.standardVerifier))
    }

    @Test
    fun theListEndpointFiltersByTypeAndRefusesFiltersItCannotApply() = testApplication {
        val key = Federation.jwk(Federation.createKey().publicKey)
        val file = File(dir(), "subordinates.json")
        file.writeText(kotlinx.serialization.json.buildJsonObject {
            put("subordinates", JsonArray(listOf(
                Federation.enrolment("https://a.example", listOf(key), listOf(Federation.SERVER_TYPE)),
                Federation.enrolment("https://b.example", listOf(key), listOf(FederationResolver.VERIFIER)),
                Federation.enrolment("https://c.example", listOf(key), emptyList()),
                Federation.enrolment("https://d.example", listOf(key), listOf("openid_provider")),
            )))
        }.toString())
        application {
            module(Server(ServerConfig.from(mapOf(
                "public_url" to "https://diw.example.org", "features" to "federation", "data_dir" to dir().path, "federation_subordinates_file" to file.path,
            ))))
        }
        suspend fun list(query: String) = Json.parseToJsonElement(client.get("/federation/list$query").bodyAsText()).jsonArray.map { it.jsonPrimitive.content.substring(8, 9) }
        assertEquals(listOf("a", "b", "c", "d"), list(""))
        assertEquals(listOf("a", "c"), list("?entity_type=${Federation.SERVER_TYPE}"))
        assertEquals(listOf("a", "b", "c"), list("?entity_type=${Federation.SERVER_TYPE}&entity_type=${FederationResolver.VERIFIER}"))
        for (query in listOf("trust_marked=true", "trust_mark_type=https://x.example/tm", "intermediate=true")) {
            val r = client.get("/federation/list?$query")
            assertEquals(HttpStatusCode.BadRequest, r.status, query)
            assertEquals("unsupported_parameter", Json.parseToJsonElement(r.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content)
        }
    }

    /** Replacing the key: the next key is published first, then signs while the previous one stays published. */
    @Test
    fun theNextKeyIsPublishedBeforeItSigns() = runBlocking<Unit> {
        val old = Federation.createKey()
        val next = Federation.createKey()
        val url = "https://diw.example.org"
        fun server(vararg settings: Pair<String, String>) =
            Server(ServerConfig.from(mapOf("public_url" to url, "features" to "federation", "data_dir" to dir().path, *settings))).federation!!
        fun kids(statement: EntityStatement) = statement.jwks.map { it["kid"]!!.jsonPrimitive.content }
        val oldKid = Federation.jwk(old.publicKey)["kid"]!!.jsonPrimitive.content
        val nextKid = Federation.jwk(next.publicKey)["kid"]!!.jsonPrimitive.content
        val nextFile = File(dir(), "next.pem").apply { writeText(Federation.pem(next)) }

        val before = EntityStatement.parse(server("federation_key_pem" to Federation.pem(old), "federation_additional_key_file" to nextFile.path).configuration())
        assertEquals(listOf(oldKid, nextKid), kids(before))
        before.verifyWith(listOf(Federation.jwk(old.publicKey)))
        assertFailsWith<Exception> { before.verifyWith(listOf(Federation.jwk(next.publicKey))) }

        // The previous key needs only its public part, inline on one line.
        val after = EntityStatement.parse(server(
            "federation_key_pem" to Federation.pem(next), "federation_additional_key_pem" to old.publicKey.toPem().replace("\r", "").replace("\n", "\\n"),
        ).configuration())
        assertEquals(listOf(nextKid, oldKid), kids(after))
        after.verifyWith(before.jwks)
        assertTrue(after.jwks.none { "d" in it })

        // The signing key named again is published once; a file without a key stops the start.
        assertEquals(listOf(oldKid), kids(EntityStatement.parse(server("federation_key_pem" to Federation.pem(old), "federation_additional_key_pem" to Federation.pem(old)).configuration())))
        assertFailsWith<IllegalArgumentException> { server("federation_additional_key_pem" to "nothing") }
        assertFailsWith<IllegalArgumentException> { server("federation_additional_key_file" to "/nonexistent.pem") }
    }

    @Test
    fun theKeyIsKeptAndCanComeFromASecret() = runBlocking<Unit> {
        val data = dir()
        val config = ServerConfig.from(mapOf("public_url" to "https://diw.example.org", "features" to "federation", "data_dir" to data.path))
        val first = Federation.loadKey(config)
        assertEquals(Federation.jwk(first.publicKey), Federation.jwk(Federation.loadKey(config).publicKey))
        val pem = File(data, "federation.pem").readText()
        val fromSecret = ServerConfig.from(mapOf("public_url" to "https://diw.example.org", "features" to "federation", "data_dir" to dir().path,
            "federation_key_pem" to pem.replace("\n", "\\n"), "signing_generate" to "false"))
        assertEquals(Federation.jwk(first.publicKey), Federation.jwk(Federation.loadKey(fromSecret).publicKey))
        val missing = ServerConfig.from(mapOf("public_url" to "https://diw.example.org", "features" to "federation", "data_dir" to dir().path, "signing_generate" to "false"))
        assertFailsWith<IllegalArgumentException> { Federation.loadKey(missing) }
        assertTrue(Federation.parseSubordinates("""{"subordinates":[]}""").isEmpty())
        assertFailsWith<IllegalArgumentException> { Federation.parseSubordinates("""{"subordinates":[{"entity_id":"https://x"}]}""") }
    }

    /**
     * A Trust Anchor without the Bonds age host (DESIGN 4.2) relays a wallet's session to the subordinate that shares
     * it, and keeps reaching that subordinate for the session afterwards; requests no member signed are refused there.
     */
    @Test
    fun anAnchorRelaysAFeatureItLacksToTheSubordinateThatSharesIt() = runBlocking<Unit> {
        val anchorUrl = "http://127.0.0.1:${port()}"
        val providerUrl = "http://127.0.0.1:${port()}"
        val provider = Server(ServerConfig.from(mapOf(
            "public_url" to providerUrl, "features" to "bonds-age,federation", "data_dir" to dir().path,
            "federation_authority_hints" to anchorUrl, "federation_share" to "bonds-age",
        )))
        val subordinates = File(dir(), "subordinates.json")
        subordinates.writeText(kotlinx.serialization.json.buildJsonObject {
            put("subordinates", JsonArray(listOf(Federation.enrolment(providerUrl, listOf(provider.federation!!.publicJwk), listOf(Federation.SERVER_TYPE)))))
        }.toString())
        val anchor = Server(ServerConfig.from(mapOf(
            "public_url" to anchorUrl, "features" to "relay,federation", "data_dir" to dir().path,
            "federation_subordinates_file" to subordinates.path, "federation_forward" to "bonds-age",
        )))
        val engines = listOf(anchor to anchorUrl, provider to providerUrl).map { (s, url) ->
            embeddedServer(CIO, port = io.ktor.http.Url(url).port, host = "127.0.0.1") { module(s) }.start(wait = false)
        }
        val http = HttpClient(Java)
        try {
            val info = Json.parseToJsonElement(http.get("$anchorUrl/info").bodyAsText()).jsonObject
            assertTrue(info["features"]!!.jsonArray.any { it.jsonPrimitive.content == "bonds-age" })
            assertEquals(HttpStatusCode.OK, http.get("$anchorUrl/api/zkp/config").status)
            val created = http.post("$anchorUrl/api/zkp/sessions") {
                contentType(ContentType.Application.Json)
                setBody("""{"credentialSource":"government","minimumAge":20,"purpose":"test","mode":"relay"}""")
            }
            assertEquals(HttpStatusCode.OK, created.status, created.bodyAsText())
            val session = Json.parseToJsonElement(created.bodyAsText()).jsonObject
            // The holder answers the subordinate directly; the verifier keeps polling through the anchor.
            assertTrue(session["responseUrl"]!!.jsonPrimitive.content.startsWith(providerUrl))
            val id = session["sessionId"]!!.jsonPrimitive.content
            val token = session["token"]!!.jsonPrimitive.content
            val polled = http.get("$anchorUrl/api/zkp/sessions/$id?token=$token")
            assertEquals(HttpStatusCode.OK, polled.status, polled.bodyAsText())
            assertEquals("waiting", Json.parseToJsonElement(polled.bodyAsText()).jsonObject["state"]!!.jsonPrimitive.content)
            assertEquals(HttpStatusCode.NotFound, http.get("$anchorUrl/api/zkp/sessions/unknown?token=x").status)

            // A request with a signature of no member is refused before the route.
            val forged = http.get("$providerUrl/api/zkp/sessions/$id?token=$token") { header(Forwardable.HEADER, "a.b.c") }
            assertEquals(HttpStatusCode.Unauthorized, forged.status)

            // Cancelling through the anchor ends the session at the subordinate.
            assertEquals(HttpStatusCode.OK, http.post("$anchorUrl/api/zkp/sessions/$id/cancel?token=$token").status)
            assertEquals(HttpStatusCode.NotFound, http.get("$providerUrl/api/zkp/sessions/$id?token=$token").status)
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }
}
