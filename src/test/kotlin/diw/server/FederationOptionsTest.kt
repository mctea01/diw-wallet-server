package diw.server

import diw.wallet.core.did.DidResolver
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.federation.EntityStatement
import diw.wallet.core.federation.FederationAnchor
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.signJws
import diw.wallet.core.oid4vp.PresentationPolicy
import diw.wallet.core.oid4vp.RequestResolver
import diw.wallet.core.oid4vp.RequestValidator
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustTier
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.http.encodeURLParameter
import io.ktor.http.parameters
import io.ktor.server.cio.CIO
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

/** The optional parts of OpenID Federation 1.0 this server offers once their settings are there. */
class FederationOptionsTest {
    private fun port() = ServerSocket(0).use { it.localPort }
    private fun dir(): File = Files.createTempDirectory("diw-federation").toFile()
    private val now get() = Clock.System.now().epochSeconds

    private fun file(content: JsonObject): File = File(dir(), "file.json").apply { writeText(content.toString()) }

    /** Rewrites a settings file with a time stamp the server cannot mistake for the old one. */
    private fun File.replace(content: JsonObject) {
        val before = lastModified()
        writeText(content.toString())
        setLastModified(before + 2000)
    }

    private fun subordinates(vararg entries: JsonObject) = file(buildJsonObject { put("subordinates", JsonArray(entries.toList())) })

    private fun server(url: String, vararg settings: Pair<String, String>) =
        Server(ServerConfig.from(mapOf("public_url" to url, "features" to "federation", "data_dir" to dir().path) + settings))

    private fun start(server: Server, url: String): EmbeddedServer<*, *> =
        embeddedServer(CIO, port = Url(url).port, host = "127.0.0.1") { module(server) }.start(wait = false)

    private fun <T> running(vararg servers: Pair<Server, String>, block: suspend (HttpClient) -> T): T = runBlocking {
        val engines = servers.map { (s, url) -> start(s, url) }
        val http = HttpClient(Java) { followRedirects = false }
        try {
            block(http)
        } finally {
            http.close()
            engines.forEach { it.stop(100, 500) }
        }
    }

    private suspend fun HttpResponse.jwt(type: String): Jws {
        assertEquals(HttpStatusCode.OK, status, bodyAsText())
        assertEquals("application/$type", contentType().toString())
        return Jws.parse(bodyAsText()).also { assertEquals(type, it.typ) }
    }

    private suspend fun HttpResponse.error(): Pair<Int, String> =
        status.value to Json.parseToJsonElement(bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content

    private suspend fun HttpResponse.ids() = Json.parseToJsonElement(bodyAsText()).jsonArray.map { it.jsonPrimitive.content }

    private suspend fun Jws.verifiedBy(federation: Federation) = verify(VerificationKey.fromJwk(federation.publicJwk))

    private fun JsonObject.text(name: String) = get(name)?.jsonPrimitive?.content

    private suspend fun HttpClient.form(url: String, vararg fields: Pair<String, String>) =
        submitForm(url, parameters { fields.forEach { (k, v) -> append(k, v) } })

    private fun entity(statement: String) = EntityStatement.parse(statement).metadata["federation_entity"]!!.jsonObject

    @Test
    fun nothingOptionalIsServedByDefault() {
        val url = "http://127.0.0.1:${port()}"
        val plain = server(url)
        running(plain to url) { http ->
            val configuration = http.get(url + Federation.CONFIGURATION_PATH).bodyAsText()
            assertEquals(setOf("organization_name", "homepage_uri"), entity(configuration).keys)
            val claims = EntityStatement.parse(configuration).claims
            assertTrue(listOf("trust_marks", "trust_mark_issuers", "trust_mark_owners", "trust_anchor_hints").none { it in claims })
            for (e in FederationEndpoint.entries) assertEquals(404, http.get("$url${e.path}?sub=https://x.example&trust_anchor=$url&trust_mark_type=t").status.value, e.id)
        }
    }

    @Test
    fun trustMarksAreIssuedListedRevokedAndChecked() {
        val anchorUrl = "http://127.0.0.1:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val member = "https://anchor.example/marks/member"
        val owned = "https://owner.example/marks/audited"
        val leaf = server(
            leafUrl, "federation_authority_hints" to anchorUrl, "federation_trust_anchor_hints" to anchorUrl,
            "federation_trust_mark_sources" to "$anchorUrl $member, $anchorUrl $owned",
        )
        val owner = runBlocking { Federation.createKey() }
        val delegation = runBlocking { Federation.delegation(owner, "https://owner.example", anchorUrl, owned, now, now + 86_400) }
        fun marks(revoked: Boolean = false, withOwned: Boolean = true) = buildJsonObject {
            putJsonObject("types") {
                putJsonObject(member) { put("ref", "https://anchor.example/rules"); put("lifetime_hours", 48) }
                putJsonObject(owned) { put("delegation", delegation) }
            }
            putJsonArray("issued") {
                add(buildJsonObject { put("trust_mark_type", member); put("entity_id", leafUrl); if (revoked) put("revoked", true) })
                add(buildJsonObject { put("trust_mark_type", member); put("entity_id", anchorUrl) })
                add(buildJsonObject { put("trust_mark_type", member); put("entity_id", "https://past.example"); put("expires_at", "2020-01-01T00:00:00Z") })
                if (withOwned) add(buildJsonObject { put("trust_mark_type", owned); put("entity_id", leafUrl) })
            }
            putJsonObject("trust_mark_owners") {
                putJsonObject(owned) {
                    put("sub", "https://owner.example")
                    put("jwks", buildJsonObject { put("keys", JsonArray(listOf(runBlocking { Federation.jwk(owner.publicKey) }))) })
                }
            }
        }
        val registry = file(marks())
        val key = leaf.federation!!.publicJwk
        val anchor = server(
            anchorUrl, "federation_trust_marks_file" to registry.path,
            "federation_subordinates_file" to subordinates(
                Federation.enrolment(leafUrl, listOf(key), listOf(Federation.SERVER_TYPE), intermediate = false),
                Federation.enrolment("https://other.example", listOf(key), listOf(Federation.SERVER_TYPE), intermediate = true),
            ).path,
        )
        val f = anchor.federation!!
        running(leaf to leafUrl, anchor to anchorUrl) { http ->
            fun q(v: String) = v.encodeURLParameter()
            suspend fun mark(sub: String, type: String = member) = http.get("$anchorUrl/federation/trust-mark?trust_mark_type=${q(type)}&sub=${q(sub)}")
            suspend fun status(mark: String) = http.form("$anchorUrl/federation/trust-mark-status", "trust_mark" to mark)
                .jwt(FederationResolver.STATUS_RESPONSE_TYPE).also { it.verifiedBy(f); assertEquals(mark, it.payload.text("trust_mark")) }.payload.text("status")

            val issued = mark(leafUrl).jwt(FederationResolver.TRUST_MARK_TYPE)
            issued.verifiedBy(f)
            assertEquals(listOf(anchorUrl, leafUrl, member, "https://anchor.example/rules"), listOf("iss", "sub", "trust_mark_type", "ref").map { issued.payload.text(it) })
            assertEquals(48 * 3600L, issued.payload["exp"]!!.jsonPrimitive.long - issued.payload["iat"]!!.jsonPrimitive.long)
            assertEquals(404 to "not_found", mark("https://stranger.example").error())
            assertEquals(404 to "not_found", mark("https://past.example").error())
            assertEquals(400 to "invalid_request", http.get("$anchorUrl/federation/trust-mark?sub=${q(leafUrl)}").error())

            assertEquals("active", status(issued.compact))
            assertEquals("invalid", status(issued.compact.dropLast(8) + "AAAAAAAA"))
            val foreign = signJws(
                buildJsonObject { put("alg", "ES256"); put("typ", "trust-mark+jwt"); put("kid", "x") },
                buildJsonObject { put("iss", "https://else.example"); put("sub", leafUrl); put("trust_mark_type", member); put("iat", now) }, AsymmetricKey.anonymous(owner))
            assertEquals(404 to "not_found", http.form("$anchorUrl/federation/trust-mark-status", "trust_mark" to foreign).error())
            assertEquals(404, http.get("$anchorUrl/federation/trust-mark-status?trust_mark=x").status.value.let { if (it == 405) 404 else it })

            suspend fun marked(query: String) = http.get("$anchorUrl/federation/trust-marked$query")
            assertEquals(listOf(leafUrl, anchorUrl), marked("?trust_mark_type=${q(member)}").ids())
            assertEquals(listOf(leafUrl), marked("?trust_mark_type=${q(member)}&sub=${q(leafUrl)}").ids())
            assertEquals(emptyList(), marked("?trust_mark_type=unknown").ids())
            assertEquals(400 to "invalid_request", marked("").error())
            suspend fun list(query: String) = http.get("$anchorUrl/federation/list?$query").ids()
            assertEquals(listOf(leafUrl), list("trust_marked=true"))
            assertEquals(listOf(leafUrl), list("trust_mark_type=${q(member)}"))
            assertEquals(listOf("https://other.example"), list("intermediate=true"))
            assertEquals(2, list("intermediate=false&trust_marked=false").size)
            assertEquals(400 to "invalid_request", http.get("$anchorUrl/federation/list?intermediate=perhaps").error())

            // The anchor names itself as an issuer, the owner of the other type, and carries its own mark.
            val claims = EntityStatement.parse(http.get(anchorUrl + Federation.CONFIGURATION_PATH).bodyAsText())
            assertEquals(anchorUrl, claims.trustMarkIssuers!![member]!!.jsonArray.single().jsonPrimitive.content)
            assertEquals("https://owner.example", claims.trustMarkOwners!![owned]!!.jsonObject.text("sub"))
            assertEquals(listOf(member), claims.trustMarkTypes)

            // The leaf fetches its marks itself, and the wallet's resolver confirms both with their issuer.
            withTimeout(30.seconds) { while (EntityStatement.parse(leaf.federation!!.configuration()).trustMarkTypes.size < 2) delay(100) }
            assertEquals(anchorUrl, EntityStatement.parse(leaf.federation!!.configuration()).claims["trust_anchor_hints"]!!.jsonArray.single().jsonPrimitive.content)
            val trusted = FederationAnchor(anchorUrl, f.jwks.toString(), "Test", "user", addedAt = 0)
            suspend fun verified() = FederationResolver(http, { listOf(trusted) }, allowInsecureLoopback = true).let { r ->
                r.verifiedTrustMarks(r.resolve(leafUrl, Federation.SERVER_TYPE)).map { it.type }.toSet()
            }
            assertEquals(setOf(member, owned), verified())

            // Revoking and removing a grant ends the marks already handed out.
            registry.replace(marks(revoked = true, withOwned = false))
            assertEquals("revoked", status(issued.compact))
            assertEquals(404 to "not_found", mark(leafUrl).error())
            assertEquals(listOf(anchorUrl), marked("?trust_mark_type=${q(member)}").ids())
            assertEquals(emptySet(), verified())
            // A broken edit leaves the last good content in use.
            registry.replace(buildJsonObject { putJsonArray("issued") { add("nonsense") } })
            assertEquals("revoked", status(issued.compact))
        }
        assertFailsWith<IllegalArgumentException> { server(anchorUrl, "federation_trust_marks_file" to registry.path) }
        assertFailsWith<IllegalArgumentException> { TrustMarkRegistry.parse("""{"types":{"t":{}},"issued":[{"trust_mark_type":"u","entity_id":"https://x.example"}]}""") }
        assertFailsWith<IllegalArgumentException> { TrustMarkRegistry.parse("""{"types":{"other":{"delegation":"$delegation"}}}""") }
    }

    @Test
    fun theResolveEndpointAnswersForItsAnchors() {
        val anchorUrl = "http://127.0.0.1:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val member = "https://anchor.example/marks/member"
        val leaf = server(leafUrl, "federation_authority_hints" to anchorUrl, "federation_trust_mark_sources" to "$anchorUrl $member")
        val policy = buildJsonObject { putJsonObject("federation_entity") { putJsonObject("contacts") { putJsonArray("add") { add("ops@anchor.example") } } } }
        val anchor = server(
            anchorUrl, "federation_resolve" to "true", "federation_trust_chain" to "true", "federation_resolve_per_address" to "4",
            "federation_trust_marks_file" to file(buildJsonObject {
                putJsonObject("types") { putJsonObject(member) {} }
                putJsonArray("issued") { add(buildJsonObject { put("trust_mark_type", member); put("entity_id", leafUrl) }) }
            }).path,
            "federation_subordinates_file" to subordinates(JsonObject(Federation.enrolment(leafUrl, listOf(leaf.federation!!.publicJwk), emptyList()) + ("metadata_policy" to policy))).path,
        )
        running(leaf to leafUrl, anchor to anchorUrl) { http ->
            withTimeout(30.seconds) { while (EntityStatement.parse(leaf.federation!!.configuration()).trustMarkTypes.isEmpty()) delay(100) }
            suspend fun resolve(sub: String, anchorId: String = anchorUrl, more: String = "") =
                http.get("$anchorUrl/federation/resolve?sub=${sub.encodeURLParameter()}&trust_anchor=${anchorId.encodeURLParameter()}$more")
            val response = resolve(leafUrl).jwt(FederationResolver.RESOLVE_RESPONSE_TYPE)
            response.verifiedBy(anchor.federation!!)
            val claims = response.payload
            assertEquals(listOf(anchorUrl, leafUrl), listOf("iss", "sub").map { claims.text(it) })
            assertFalse("aud" in claims)
            assertEquals(setOf("federation_entity", Federation.SERVER_TYPE), claims["metadata"]!!.jsonObject.keys)
            assertEquals("ops@anchor.example", claims["metadata"]!!.jsonObject["federation_entity"]!!.jsonObject["contacts"]!!.jsonArray.single().jsonPrimitive.content)
            val chain = claims["trust_chain"]!!.jsonArray.map { EntityStatement.parse(it.jsonPrimitive.content) }
            assertEquals(listOf(leafUrl to leafUrl, anchorUrl to leafUrl, anchorUrl to anchorUrl), chain.map { it.iss to it.sub })
            assertEquals(member, claims["trust_marks"]!!.jsonArray.single().jsonObject.text("trust_mark_type"))
            assertTrue(claims["exp"]!!.jsonPrimitive.long <= chain.minOf { it.exp })
            // The responder's own chain ends at the same anchor, here itself.
            assertEquals(anchorUrl, FederationResolver.trustChainHeader(response)!!.map { EntityStatement.parse(it) }.last().sub)

            // The anchor itself, a chosen type, and what cannot be resolved.
            assertEquals(1, resolve(anchorUrl).jwt(FederationResolver.RESOLVE_RESPONSE_TYPE).payload["trust_chain"]!!.jsonArray.size)
            assertEquals(setOf(Federation.SERVER_TYPE), resolve(leafUrl, more = "&entity_type=${Federation.SERVER_TYPE}").jwt(FederationResolver.RESOLVE_RESPONSE_TYPE).payload["metadata"]!!.jsonObject.keys)
            assertEquals(404 to "invalid_trust_anchor", resolve(leafUrl, "https://else.example").error())
            assertEquals(400 to "invalid_request", http.get("$anchorUrl/federation/resolve?sub=${leafUrl.encodeURLParameter()}").error())
            assertEquals(400 to "invalid_request", resolve("ftp://x.example").error())
            val closed = "http://127.0.0.1:${port()}"
            assertEquals(404 to "invalid_subject", resolve(closed).error())
            // Four questions were new; kept answers do not count against the address, a fifth one does.
            assertEquals(HttpStatusCode.OK, resolve(leafUrl).status)
            assertEquals(429 to "temporarily_unavailable", resolve("http://127.0.0.1:${port()}").error())

            // The wallet's fallback takes the chain from here when the leaf is down.
            val down = HttpClient(MockEngine { request ->
                if (request.url.toString().startsWith(leafUrl)) respond("", HttpStatusCode.ServiceUnavailable)
                else http.get(request.url.toString()).let { respond(it.bodyAsText(), it.status) }
            })
            val trusted = FederationAnchor(anchorUrl, anchor.federation!!.jwks.toString(), "Test", "user", addedAt = 0)
            assertEquals(listOf(leafUrl, anchorUrl), FederationResolver(down, { listOf(trusted) }, allowInsecureLoopback = true).resolve(leafUrl, Federation.SERVER_TYPE).path)
        }
    }

    @Test
    fun federationRequestsCarryTheTrustChain() {
        val anchorUrl = "http://localhost:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val anchorKey = File(dir(), "anchor.pem").apply { writeText(Federation.pem(runBlocking { Federation.createKey() })) }
        val anchorJwk = runBlocking { Federation.jwk(Federation.publicKey(anchorKey.readText())) }
        val anchors = file(buildJsonObject { putJsonArray("anchors") { add(Federation.enrolment(anchorUrl, listOf(anchorJwk), emptyList())) } })
        val leaf = server(
            leafUrl, "features" to "verifier,federation", "federation_authority_hints" to anchorUrl,
            "federation_trust_chain" to "true", "federation_anchors_file" to anchors.path,
        )
        val anchor = server(
            anchorUrl, "federation_key_file" to anchorKey.path,
            "federation_subordinates_file" to subordinates(Federation.enrolment(leafUrl, listOf(leaf.federation!!.publicJwk), emptyList())).path,
        )
        running(leaf to leafUrl, anchor to anchorUrl) { http ->
            val body = """{"dcql":{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]}}]},"clientIdPrefix":"openid_federation"}"""
            val created = Json.parseToJsonElement(http.post("$leafUrl/api/vp/sessions") { contentType(ContentType.Application.Json); setBody(body) }.bodyAsText()).jsonObject
            val link = created["links"]!!.jsonArray.map { it.jsonObject }.first { it.text("id") == "openid4vp" }.text("url")!!
            val request = RequestResolver(http, PresentationPolicy(), allowInsecureLoopback = true).fromUri(link)
            // A wallet that trusts the anchor needs no request of its own.
            val offline = HttpClient(MockEngine { respond("", HttpStatusCode.ServiceUnavailable) })
            val trusted = FederationAnchor(anchorUrl, anchor.federation!!.jwks.toString(), "Test", "user", addedAt = 0)
            val validator = RequestValidator(TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), DidResolver(offline), PresentationPolicy(), true,
                federation = FederationResolver(offline, { listOf(trusted) }, allowInsecureLoopback = true))
            val verifier = validator.validate(request).verifier
            assertEquals("openid_federation:$leafUrl", verifier.effectiveClientId)
            assertEquals(TrustTier.T2, verifier.trust.tier)
        }
        // Without the anchor's keys there is no chain to send.
        assertFailsWith<IllegalArgumentException> { server(leafUrl, "federation_authority_hints" to anchorUrl, "federation_trust_chain" to "true") }
        assertFailsWith<IllegalArgumentException> { server(leafUrl, "federation_authority_hints" to anchorUrl, "federation_resolve" to "true") }
        assertFailsWith<IllegalArgumentException> { server(leafUrl, "federation_trust_anchor_hints" to anchorUrl) }
    }

    @Test
    fun retiredKeysArePublishedAndCompromisedOnesVoidTheirMarks() {
        val url = "http://127.0.0.1:${port()}"
        val old = runBlocking { Federation.createKey() }
        val leaked = runBlocking { Federation.createKey() }
        val type = "https://anchor.example/marks/member"
        val history = file(buildJsonObject {
            putJsonArray("keys") { runBlocking { add(Federation.retirement(old.publicKey, now - 60, null)); add(Federation.retirement(leaked.publicKey, now - 60, "compromised")) } }
        })
        val marks = file(buildJsonObject {
            putJsonObject("types") { putJsonObject(type) {} }
            putJsonArray("issued") { add(buildJsonObject { put("trust_mark_type", type); put("entity_id", "https://x.example") }) }
        })
        val s = server(url, "federation_historical_keys_file" to history.path, "federation_trust_marks_file" to marks.path)
        running(s to url) { http ->
            val set = http.get("$url/federation/historical-keys").jwt(FederationResolver.JWK_SET_TYPE)
            set.verifiedBy(s.federation!!)
            assertEquals(url, set.payload.text("iss"))
            assertTrue(set.payload["keys"]!!.jsonArray.none { "d" in it.jsonObject })
            val resolver = FederationResolver(http, { emptyList() }, allowInsecureLoopback = true)
            val keys = resolver.historicalKeys(resolver.configuration(url), s.federation!!.jwks["keys"]!!.jsonArray.map { it.jsonObject })
            assertEquals(listOf(false, true), keys.orEmpty().map { it.compromised })

            suspend fun status(key: EcPrivateKey): String? {
                val mark = signJws(
                    buildJsonObject { put("alg", "ES256"); put("typ", "trust-mark+jwt"); put("kid", Federation.jwk(key.publicKey).text("kid")) },
                    buildJsonObject { put("iss", url); put("sub", "https://x.example"); put("trust_mark_type", type); put("iat", now); put("exp", now + 60) }, AsymmetricKey.anonymous(key))
                return http.form("$url/federation/trust-mark-status", "trust_mark" to mark).jwt(FederationResolver.STATUS_RESPONSE_TYPE).payload.text("status")
            }
            assertEquals("active", status(old))
            assertEquals("invalid", status(leaked))
        }
        assertFailsWith<IllegalArgumentException> { Federation.parseHistoricalKeys("""{"keys":[{"kid":"a"}]}""") }
    }

    @Test
    fun clientsAuthenticateWithTheirFederationKeys() {
        val anchorUrl = "http://127.0.0.1:${port()}"
        val leafUrl = "http://localhost:${port()}"
        val type = "https://anchor.example/marks/member"
        val leaf = server(leafUrl, "federation_authority_hints" to anchorUrl, "federation_trust_mark_sources" to "$anchorUrl $type")
        val anchor = server(
            anchorUrl, "federation_resolve" to "true", "federation_client_auth" to "list, resolve", "federation_client_auth_required" to "trust_mark",
            "federation_subordinates_file" to subordinates(Federation.enrolment(leafUrl, listOf(leaf.federation!!.publicJwk), emptyList())).path,
            "federation_trust_marks_file" to file(buildJsonObject {
                putJsonObject("types") { putJsonObject(type) {} }
                putJsonArray("issued") { add(buildJsonObject { put("trust_mark_type", type); put("entity_id", leafUrl) }) }
            }).path,
        )
        running(leaf to leafUrl, anchor to anchorUrl) { http ->
            val metadata = entity(http.get(anchorUrl + Federation.CONFIGURATION_PATH).bodyAsText())
            fun methods(e: FederationEndpoint) = metadata[e.parameter + "_auth_methods"]?.jsonArray?.map { it.jsonPrimitive.content }
            assertEquals(listOf("none", "private_key_jwt"), methods(FederationEndpoint.LIST))
            assertEquals(listOf("private_key_jwt"), methods(FederationEndpoint.TRUST_MARK))
            assertNull(methods(FederationEndpoint.FETCH))
            assertTrue("ES256" in metadata["endpoint_auth_signing_alg_values_supported"]!!.jsonArray.map { it.jsonPrimitive.content })

            suspend fun post(e: FederationEndpoint, assertion: String?, vararg fields: Pair<String, String>) = http.form(
                anchorUrl + e.path, *fields, *(assertion?.let { arrayOf("client_assertion_type" to FederationClients.ASSERTION_TYPE, "client_assertion" to it) } ?: emptyArray()))
            suspend fun assertion(audience: JsonPrimitive = JsonPrimitive(anchorUrl), typ: String = "JWT", key: EcPrivateKey = leaf.federation!!.key, sub: String = leafUrl, exp: Long = now + 60) = signJws(
                buildJsonObject { put("alg", "ES256"); put("typ", typ); put("kid", leaf.federation!!.kid) },
                buildJsonObject { put("iss", leafUrl); put("sub", sub); put("aud", audience); put("exp", exp); put("jti", java.util.UUID.randomUUID().toString()) },
                AsymmetricKey.anonymous(key))

            // Required: a GET and a POST without an assertion are refused; the leaf still gets its mark by itself.
            assertEquals(401 to "invalid_client", http.get("$anchorUrl/federation/trust-mark?sub=x&trust_mark_type=y").error())
            assertEquals(401 to "invalid_client", post(FederationEndpoint.TRUST_MARK, null, "sub" to leafUrl, "trust_mark_type" to type).error())
            withTimeout(30.seconds) { while (EntityStatement.parse(leaf.federation!!.configuration()).trustMarkTypes.isEmpty()) delay(100) }

            // Optional: both ways work, and an assertion works once.
            assertEquals(listOf(leafUrl), http.get("$anchorUrl/federation/list").ids())
            val good = leaf.federation!!.clientAssertion(anchorUrl)
            assertEquals(listOf(leafUrl), post(FederationEndpoint.LIST, good).ids())
            assertEquals(401 to "invalid_client", post(FederationEndpoint.LIST, good).error())
            assertEquals(400 to "invalid_request", post(FederationEndpoint.LIST, null).error())
            val bad = listOf(
                assertion(audience = JsonPrimitive("https://else.example")), assertion(typ = "entity-statement+jwt"), assertion(sub = anchorUrl),
                assertion(exp = now - 120), assertion(exp = now + 86_400), assertion(key = Federation.createKey()), "nonsense",
            )
            bad.forEachIndexed { i, a -> assertEquals(401 to "invalid_client", post(FederationEndpoint.LIST, a).error(), "assertion $i") }
            assertEquals(HttpStatusCode.OK, post(FederationEndpoint.LIST, assertion()).status)

            // A resolve response to an authenticated client is for that client.
            val resolved = post(FederationEndpoint.RESOLVE, assertion(), "sub" to leafUrl, "trust_anchor" to anchorUrl).jwt(FederationResolver.RESOLVE_RESPONSE_TYPE)
            assertEquals(leafUrl, resolved.payload.text("aud"))
        }
        assertFailsWith<IllegalArgumentException> { server(anchorUrl, "federation_client_auth" to "everything") }
    }

    /** The resolve endpoint must not become a way into the operator's network. */
    @Test
    fun onlyPublicAddressesAreFetchedForStrangers() {
        val private = listOf(
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "198.18.0.1", "192.0.0.1", "224.0.0.1", "255.255.255.255",
            "::1", "::", "fe80::1", "fc00::1", "fd12::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001:0:1::",
        )
        private.forEach { assertFalse(FederationLookup.isPublic(InetAddress.getByName(it)), it) }
        listOf("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111").forEach { assertTrue(FederationLookup.isPublic(InetAddress.getByName(it)), it) }
        // Plain http lifts nothing, and a test server on loopback reaches only loopback besides.
        listOf("https://anchor.example" to "127.0.0.1", "http://anchor.example" to "127.0.0.1", "http://127.0.0.1:${port()}" to "10.1.2.3").forEach { (own, host) ->
            val s = server(own, "federation_resolve" to "true").federation!!
            val e = assertFailsWith<FederationError>(own) { runBlocking { s.resolve("https://$host:${port()}", listOf(own), emptyList(), null, "test") } }
            assertTrue("not a public address" in e.message!!, "$own: ${e.message}")
        }
    }
}
