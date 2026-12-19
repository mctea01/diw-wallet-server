package diw.server

import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.close
import io.ktor.websocket.readBytes
import kotlinx.coroutines.delay
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ServerTest {
    private fun config(relay: RelayLimits = RelayLimits()) = ServerConfig(
        publicUrl = "https://diw.example.org",
        dataDir = Files.createTempDirectory("diw-server-test").toFile(),
        relay = relay,
    )

    private fun room(): String = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(16).also(SecureRandom()::nextBytes))

    private fun ApplicationTestBuilder.start(server: Server) = application { module(server) }

    private fun ApplicationTestBuilder.wsClient() = createClient { install(WebSockets) }

    @Test
    fun healthAndInfo() = testApplication {
        start(Server(config()))
        assertEquals(HttpStatusCode.OK, client.get("/healthz").status)
        val info = Json.parseToJsonElement(client.get("/info").bodyAsText()).jsonObject
        assertEquals("diw-wallet-server", info["name"]!!.jsonPrimitive.content)
        assertEquals(listOf("relay"), info["features"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("https://diw.example.org", info["publicUrl"]!!.jsonPrimitive.content)
    }

    @Test
    fun onlyProvingFeaturesLoadTheNativeLibrary() {
        // Relay, verifier, twfido, federation and relaying bonds-age never open it, whatever the host's CPU or libc.
        val relayOnly = Server(config())
        assertFalse(relayOnly.needsNative)
        assertEquals(emptyList(), relayOnly.nativeBackends)
        assertEquals(null, relayOnly.nativeVariant)
        val relaying = config().copy(features = setOf(ServerConfig.FEATURE_RELAY, ServerConfig.FEATURE_BONDS_AGE))
        assertFalse(Server(relaying).needsNative)
        assertTrue(Server(relaying.copy(bondsAgeVerify = true)).needsNative)
    }

    @Test
    fun relayForwardsBothWaysAndForgetsTheRoom() = testApplication {
        val server = Server(config())
        start(server)
        val ws = wsClient()
        val id = room()
        val a = ws.webSocketSession("/zktls/relay/$id")
        val b = ws.webSocketSession("/zktls/relay/$id")
        a.send(Frame.Binary(true, byteArrayOf(1, 2, 3)))
        assertContentEquals(byteArrayOf(1, 2, 3), (b.incoming.receive() as Frame.Binary).readBytes())
        b.send(Frame.Binary(true, byteArrayOf(9)))
        assertContentEquals(byteArrayOf(9), (a.incoming.receive() as Frame.Binary).readBytes())
        a.close()
        // The other side learns that its peer left, not that a limit was hit.
        assertEquals(Relay.PEER_LEFT.message, withTimeout(5_000) { b.closeReason.await() }?.message)
        withTimeout(5_000) { while (server.relay!!.size != 0) delay(20) }
    }

    @Test
    fun aThirdPartyAndMalformedRoomsAreRefused() = testApplication {
        start(Server(config()))
        val ws = wsClient()
        val id = room()
        // The handshake completes before the room counts the peer, so any one of the three may be the one refused
        // (as in oneAddressHasBoundedConnections); waiting on the last alone hung when an earlier one lost the race.
        val peers = List(3) { ws.webSocketSession("/zktls/relay/$id") }
        val third = withTimeout(10_000) { select { peers.forEach { s -> s.closeReason.onAwait { s } } } }
        assertEquals(CloseReason.Codes.TRY_AGAIN_LATER.code, third.closeReason.await()?.code)
        val bad = ws.webSocketSession("/zktls/relay/not-a-room")
        assertEquals(CloseReason.Codes.CANNOT_ACCEPT.code, withTimeout(10_000) { bad.closeReason.await() }?.code)
        peers.filter { it !== third }.forEach { it.close() }
    }

    @Test
    fun oneAddressHasBoundedConnections() = testApplication {
        start(Server(config(RelayLimits(perAddress = 2))))
        val ws = wsClient()
        // The handshake completes before the server's handler counts the connection, so any one of the three may be
        // the one refused; waiting on the last alone hangs when an earlier one lost the race.
        val sessions = List(3) { ws.webSocketSession("/zktls/relay/${room()}") }
        val refused = withTimeout(10_000) { select { sessions.forEach { s -> s.closeReason.onAwait { s } } } }
        assertEquals(CloseReason.Codes.TRY_AGAIN_LATER.code, refused.closeReason.await()?.code)
        sessions.filter { it !== refused }.forEach { it.close() }
    }

    @Test
    fun anOversizedFrameEndsTheRoom() = testApplication {
        start(Server(config(RelayLimits(maxFrame = 16))))
        val ws = wsClient()
        val id = room()
        val a = ws.webSocketSession("/zktls/relay/$id")
        val b = ws.webSocketSession("/zktls/relay/$id")
        a.send(Frame.Binary(true, ByteArray(17)))
        // The peer is closed without receiving the frame.
        val frame = withTimeout(5_000) { b.incoming.receiveCatching().getOrNull() }
        assertTrue(frame == null || frame is Frame.Close)
        assertEquals(Relay.LIMIT.message, withTimeout(5_000) { b.closeReason.await() }?.message)
        assertEquals(Relay.LIMIT.message, withTimeout(5_000) { a.closeReason.await() }?.message)
    }

    /**
     * A frame beyond Ktor's own maxFrameSize (the frame limit plus a margin) is refused before the relay reads it; the
     * room still ends as over its limit, not as expired (seen on a deployed relay with a 200 KB frame).
     */
    @Test
    fun aFrameBeyondTheReaderLimitEndsTheRoomAsALimit() = testApplication {
        val server = Server(config(RelayLimits(maxFrame = 16)))
        start(server)
        val ws = wsClient()
        val id = room()
        val a = ws.webSocketSession("/zktls/relay/$id")
        val b = ws.webSocketSession("/zktls/relay/$id")
        // Wait until the relay has paired the two: Ktor refuses the oversized frame as soon as it arrives, and if the
        // relay were still waiting for the second side, the first would leave a room with no peer to tell.
        b.send(Frame.Binary(true, byteArrayOf(1)))
        assertTrue(withTimeout(5_000) { a.incoming.receive() } is Frame.Binary)
        a.send(Frame.Binary(true, ByteArray(16 + 4096)))
        assertEquals(Relay.LIMIT.message, withTimeout(5_000) { b.closeReason.await() }?.message)
        withTimeout(5_000) { while (server.relay!!.size != 0) delay(20) }
    }

    @Test
    fun configFromValues() {
        val c = ServerConfig.from(mapOf("public_url" to "https://diw.example.org/", "relay_max_mb" to "32", "listen_host" to "0.0.0.0"))
        assertEquals("https://diw.example.org", c.publicUrl)
        assertEquals(32L shl 20, c.relay.maxBytes)
        assertFalse(c.trustForwarded)
        assertTrue(ServerConfig.from(mapOf("public_url" to "https://x", "listen_host" to "0.0.0.0", "trust_forwarded" to "true")).trustForwarded)
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(emptyMap()) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(mapOf("public_url" to "ftp://x")) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(mapOf("public_url" to "https://x", "features" to "prover")) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(mapOf("public_url" to "https://x", "relay_max_rooms" to "0")) }
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(mapOf("public_url" to "https://x", "typo" to "1")) }
        val bonds = ServerConfig.from(mapOf("public_url" to "https://x", "features" to "relay, bonds-age", "bonds_age_verify" to "true", "bonds_age_per_address" to "3"))
        assertEquals(setOf("relay", "bonds-age"), bonds.features)
        assertTrue(bonds.bondsAgeVerify)
        assertEquals(3, bonds.bondsAge.perAddress)
        assertFailsWith<IllegalArgumentException> { ServerConfig.from(mapOf("public_url" to "https://x", "bonds_age_verify" to "yes")) }
    }

    @Test
    fun configFromEnvironmentOverridesTheFile() {
        val file = Files.createTempFile("server", ".conf").toFile()
        file.writeText("public_url=https://file.example.org\nlisten_port=9000\n")
        val c = ServerConfig.load(mapOf("DIW_CONFIG" to file.path, "DIW_LISTEN_PORT" to "9100", "DIW_ZK_NATIVE" to "skip"))
        assertEquals("https://file.example.org", c.publicUrl)
        assertEquals(9100, c.listenPort)
        // A platform's PORT applies only when the port is not set explicitly.
        assertEquals(9000, ServerConfig.load(mapOf("DIW_CONFIG" to file.path, "PORT" to "7000")).listenPort)
        assertEquals(7000, ServerConfig.load(mapOf("DIW_PUBLIC_URL" to "https://x", "DIW_CONFIG" to " ", "PORT" to "7000")).listenPort)
    }
}
