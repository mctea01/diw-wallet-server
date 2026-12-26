package diw.server

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondText
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import io.ktor.util.AttributeKey
import java.security.MessageDigest
import java.util.Base64

internal suspend fun ApplicationCall.respondJson(body: JsonObject, status: HttpStatusCode = HttpStatusCode.OK) =
    respondText(body.toString(), ContentType.Application.Json, status)

internal suspend fun ApplicationCall.respondError(status: HttpStatusCode, error: String, description: String) =
    respondJson(buildJsonObject { put("error", error); put("error_description", description) }, status)

/** The federation member a signed request came from (DESIGN 4.2), set before the feature's own route runs. */
internal val FederatedCaller = AttributeKey<FederationForwarder.Caller>("diw.federatedCaller")

/** A member's answer this server relays or an assignment it makes, for the signed answer header (DESIGN 4.2). */
internal val FederationAnswer = AttributeKey<FeatureReply>("diw.federationAnswer")

/** The body hash a member signed; the body is checked against it when the route reads it. */
internal val SignedBodyHash = AttributeKey<String>("diw.signedBodyHash")

/** The SHA-256 of [bytes], base64url without padding, as a forwarded request signs its body. */
internal fun bodyHash(bytes: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))

/** What rate limits count this request under: the member and its opaque client id for a forwarded one. */
internal fun ApplicationCall.clientKey(): String =
    attributes.getOrNull(FederatedCaller)?.let { "federation:${it.entityId}:${it.client}" } ?: request.origin.remoteAddress

/**
 * The body as text, or null when it is longer than [max] bytes, or when a federation member signed a different
 * body for this request.
 */
internal suspend fun ApplicationCall.receiveLimited(max: Int): String? = receiveLimitedBytes(max)?.decodeToString()

internal suspend fun ApplicationCall.receiveLimitedBytes(max: Int): ByteArray? {
    val bytes = receiveChannel().readRemaining(max.toLong() + 1).readByteArray()
    if (bytes.size > max) return null
    attributes.getOrNull(SignedBodyHash)?.let { if (it != bodyHash(bytes)) return null }
    return bytes
}
