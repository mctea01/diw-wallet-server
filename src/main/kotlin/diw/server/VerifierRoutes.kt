package diw.server

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import diw.wallet.core.profile.bonds.BondsAgeRequest
import diw.wallet.core.util.str
import diw.wallet.core.verifier.VerifierCatalog
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.parseQueryString
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.response.header
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.security.MessageDigest
import kotlin.time.Clock

/** A QR code of [text] as SVG, one path of dark modules with a two-module quiet zone. */
internal fun qrSvg(text: String): String {
    val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0,
        mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 2, EncodeHintType.CHARACTER_SET to "UTF-8"))
    val d = StringBuilder()
    for (y in 0 until m.height) for (x in 0 until m.width) if (m[x, y]) d.append("M$x ${y}h1v1h-1z")
    return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ${m.width} ${m.height}\" shape-rendering=\"crispEdges\">" +
        "<rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path fill=\"#000\" d=\"$d\"/></svg>"
}

/** The links of a TWDIW-dialect session (official wallet, this wallet, Bonds, other wallets). */
internal fun TwdiwVerifier.links(s: TwdiwVerifier.Session): List<WalletLink> =
    WalletLinks.twdiw(did, requestUri(s), s.ask.kind == VerifierAsk.Kind.MOICA)

/** The language of an answer that depends on the browser's languages and the page's cookie, with the headers that say so. */
private fun ApplicationCall.pageLanguage(): String = language().also {
    response.header("Content-Language", it)
    response.header("Vary", "Accept-Language, Cookie")
}

/** Where the page's Bonds age proofs are verified: on this server, or whole (proof, credential and trust) by a member. */
enum class WebAge { HERE, MEMBER }

fun Route.verifierRoutes(
    verifier: TwdiwVerifier,
    standard: StandardVerifier?,
    accessToken: String?,
    zk: VerifierZk? = null,
    zkPassport: ZkPassportWeb? = null,
    forwarding: ZkProofForwarding? = null,
    /** How age proofs can be checked now; the keys of this server's own verifier arrive after it started. */
    age: () -> WebAge? = { null },
) {
    VerifierText.install()
    val tokenHash = accessToken?.let { MessageDigest.getInstance("SHA-256").digest(it.encodeToByteArray()) }
    fun headersOk(header: String?): Boolean {
        if (tokenHash == null) return true
        val given = header?.removePrefix("Bearer ")?.trim() ?: return false
        return MessageDigest.isEqual(tokenHash, MessageDigest.getInstance("SHA-256").digest(given.encodeToByteArray()))
    }
    val csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    val html = ContentType.Text.Html.withParameter("charset", "utf-8")

    get("/verify") {
        call.response.header("Content-Security-Policy", csp)
        call.response.header("Referrer-Policy", "no-referrer")
        // The page asks for the Digital Credentials API; browsers only offer it to a page allowed to use it.
        call.response.header("Permissions-Policy", "digital-credentials-get=(self)")
        val language = call.pageLanguage()
        call.respondText(VerifierPage.html(language, tokenHash != null, standard), html)
    }
    get("/verify/app.js") { call.respondText(VerifierPage.SCRIPT, ContentType.Text.JavaScript.withParameter("charset", "utf-8")) }
    // The page's messages in another language, for switching without losing the form, an open request or a result.
    get("/verify/i18n/{file}") {
        val language = call.parameters["file"].orEmpty().removeSuffix(".json").takeIf { it in VerifierText.languages }
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        call.response.header("Cache-Control", "no-cache")
        call.respondJson(VerifierText.scriptMessages(language))
    }
    get("/verify/privacy") {
        call.response.header("Content-Security-Policy", csp)
        call.respondText(VerifierPage.privacy(call.pageLanguage()), html)
    }
    val zkWeb = zk != null && ZkWebAssets.available
    get("/api/vp/presets") {
        val language = call.pageLanguage()
        val hosts = forwarding?.hosts().orEmpty()
        val platform = zkPassport?.takeIf { it.available() }?.platformApps?.invoke().orEmpty().isNotEmpty()
        // The credentials and claims the wallet core knows, for the page's claim choices.
        val catalog = VerifierText.withLanguage(language) { VerifierCatalog.json(language) }
        call.respondJson(buildJsonObject {
            put("presets", JsonArray(buildList {
                addAll(VerifierPresets.json(language, standard?.morePresets.orEmpty()))
                age()?.let { add(VerifierPresets.age(language, forwarded = it == WebAge.MEMBER)) }
                if (zkPassport?.available?.invoke() == true) add(VerifierPresets.zkPassport(language))
            }))
            // Proofs this server cannot verify go to these members, once the page's user agrees.
            if (forwarding != null) putJsonObject("forward") { putJsonArray("hosts") { hosts.forEach { add(JsonPrimitive(it)) } } }
            put("zkPassportPlatform", platform)
            put("standard", standard != null)
            put("catalog", catalog)
            put("zkWeb", zkWeb)
            if (zkWeb) put("zkWebReleases", ZkWebAssets.releases())
        })
    }
    if (zkWeb) {
        // The worker and Barretenberg's WebAssembly; the worker's own policy lets it compile WebAssembly, the page's does not.
        get("/verify/zk/{release}/{file}") {
            val name = call.parameters["file"].orEmpty()
            val bytes = ZkWebAssets.file(call.parameters["release"].orEmpty(), name)
                ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
            call.response.header("Cache-Control", "public, max-age=86400")
            call.response.header("X-Content-Type-Options", "nosniff")
            if (name.endsWith(".js")) {
                call.response.header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'")
                call.respondBytes(bytes, ContentType.Text.JavaScript)
            } else {
                call.respondBytes(bytes, ContentType.Application.OctetStream)
            }
        }
    }
    if (zkPassport != null) zkPassportRoutes(zkPassport, zk, ::headersOk)
    // The QR code of an age request the page made at /api/zkp/sessions, here or at the member that has the feature.
    get("/verify/age/qr.svg") {
        val request = call.request.queryParameters["request"]?.takeIf { age() != null && it.length <= MAX_AGE_REQUEST }
            ?.takeIf { runCatching { BondsAgeRequest.parse(it) }.isSuccess }
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        call.response.header("Cache-Control", "no-store")
        call.respondText(qrSvg(request), ContentType.Image.SVG)
    }

    // The government wallet's dialect (TWDIW cards, Bonds' self-issued card).
    post("/api/oidvp/sessions") {
        if (!headersOk(call.request.headers["Authorization"])) {
            return@post call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "Access code required")
        }
        val body = call.receiveLimited(16 shl 10)?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "JSON body required")
        val ask = VerifierAsk.parse(body, call.language(body.str("lang"))).getOrElse {
            return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", it.message ?: "Malformed request")
        }
        when (val created = verifier.create(ask, call.request.origin.remoteAddress)) {
            is TwdiwVerifier.Created.Refused -> call.respondError(HttpStatusCode.TooManyRequests, "busy", created.message)
            is TwdiwVerifier.Created.Ok -> {
                val s = created.session
                call.respondJson(buildJsonObject {
                    put("sessionId", s.id)
                    put("token", s.token)
                    put("clientId", verifier.did)
                    put("deepLink", verifier.deepLink(s, "modadigitalwallet"))
                    put("openid4vpLink", verifier.deepLink(s, "openid4vp"))
                    put("links", WalletLinks.json(verifier.links(s), s.language))
                    put("expiresAt", s.expiresAt.toEpochMilliseconds())
                })
            }
        }
    }
    get("/api/oidvp/request/{id}") {
        val jws = verifier.requestObject(call.parameters["id"].orEmpty())
            ?: return@get call.respondText("Unknown or expired request", status = HttpStatusCode.NotFound)
        call.respondText(jws, ContentType("application", "oauth-authz-req+jwt"))
    }
    post("/api/oidvp/response") {
        val text = call.receiveLimited(512 shl 10)
            ?: return@post call.respondJson(buildJsonObject { put("code", "413"); put("message", "Presentation too large") }, HttpStatusCode.PayloadTooLarge)
        val form = parseQueryString(text).let { p -> p.names().associateWith { p[it].orEmpty() } }
        when (val error = verifier.respond(form)) {
            null -> call.respondJson(buildJsonObject { put("code", "0"); put("message", "SUCCESS") })
            else -> call.respondJson(buildJsonObject { put("code", "400"); put("message", error) }, HttpStatusCode.BadRequest)
        }
    }
    get("/api/oidvp/sessions/{id}") {
        val s = verifier.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        call.askedLanguage()?.let { s.language = it }
        val result = s.result
        call.respondJson(buildJsonObject {
            put("state", when {
                result != null -> "done"
                Clock.System.now() > s.expiresAt -> "expired"
                else -> "waiting"
            })
            result?.let { put("result", it.json(s.language)) }
        })
    }
    post("/api/oidvp/sessions/{id}/cancel") {
        val s = verifier.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        verifier.cancel(s)
        call.respondJson(buildJsonObject { put("state", "cancelled") })
    }
    get("/api/oidvp/sessions/{id}/qr.svg") {
        val s = verifier.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        val link = call.request.queryParameters["link"]?.let { id -> verifier.links(s).firstOrNull { it.id == id }?.url }
            ?: verifier.deepLink(s, if (call.request.queryParameters["scheme"] == "openid4vp") "openid4vp" else "modadigitalwallet")
        call.response.header("Cache-Control", "no-store")
        call.respondText(qrSvg(link), ContentType.Image.SVG)
    }

    if (standard != null) standardVerifierRoutes(standard, ::headersOk, zk?.takeIf { zkWeb })
}

private const val MAX_AGE_REQUEST = 2048

/** The `allow` of a forwarding answer; null when the body has none. */
private suspend fun ApplicationCall.allowed(): Boolean? =
    (receiveLimited(1 shl 10)?.let { StandardVerifier.parseJson(it) }?.get("allow") as? JsonPrimitive)?.booleanOrNull

/** zkPassport on the web verifier: a request link and QR code, the state by polling, and the checked proofs. */
private fun Route.zkPassportRoutes(web: ZkPassportWeb, zk: VerifierZk?, headersOk: (String?) -> Boolean) {
    post("/api/zkpassport/sessions") {
        if (!headersOk(call.request.headers["Authorization"])) {
            return@post call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "Access code required")
        }
        val body = call.receiveLimited(16 shl 10)?.let { StandardVerifier.parseJson(it) }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "JSON body required")
        val ask = ZkPassportAsk.parse(body, call.language(body.str("lang"))).getOrElse {
            return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", it.message ?: "Malformed request")
        }
        if (!web.available()) {
            return@post call.respondError(HttpStatusCode.ServiceUnavailable, "unavailable", "The native library cannot verify zkPassport proofs")
        }
        when (val created = web.create(ask, call.request.origin.remoteAddress)) {
            is ZkPassportWeb.Created.Refused -> call.respondError(HttpStatusCode.TooManyRequests, "busy", created.message)
            is ZkPassportWeb.Created.Ok -> call.respondJson(buildJsonObject {
                put("sessionId", created.session.id)
                put("token", created.session.token)
                put("expiresAt", created.session.expiresAt.toEpochMilliseconds())
            })
        }
    }
    get("/api/zkpassport/sessions/{id}") {
        val s = web.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        call.response.header("Cache-Control", "no-store")
        call.askedLanguage()?.let { s.language = it }
        call.respondJson(web.json(s))
    }
    get("/api/zkpassport/sessions/{id}/qr.svg") {
        val s = web.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        val url = web.url(s) ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        val links = ZkPassportWeb.links(url)
        val link = links.firstOrNull { it.id == call.request.queryParameters["link"] && !it.url.startsWith("intent:") } ?: links.first()
        call.response.header("Cache-Control", "no-store")
        call.respondText(qrSvg(link.url), ContentType.Image.SVG)
    }
    // The verifier's answer to forwarding the proofs to a federation member, while the session asks for it.
    post("/api/zkpassport/sessions/{id}/forward") {
        val s = web.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        val allow = call.allowed() ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "allow is true or false")
        if (!web.forward(s, allow)) return@post call.respondError(HttpStatusCode.Conflict, "conflict", "This session is not asking")
        call.respondJson(buildJsonObject { put("state", "verifying") })
    }
    post("/api/zkpassport/sessions/{id}/cancel") {
        val s = web.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        web.cancel(s)
        call.respondJson(buildJsonObject { put("state", "cancelled") })
    }
    if (zk != null && ZkWebAssets.available) {
        get("/api/zkpassport/sessions/{id}/proofs") {
            val s = web.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
                ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
            call.response.header("Cache-Control", "no-store")
            call.respondJson(buildJsonObject { put("proofs", zk.json(web.proofs(s))) })
        }
    }
}

/** The standard verifier: OpenID4VP 1.0 links and QR codes, and the Digital Credentials API. */
private fun Route.standardVerifierRoutes(standard: StandardVerifier, headersOk: (String?) -> Boolean, zk: VerifierZk?) {
    if (zk != null) {
        // The zero-knowledge proofs behind an answered session's verdict, with their keys, for the page's browser check.
        get("/api/vp/sessions/{id}/proofs") {
            val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
                ?.takeIf { it.result != null }
                ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown, expired or unanswered session")
            call.response.header("Cache-Control", "no-store")
            call.respondJson(buildJsonObject { put("proofs", zk.json(s.proofs)) })
        }
    }
    post("/api/vp/sessions") {
        if (!headersOk(call.request.headers["Authorization"])) {
            return@post call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "Access code required")
        }
        val body = call.receiveLimited(StandardVerifier.DCQL_MAX_BYTES)?.let { StandardVerifier.parseJson(it) }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "JSON body up to 16 KB required")
        val ask = StandardAsk.parse(body, call.language(body.str("lang")), standard.prefixes).getOrElse {
            return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", it.message ?: "Malformed request")
        }
        val dcApi = body["mode"]?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.content } == "dcapi"
        val created = runCatching { standard.create(ask, call.request.origin.remoteAddress, dcApi) }.getOrElse {
            return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "The query cannot be requested: ${it.message}")
        }
        when (created) {
            is StandardVerifier.Created.Refused -> call.respondError(HttpStatusCode.TooManyRequests, "busy", created.message)
            is StandardVerifier.Created.Ok -> {
                val s = created.session
                call.respondJson(buildJsonObject {
                    put("sessionId", s.id)
                    put("token", s.token)
                    put("clientId", s.verifierSession.clientId)
                    put("expiresAt", s.expiresAt.toEpochMilliseconds())
                    if (s.dcApi) {
                        put("origin", standard.origin)
                        put("dcApi", standard.dcApiOptions(s))
                    } else {
                        put("links", WalletLinks.json(s.links, s.language))
                    }
                })
            }
        }
    }
    get("/api/vp/request/{id}") {
        val jws = standard.requestObject(call.parameters["id"].orEmpty())
            ?: return@get call.respondText("Unknown or expired request", status = HttpStatusCode.NotFound)
        call.respondText(jws, ContentType("application", "oauth-authz-req+jwt"))
    }
    post("/api/vp/response/{id}") {
        val text = call.receiveLimited(4 shl 20)
            ?: return@post call.respondError(HttpStatusCode.PayloadTooLarge, "invalid_request", "Response too large")
        val form = parseQueryString(text).let { p -> p.names().associateWith { p[it].orEmpty() } }
        when (val error = standard.respond(call.parameters["id"].orEmpty(), form)) {
            null -> call.respondJson(buildJsonObject {})
            else -> call.respondError(HttpStatusCode.BadRequest, "invalid_request", error)
        }
    }
    post("/api/vp/sessions/{id}/dcapi") {
        val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        val body = call.receiveLimited(4 shl 20)?.let { StandardVerifier.parseJson(it) }
            ?: return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "JSON body required")
        call.askedLanguage()?.let { s.language = it }
        standard.respondDcApi(s, body).fold(
            onSuccess = { call.respondJson(buildJsonObject { put("state", "done"); put("result", it) }) },
            onFailure = { e ->
                s.result?.let { call.respondJson(buildJsonObject { put("state", "done"); put("result", it) }) }
                    ?: call.respondError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Response refused")
            },
        )
    }
    get("/api/vp/sessions/{id}") {
        val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        call.response.header("Cache-Control", "no-store")
        call.askedLanguage()?.let { s.language = it }
        call.respondJson(standard.state(s))
    }
    // Checks the answer again with its zero-knowledge proofs verified by a federation member, as the verifier agreed to.
    post("/api/vp/sessions/{id}/forward") {
        val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        if (call.allowed() != true) return@post call.respondError(HttpStatusCode.BadRequest, "invalid_request", "allow is true")
        call.askedLanguage()?.let { s.language = it }
        val result = standard.forward(s) ?: return@post call.respondError(HttpStatusCode.Conflict, "conflict", "This session has no answer yet")
        call.response.header("Cache-Control", "no-store")
        call.respondJson(buildJsonObject { put("state", "done"); put("result", result) })
    }
    // The page ends its session when it is cancelled, replaced by a new attempt or closed (navigator.sendBeacon).
    post("/api/vp/sessions/{id}/cancel") {
        val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@post call.respondError(HttpStatusCode.NotFound, "not_found", "Unknown or expired session")
        standard.cancel(s)
        call.respondJson(buildJsonObject { put("state", "cancelled") })
    }
    get("/api/vp/sessions/{id}/qr.svg") {
        val s = standard.session(call.parameters["id"].orEmpty(), call.request.queryParameters["token"])
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        val link = s.links.firstOrNull { it.id == call.request.queryParameters["link"] } ?: s.links.firstOrNull { it.id == "openid4vp" }
            ?: return@get call.respondText("not found", status = HttpStatusCode.NotFound)
        call.response.header("Cache-Control", "no-store")
        call.respondText(qrSvg(link.url), ContentType.Image.SVG)
    }
}
