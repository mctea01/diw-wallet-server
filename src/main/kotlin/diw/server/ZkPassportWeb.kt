package diw.server

import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zkpassport.ZkPassportConfig
import diw.wallet.core.zkpassport.ZkPassportFaceMatchRequest
import diw.wallet.core.zkpassport.ZkPassportField
import diw.wallet.core.zkpassport.ZkPassportRequest
import diw.wallet.core.zkpassport.ZkPassportResult
import diw.wallet.core.zkpassport.ZkPassportSession
import diw.wallet.core.zkpassport.ZkPassportState
import diw.wallet.core.zkpassport.ZkPassportVerifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.util.toBase64Url
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/** What the page asks a zkPassport holder for (DESIGN 3.6). */
data class ZkPassportAsk(
    val disclose: Set<ZkPassportField>,
    val minAge: Int?,
    val nationalityIn: List<String>,
    val issuingCountryIn: List<String>,
    val purpose: String,
    val devMode: Boolean,
    /** zkPassport's own FaceMatch (its app compares the face with the document photo); [strict] adds its liveness check. */
    val faceMatch: Boolean,
    val strict: Boolean,
    /** The language the page showed when it asked. */
    val language: String = VerifierText.DEFAULT,
) {
    companion object {
        private val COUNTRY = Regex("^[A-Z]{3}$")
        private const val MAX_COUNTRIES = 40

        fun parse(body: JsonObject, language: String = VerifierText.DEFAULT): Result<ZkPassportAsk> = runCatching {
            fun texts(key: String): List<String> = (body[key] as? JsonArray).orEmpty().map {
                (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content ?: throw IllegalArgumentException("$key lists strings")
            }
            fun flag(key: String) = (body[key] as? JsonPrimitive)?.booleanOrNull ?: false
            val disclose = texts("disclose").map { k -> ZkPassportField.entries.firstOrNull { it.key == k } ?: throw IllegalArgumentException("Unknown field $k") }.toSet()
            val minAge = body["minAge"]?.let { e ->
                (e as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull?.takeIf { it in 1..120 } ?: throw IllegalArgumentException("minAge is 1 to 120")
            }
            val countries = { key: String ->
                texts(key).map { it.trim().uppercase() }.distinct().onEach { require(COUNTRY.matches(it)) { "Countries are ISO 3166-1 alpha-3 codes" } }
                    .also { require(it.size <= MAX_COUNTRIES) { "At most $MAX_COUNTRIES countries" } }
            }
            val nationalityIn = countries("nationalityIn")
            val issuingCountryIn = countries("issuingCountryIn")
            require(disclose.isNotEmpty() || minAge != null || nationalityIn.isNotEmpty() || issuingCountryIn.isNotEmpty() || flag("faceMatch")) {
                "Ask for at least one field or condition"
            }
            val purpose = (body["purpose"] as? JsonPrimitive)?.contentOrNull?.filter { !it.isISOControl() }?.trim()?.take(100)?.ifEmpty { null } ?: VerifierText.text(language, "purpose_default")
            ZkPassportAsk(disclose, minAge, nationalityIn, issuingCountryIn, purpose, flag("devMode"), flag("faceMatch"), flag("strict"), language)
        }
    }
}

/**
 * zkPassport on the web verifier (DESIGN 3.6, verifier_zk): the page asks a holder through zkPassport's bridge (and
 * this server's relay when it runs one, so this wallet can answer there too); the proofs are verified here by the
 * wallet core's [ZkPassportVerifier] with the native checker, against the circuit registry. The page reads the state
 * by polling; the disclosed values stay in memory for the page to read and are never logged.
 */
class ZkPassportWeb(
    private val verifier: ZkPassportVerifier,
    publicUrl: String,
    private val name: String,
    private val limits: VerifierLimits,
    private val config: suspend () -> ZkPassportConfig,
    private val scope: CoroutineScope,
    /** Whether the native library can verify the proofs; the page offers zkPassport only then. */
    val available: () -> Boolean = { true },
    private val clock: () -> Instant = { Clock.System.now() },
) {
    private val domain: String = URI(publicUrl).host

    class Session(val id: String, val token: String, val ask: ZkPassportAsk, val created: Instant, val creator: String) {
        @Volatile var session: ZkPassportSession? = null
        @Volatile var failed: String? = null
        @Volatile var finished: Instant? = null
        /** The language the page shows now (its polls say). */
        @Volatile var language: String = ask.language
        /** Set by [cancel]; a session opened after it is closed at once. */
        @Volatile var cancelled = false
        val expiresAt: Instant get() = created + LIFETIME
        val deadline: Instant get() = (finished ?: expiresAt) + KEPT
    }

    sealed interface Created {
        data class Ok(val session: Session) : Created
        data class Refused(val message: String) : Created
    }

    private val sessions = ConcurrentHashMap<String, Session>()
    private val random = SecureRandom()

    fun create(ask: ZkPassportAsk, address: String): Created {
        val now = clock()
        val s = synchronized(sessions) {
            prune(now)
            if (sessions.size >= limits.maxSessions || sessions.values.count { it.creator == address } >= limits.perAddress) {
                return Created.Refused("Too many open sessions")
            }
            Session(token(16), token(32), ask, Instant.fromEpochSeconds(now.epochSeconds), address).also { sessions[it.id] = it }
        }
        scope.launch {
            try {
                val opened = verifier.open(request(ask), config(), scope)
                s.session = opened
                // Cancelled while connecting: cancel() found no session to close, so it is closed here.
                if (s.cancelled) {
                    opened.close()
                    return@launch
                }
                // A session nobody answered ends at its expiry, so the bridge and relay connections are not left open.
                while (isActive && !s.cancelled && clock() <= s.expiresAt && !finished(opened.state.value)) delay(1000)
                if (!finished(opened.state.value)) opened.close()
                s.finished = clock()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                s.failed = "connection"
                s.finished = clock()
            }
        }
        return Created.Ok(s)
    }

    private fun finished(state: ZkPassportState) =
        state is ZkPassportState.Done || state is ZkPassportState.Failed || state == ZkPassportState.Rejected

    private fun request(ask: ZkPassportAsk) = ZkPassportRequest(
        domain = domain,
        name = name,
        purpose = ask.purpose,
        disclose = ask.disclose,
        minAge = ask.minAge,
        nationalityIn = ask.nationalityIn,
        issuingCountryIn = ask.issuingCountryIn,
        devMode = ask.devMode,
        faceMatch = if (ask.faceMatch) ZkPassportFaceMatchRequest(strict = ask.strict) else null,
    )

    fun session(id: String, token: String?): Session? = sessions[id]?.takeIf {
        token != null && MessageDigest.isEqual(it.token.encodeToByteArray(), token.encodeToByteArray()) && clock() <= it.deadline
    }

    private fun prune(now: Instant) {
        val stale = sessions.values.filter { now > it.deadline }
        for (s in stale) {
            s.session?.close()
            sessions.remove(s.id)
        }
    }

    /** The request link while the holder has not answered; null before the bridge is connected or after. */
    fun url(s: Session): String? = when (val state = s.session?.state?.value) {
        is ZkPassportState.Waiting -> state.url
        is ZkPassportState.Scanned -> state.url
        else -> null
    }?.takeIf { clock() <= s.expiresAt }

    /** Ends the request; the page stops polling and the bridge and relay connections are closed. */
    fun cancel(s: Session) {
        // The flag is written before the session is read, and the opener writes the session before reading the flag,
        // so one of the two always closes it.
        s.cancelled = true
        s.session?.close()
        if (s.failed == null && s.finished == null) s.failed = "cancelled"
        s.finished = clock()
    }

    /** The checked proofs of an answered session, for the page's browser check; empty before that. */
    fun proofs(s: Session): List<ZkBrowserProof> =
        ((s.session?.state?.value as? ZkPassportState.Done)?.result)?.proofs.orEmpty()

    /** The state as the page polls it. */
    fun json(s: Session): JsonObject = buildJsonObject {
        val state = s.session?.state?.value
        val failed = s.failed
        when {
            failed != null -> { put("state", "failed"); put("code", failed) }
            state == null || state == ZkPassportState.Connecting -> put("state", if (clock() > s.expiresAt) "expired" else "connecting")
            state is ZkPassportState.Waiting -> waiting("waiting", state.url, s)
            state is ZkPassportState.Scanned -> waiting("scanned", state.url, s)
            state == ZkPassportState.Generating -> put("state", "generating")
            state is ZkPassportState.Receiving -> { put("state", "receiving"); put("received", state.received); put("total", state.total) }
            state == ZkPassportState.Verifying -> put("state", "verifying")
            state is ZkPassportState.Done -> { put("state", "done"); put("result", result(state.result, s.ask, s.language)) }
            state == ZkPassportState.Rejected -> put("state", "rejected")
            state is ZkPassportState.Failed -> { put("state", "failed"); put("code", state.code) }
        }
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.waiting(name: String, url: String, s: Session) {
        put("state", if (clock() > s.expiresAt) "expired" else name)
        put("links", WalletLinks.json(links(url), s.language))
        put("expiresAt", s.expiresAt.toEpochMilliseconds())
    }

    /** The verdict as the page shows it: what the proofs establish, with the checker's error codes. */
    fun result(r: ZkPassportResult, ask: ZkPassportAsk, language: String): JsonObject = buildJsonObject {
        val accepted = r.verified && r.errors.isEmpty() && !r.devMode && (r.csca?.allAnchored ?: true)
        put("accepted", accepted)
        put("summary", when {
            !r.verified -> Msg("zkp_sum_invalid")
            r.errors.isNotEmpty() -> Msg("zkp_sum_mismatch")
            r.devMode -> Msg("zkp_sum_test")
            r.csca?.allAnchored == false -> Msg("zkp_sum_anchor")
            else -> Msg("zkp_sum_passed")
        }, language)
        put("verified", r.verified)
        putJsonArray("errors") { r.errors.forEach { add(JsonPrimitive(it)) } }
        r.version?.let { put("version", it) }
        r.proofDate?.let { put("proofDate", it) }
        r.uniqueIdentifier?.let { put("uniqueIdentifier", it) }
        r.identifierType?.let { put("identifierType", it) }
        put("devMode", r.devMode)
        r.registryAsOf?.let { put("registryAsOf", it) }
        putJsonArray("disclosed") {
            val d = r.disclosed
            if (d != null) {
                fun field(label: String, value: String?) = value?.takeIf { it.isNotBlank() }?.let { v -> addJsonObject { put("name", Msg(label), language); put("value", v.take(StandardVerifier.MAX_VALUE)) } }
                field("zkp_f_type", d.documentCode)
                field("zkp_f_country", d.issuingCountry)
                field("zkp_nationality", d.nationality)
                field("zkp_f_surname", d.lastName)
                field("zkp_f_given", d.givenNames)
                field("zkp_number", d.documentNumber)
                field("zkp_f_birth", d.birthdate)
                field("zkp_f_expiry", d.expiryDate)
                field("zkp_gender", d.gender)
            }
        }
        putJsonArray("conditions") {
            fun cond(label: String, value: Msg) = addJsonObject { put("name", Msg(label), language); put("value", value, language) }
            (r.minAge ?: ask.minAge)?.let { cond("zkp_c_age", Msg("zkp_c_age_value", it)) }
            r.maxAge?.let { cond("zkp_c_max_age", Msg("zkp_c_max_age_value", it)) }
            if (r.nationalityIn.isNotEmpty()) cond("zkp_c_nat_in", Msg("values", r.nationalityIn))
            if (r.nationalityOut.isNotEmpty()) cond("zkp_c_nat_out", Msg("values", r.nationalityOut))
            if (r.issuingCountryIn.isNotEmpty()) cond("zkp_c_iss_in", Msg("values", r.issuingCountryIn))
            if (r.issuingCountryOut.isNotEmpty()) cond("zkp_c_iss_out", Msg("values", r.issuingCountryOut))
        }
        r.csca?.let { c ->
            putJsonObject("csca") {
                putJsonArray("countries") { c.countries.forEach { add(JsonPrimitive(it)) } }
                put("inPackage", c.inPackage)
                put("anchored", c.anchored)
                put("expired", c.expired)
                c.error?.let { put("error", it) }
                put("allAnchored", c.allAnchored)
            }
        }
        r.faceMatch?.let { f ->
            putJsonObject("faceMatch") {
                put("kind", f.kind)
                put("strict", f.strict)
                put("environment", f.environment)
                f.appId?.let { put("appId", it) }
                f.platform?.let { put("platform", it) }
            }
        }
        put("browserProofs", r.proofs.size)
    }

    private fun token(bytes: Int): String = ByteArray(bytes).also(random::nextBytes).toBase64Url()

    companion object {
        /** A holder scans, reads the chip and proves on the phone, which takes longer than a credential presentation. */
        val LIFETIME = 10.minutes
        val KEPT = 5.minutes
        const val DIW_PACKAGE = WalletLinks.DIW_PACKAGE

        /** The ways to open a zkPassport request [url] (`https://zkpassport.id/r?...`) on this device. */
        fun links(url: String): List<WalletLink> {
            val query = url.substringAfter('?', "")
            return listOf(
                WalletLink("zkpassport", Msg("link_zkpassport"), url, Msg("link_zkpassport_note")),
                WalletLink("diw", Msg("link_diw"), "intent:///r?$query#Intent;scheme=zkpassport;package=$DIW_PACKAGE;end",
                    Msg("link_zkpassport_diw_note")),
                WalletLink("scheme", Msg("link_zkpassport_scheme"), "zkpassport:///r?$query", Msg("link_zkpassport_scheme_note")),
            )
        }
    }
}
