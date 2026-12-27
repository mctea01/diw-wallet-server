package diw.server

import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zkpassport.ZkPassportConfig
import diw.wallet.core.zkpassport.ZkPassportFaceMatchApp
import diw.wallet.core.zkpassport.ZkPassportFaceMatchKind
import diw.wallet.core.zkpassport.ZkPassportFaceMatchRequest
import diw.wallet.core.zkpassport.ZkPassportField
import diw.wallet.core.zkpassport.ZkPassportPlatformApp
import diw.wallet.core.zkpassport.ZkPassportRequest
import diw.wallet.core.zkpassport.ZkPassportResult
import diw.wallet.core.zkpassport.ZkPassportSession
import diw.wallet.core.zkpassport.ZkPassportState
import diw.wallet.core.zkpassport.ZkPassportVerifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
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
    /** Whether proofs this server cannot verify may go to a federation member. */
    val forward: ForwardChoice = ForwardChoice.ASK,
    /** This project's FaceMatch kinds accepted besides zkPassport's own ([ZkPassportFaceMatchKind]). */
    val faceKinds: Set<String> = emptySet(),
    /** The apps whose key attested comparison counts. */
    val faceApps: List<ZkPassportFaceMatchApp> = emptyList(),
) {
    companion object {
        private val PACKAGE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
        private val DIGEST = Regex("^[0-9a-f]{64}$")
        private const val MAX_APPS = 8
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
            val kinds = texts("faceKinds").toSet().onEach { require(it in ZkPassportFaceMatchKind.PROJECT) { "Unknown FaceMatch kind $it" } }
            require(kinds.isEmpty() || flag("faceMatch")) { "faceKinds goes with faceMatch" }
            // Each entry is a package name and the SHA-256 of its signing certificate, separated by a space.
            val apps = texts("faceApps").map { line ->
                val parts = line.trim().split(Regex("[\\s=]+"), limit = 2)
                val digest = parts.getOrNull(1).orEmpty().replace(":", "").lowercase()
                require(PACKAGE.matches(parts[0]) && DIGEST.matches(digest)) { "faceApps lists a package name and the SHA-256 of its signing certificate" }
                parts[0] to digest
            }.groupBy({ it.first }, { it.second }).map { (id, signers) -> ZkPassportFaceMatchApp(id, signers) }
            require(apps.size <= MAX_APPS) { "At most $MAX_APPS apps" }
            require((ZkPassportFaceMatchKind.KEY_ATTESTATION in kinds) == apps.isNotEmpty()) { "A key attested comparison needs faceApps" }
            ZkPassportAsk(disclose, minAge, nationalityIn, issuingCountryIn, purpose, flag("devMode"), flag("faceMatch"), flag("strict"), language, ForwardChoice.parse(body), kinds, apps)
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
    /** Has the proofs verified by a federation member; null when they are verified here. */
    private val forwarding: ZkProofForwarding? = null,
    /** The apps whose Play Integrity key this server (or its federation) publishes, for `platform` FaceMatch. */
    val platformApps: suspend () -> List<ZkPassportPlatformApp> = { emptyList() },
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
        /** When the holder's app connected; it then has longer, as it reads the chip and proves. */
        @Volatile var connected: Instant? = null
        /** The holder did not connect or answer in time. */
        @Volatile var expired = false
        /** The verifier's answer to forwarding the proofs, while it is awaited. */
        @Volatile var consent: CompletableDeferred<Boolean>? = null
        /** Why the last forwarding gave no answer (busy, unavailable), shown while the verifier is asked again. */
        @Volatile var forwardProblem: String? = null
        val order: Long = TwdiwVerifier.ORDER.incrementAndGet()
        val expiresAt: Instant get() = connected?.let { maxOf(created + LIFETIME, it + PROVING) } ?: (created + LIFETIME)
        val deadline: Instant get() = finished?.let { it + KEPT } ?: (expiresAt + CONSENT * 2 + KEPT)
        val open: Boolean get() = finished == null && failed == null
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
            // Only running requests count: an answered or failed one is kept a few minutes for its page to read.
            TwdiwVerifier.evictFinished(sessions, address, limits, { !it.open }, { it.creator }, { it.order })
            val open = sessions.values.filter { it.open }
            if (open.size >= limits.maxSessions || open.count { it.creator == address } >= limits.perAddress) {
                return Created.Refused("Too many open sessions")
            }
            Session(token(16), token(32), ask, Instant.fromEpochSeconds(now.epochSeconds), address).also { sessions[it.id] = it }
        }
        scope.launch {
            try {
                val opened = verifier.open(request(ask, if (ZkPassportFaceMatchKind.PLATFORM in ask.faceKinds) platformApps() else emptyList()), config().let { c -> if (forwarding == null) c else c.copy(proofChecker = { proofs -> verifyElsewhere(s, forwarding, proofs) }) }, scope)
                s.session = opened
                // Cancelled while connecting: cancel() found no session to close, so it is closed here.
                if (s.cancelled) {
                    opened.close()
                    return@launch
                }
                // A session nobody answered ends at its expiry, so the bridge and relay connections are not left open.
                // Once every proof has arrived the check always runs to its end.
                while (isActive && !s.cancelled) {
                    val state = opened.state.value
                    if (s.connected == null && connected(state)) s.connected = clock()
                    if (finished(state)) break
                    if (state != ZkPassportState.Verifying && clock() > s.expiresAt) {
                        s.expired = true
                        break
                    }
                    delay(TICK)
                }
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

    /**
     * Has the proofs of [s] verified by a federation member as its verifier chose: asked first unless it agreed before
     * the request, and asked again when no member gave an answer. Refusing leaves them unchecked.
     */
    private suspend fun verifyElsewhere(s: Session, forwarding: ZkProofForwarding, proofs: List<ZkBrowserProof>): ZkProofCheck {
        if (s.ask.forward == ForwardChoice.NEVER) return ZkProofForwarding.unchecked(ZkProofForwarding.DECLINED, s.language)
        var agreed = s.ask.forward == ForwardChoice.ALWAYS
        while (true) {
            if (!agreed && !agrees(s)) return ZkProofForwarding.unchecked(s.forwardProblem ?: ZkProofForwarding.DECLINED, s.language)
            val answer = forwarding.check(proofs, s.creator, s.language)
            if (answer !is ZkProofCheck.Unchecked) return answer
            s.forwardProblem = answer.code
            agreed = false
        }
    }

    /** Waits for the verifier's answer on the page; none in [CONSENT] counts as no. */
    private suspend fun agrees(s: Session): Boolean {
        val question = CompletableDeferred<Boolean>()
        s.consent = question
        return try {
            withTimeoutOrNull(CONSENT) { question.await() } ?: false
        } finally {
            s.consent = null
        }
    }

    /** The verifier's answer to forwarding the proofs of [s]; false when it is not being asked. */
    fun forward(s: Session, allow: Boolean): Boolean = s.consent?.complete(allow) ?: false

    private fun connected(state: ZkPassportState) = state is ZkPassportState.Scanned || state == ZkPassportState.Generating ||
        state is ZkPassportState.Receiving || state == ZkPassportState.Verifying || state is ZkPassportState.Done

    private fun finished(state: ZkPassportState) =
        state is ZkPassportState.Done || state is ZkPassportState.Failed || state == ZkPassportState.Rejected

    private fun request(ask: ZkPassportAsk, platform: List<ZkPassportPlatformApp>) = ZkPassportRequest(
        domain = domain,
        name = name,
        purpose = ask.purpose,
        disclose = ask.disclose,
        minAge = ask.minAge,
        nationalityIn = ask.nationalityIn,
        issuingCountryIn = ask.issuingCountryIn,
        devMode = ask.devMode,
        faceMatch = if (!ask.faceMatch) null else ZkPassportFaceMatchRequest(
            strict = ask.strict,
            keyAttestation = ZkPassportFaceMatchKind.KEY_ATTESTATION in ask.faceKinds,
            selfDeclared = ZkPassportFaceMatchKind.SELF in ask.faceKinds,
            apps = ask.faceApps,
            platform = ZkPassportFaceMatchKind.PLATFORM in ask.faceKinds,
            platformApps = platform,
        ),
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
    }?.takeIf { !s.expired && clock() <= s.expiresAt }

    /** Ends the request; the page stops polling and the bridge and relay connections are closed. */
    fun cancel(s: Session) {
        // The flag is written before the session is read, and the opener writes the session before reading the flag,
        // so one of the two always closes it.
        s.cancelled = true
        s.session?.close()
        s.consent?.complete(false)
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
            s.expired || (state !is ZkPassportState.Done && state !is ZkPassportState.Failed && state != ZkPassportState.Rejected &&
                state != ZkPassportState.Verifying && clock() > s.expiresAt) -> put("state", "expired")
            state == null || state == ZkPassportState.Connecting -> put("state", "connecting")
            state is ZkPassportState.Waiting -> waiting("waiting", state.url, s)
            state is ZkPassportState.Scanned -> waiting("scanned", state.url, s)
            state == ZkPassportState.Generating -> put("state", "generating")
            state is ZkPassportState.Receiving -> { put("state", "receiving"); put("received", state.received); put("total", state.total) }
            // The proofs wait for the verifier to agree that a federation member verifies them.
            state == ZkPassportState.Verifying && s.consent != null -> {
                put("state", "confirm")
                s.forwardProblem?.let { put("problem", Msg("forward_$it"), s.language) }
            }
            state == ZkPassportState.Verifying -> put("state", "verifying")
            state is ZkPassportState.Done -> { put("state", "done"); put("result", result(state.result, s.ask, s.language)) }
            state == ZkPassportState.Rejected -> put("state", "rejected")
            // A connection lost after the holder answered is not a relay that cannot be reached.
            state is ZkPassportState.Failed -> { put("state", "failed"); put("code", if (state.code == "connection" && s.connected != null) "connection_lost" else state.code) }
        }
        put("expiresAt", s.expiresAt.toEpochMilliseconds())
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.waiting(name: String, url: String, s: Session) {
        put("state", name)
        put("links", WalletLinks.json(links(url), s.language))
    }

    /** The verdict as the page shows it: what the proofs establish, with the checker's error codes. */
    fun result(r: ZkPassportResult, ask: ZkPassportAsk, language: String): JsonObject = buildJsonObject {
        val accepted = r.verified && r.errors.isEmpty() && !r.devMode && (r.csca?.allAnchored ?: true)
        put("accepted", accepted)
        put("summary", when {
            r.errors.any { it.startsWith(UNCHECKED) } -> Msg("zkp_sum_unchecked")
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
        r.checkedBy?.let { put("checkedBy", it) }
    }

    private fun token(bytes: Int): String = ByteArray(bytes).also(random::nextBytes).toBase64Url()

    companion object {
        /** A holder scans, reads the chip and proves on the phone, which takes longer than a credential presentation. */
        val LIFETIME = 10.minutes
        /** From the holder's first answer: old phones read the chip twice and prove for many minutes. */
        val PROVING = 30.minutes
        /** How long the verifier may take to agree to forwarding the proofs. */
        val CONSENT = 10.minutes
        private const val TICK = 500L
        private const val UNCHECKED = "proof_unchecked:"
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
