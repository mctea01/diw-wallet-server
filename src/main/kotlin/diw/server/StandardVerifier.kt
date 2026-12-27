package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.profile.bonds.DerivedRule
import diw.wallet.core.profile.bonds.HolderDerivedType
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.jose.jwkThumbprint
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.status.RiskLevel
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.arr
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.verifier.AssuranceLevel
import diw.wallet.core.verifier.CheckStatus
import diw.wallet.core.verifier.DcApiRequests
import diw.wallet.core.verifier.PresentationVerification
import diw.wallet.core.verifier.PresentationVerifier
import diw.wallet.core.verifier.RequestObjectBuilder
import diw.wallet.core.verifier.VerificationPolicy
import diw.wallet.core.verifier.VerifierRequestSpec
import diw.wallet.core.verifier.VerifierSession
import diw.wallet.core.verifier.declaration.DidJwsSigner
import diw.wallet.core.verifier.declaration.JwsSigner
import diw.wallet.core.verifier.declaration.x509HashClientId
import diw.wallet.core.zk.LongfellowZk
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zk.ZkProofChecker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import java.net.URI
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Signs with a Multipaz key: x5c with the certificate chain up to (not including) the self-signed root for X.509 keys,
 * so a wallet that trusts the root can build the path; the given header otherwise.
 */
class KeyJwsSigner(private val key: AsymmetricKey, override val clientId: String, header: Map<String, JsonElement>) : JwsSigner {
    override val alg: String = "ES256"
    override val keyHeader: Map<String, JsonElement> = header
    override val certificateChain: List<ByteArray> =
        (key as? AsymmetricKey.X509Certified)?.certChain?.certificates?.let { sendable(it) }?.map { it.encoded.toByteArray() }.orEmpty()

    companion object {
        /** [chain] without a self-signed root (the leaf always stays): what an x5c header carries. */
        fun sendable(chain: List<org.multipaz.crypto.X509Cert>): List<org.multipaz.crypto.X509Cert> =
            chain.filterIndexed { i, c -> i == 0 || !TrustRegistry.isRoot(c) }
    }
    override suspend fun sign(input: ByteArray): ByteArray = key.sign(input).toCoseEncoded()
}

/**
 * The web verifier as an OpenID Federation entity: its `openid_credential_verifier` [metadata], which a Trust Chain
 * vouches for. The metadata lists every key the web verifier signs requests with, so a wallet can also trust its X.509
 * and DID requests through the federation. A client named `openid_federation:<entity id>` is encrypted to the key the
 * metadata names (OpenID4VP 1.0 section 5.9.3 ignores client_metadata there), so that one key serves every session of
 * this process; the other clients keep a new key for each session.
 */
class FederatedClient private constructor(val clientId: String, val metadata: JsonObject, val encryptionKey: EcPrivateKey, private val key: EcPrivateKey, private val kid: String) {
    /** Signs as the federation entity, with its Trust [chain] in the header when there is one. */
    fun signer(chain: List<String>?): JwsSigner = KeyJwsSigner(
        AsymmetricKey.AnonymousExplicit(key, Algorithm.ES256), clientId,
        mapOf("kid" to JsonPrimitive(kid)) + (chain?.let { c -> mapOf("trust_chain" to JsonArray(c.map { JsonPrimitive(it) })) }.orEmpty()),
    )

    companion object {
        const val PREFIX = "openid_federation"

        suspend fun of(entityId: String, name: String, did: TwdiwVerifier.Identity, x509: SigningIdentity): FederatedClient {
            val signing = Federation.jwk(did.key.publicKey)
            val certified = Federation.jwk(x509.chain.first().ecPublicKey)
            val encryption = Crypto.createEcPrivateKey(EcCurve.P256)
            val base = RequestObjectBuilder.metadata(StandardAsk.FORMATS, encryption, jwkThumbprint(encryption.publicKey.toJwk()))
            val encryptionKeys = base.obj("jwks")!!.arr("keys")!!
            val metadata = JsonObject(
                mapOf("client_name" to JsonPrimitive(name), "response_types" to JsonArray(listOf(JsonPrimitive("vp_token")))) + base +
                    ("jwks" to buildJsonObject { put("keys", JsonArray(listOf(signing, certified).distinctBy { it["kid"] } + encryptionKeys)) }),
            )
            return FederatedClient("$PREFIX:$entityId", metadata, encryption, did.key, signing.str("kid")!!)
        }
    }
}

/** A wallet a page can open directly: what it is called and the link that opens it. */
data class WalletLink(val id: String, val label: Msg, val url: String, val note: Msg? = null)

/** Links that open a wallet on the device the page runs on, or the official client of a card. */
object WalletLinks {
    const val DIW_PACKAGE = "diw.wallet.app"
    const val TWDIW_PACKAGE = "tw.gov.moda.diw"

    private fun enc(v: String) = URLEncoder.encode(v, Charsets.UTF_8)

    fun query(clientId: String, requestUri: String) = "client_id=${enc(clientId)}&request_uri=${enc(requestUri)}"

    /** An Android intent link that opens [scheme] in the app [pkg] only (other systems ignore it). */
    fun intent(scheme: String, host: String, query: String, pkg: String) = "intent://$host?$query#Intent;scheme=$scheme;package=$pkg;end"

    /** Links for a standard OpenID4VP 1.0 request, in the order the page shows them, for the [formats] it asks for. */
    fun standard(clientId: String, requestUri: String, formats: Set<String>): List<WalletLink> {
        val q = query(clientId, requestUri)
        val mdoc = "mso_mdoc" in formats || StandardAsk.MDOC_ZK in formats
        val sdJwt = formats.any { it == "dc+sd-jwt" || it == "vc+sd-jwt" }
        val w3c = formats.any { it in PresentationVerifier.JWT_VC_FORMATS || it in PresentationVerifier.LDP_FORMATS }
        return buildList {
            add(WalletLink("diw", Msg("link_diw"), intent("openid4vp", "", q, DIW_PACKAGE), Msg("link_diw_note")))
            add(WalletLink("openid4vp", Msg("link_standard"), "openid4vp://?$q"))
            if ((mdoc || sdJwt) && !w3c) {
                add(WalletLink("haip", Msg("link_haip"), "haip-vp://?$q", Msg("link_haip_note")))
                add(WalletLink("eudi", Msg("link_eudi"), "eudi-openid4vp://?$q", Msg("link_eudi_note")))
            }
            if (mdoc && !sdJwt && !w3c) add(WalletLink("mdoc", Msg("link_mdoc"), "mdoc-openid4vp://?$q", Msg("link_mdoc_note")))
        }
    }

    /** Links for a request in the government wallet's dialect (TWDIW cards, Bonds' self-issued card). */
    fun twdiw(clientId: String, requestUri: String, moica: Boolean): List<WalletLink> {
        val q = query(clientId, requestUri)
        return buildList {
            add(WalletLink("diw", Msg("link_diw"), intent(if (moica) "openid4vp" else "modadigitalwallet", "authorize", q, DIW_PACKAGE), Msg("link_diw_android_note")))
            if (moica) {
                add(WalletLink("bonds", Msg("link_bonds"), "openid4vp://authorize?$q", Msg("link_bonds_note")))
            } else {
                add(WalletLink("twdiw", Msg("link_twdiw"), "modadigitalwallet://authorize?$q", Msg("link_twdiw_note")))
                add(WalletLink("twdiw-android", Msg("link_twdiw_android"), intent("modadigitalwallet", "authorize", q, TWDIW_PACKAGE), Msg("link_twdiw_android_note")))
                add(WalletLink("openid4vp", Msg("link_other"), "openid4vp://authorize?$q"))
            }
        }
    }

    fun json(links: List<WalletLink>, language: String): JsonArray = buildJsonArray {
        links.forEach { l -> addJsonObject { put("id", l.id); put("label", l.label, language); put("url", l.url); l.note?.let { put("note", it, language) } } }
    }
}

/**
 * One choice on the verifier page: a DCQL query, or the government wallet's dialect ([kind] twdiw or moica). Its texts
 * are the messages group_[group], preset_[text] and preset_[text]_detail.
 */
data class VerifierPreset(
    val id: String,
    val group: String,
    val text: String,
    val kind: String,
    val dcql: JsonObject? = null,
    /** The page asks for the W3C type and writes it into meta.type_values. */
    val typeInput: Boolean = false,
    /** A Bonds holder-derived question the page asks the parameters of (sent as bonds_rule). */
    val bonds: BondsQuestion? = null,
    /** The page asks for more claims and adds them to every claim set. */
    val claimsInput: Boolean = false,
    /** Only the holder-derived level can accept the answer, so the page ticks it. */
    val holderDerived: Boolean = false,
    /** The wallet core's catalog type (VerifierCatalog) whose claims the page offers as choices. */
    val catalog: String? = null,
)

/**
 * A Bonds holder-derived question: the rule the wallet answers from a MyData document it keeps, the parameters the
 * page asks for, and the claims of [type] to request; a claim with [BondsClaim.needs] is asked only with that parameter.
 */
data class BondsQuestion(val type: HolderDerivedType, val rule: String, val params: List<BondsParam>, val claims: List<BondsClaim>)

/** A parameter of a question; its label and example are the messages param_[text] and param_[text]_example. */
data class BondsParam(val name: String, val text: String, val required: Boolean = true)

data class BondsClaim(val claim: String, val needs: String? = null)

/** The credentials this wallet holds, as the page offers them (docs/DESIGN.md 3.6). */
object VerifierPresets {
    private const val MDL = "org.iso.18013.5.1.mDL"
    private const val MDL_NS = "org.iso.18013.5.1"
    private const val PID = "eu.europa.ec.eudi.pid.1"
    private const val PHOTO_ID = "org.iso.23220.photoid.1"
    private const val PHOTO_NS = "org.iso.23220.1"
    private const val PHOTO_DG = "org.iso.23220.datagroups.1"
    const val DOCUMENT_DERIVED_VCT = DerivedCredentials.VCT
    const val TRAVEL_DERIVED_VCT = TravelDocumentFields.VCT

    private fun bonds(type: HolderDerivedType, rule: String, params: List<BondsParam>, claims: List<BondsClaim>) =
        BondsQuestion(type, rule, params, claims)

    private fun mdoc(docType: String, elements: Map<String, List<String>>) = dcql(buildJsonObject {
        put("id", "q0"); put("format", "mso_mdoc")
        putJsonObject("meta") { put("doctype_value", docType) }
        putJsonArray("claims") {
            elements.forEach { (ns, list) -> list.forEach { e -> addJsonObject { putJsonArray("path") { add(ns); add(e) } } } }
        }
    })

    private fun sdJwt(vct: String, claims: List<String>) = dcql(buildJsonObject {
        put("id", "q0"); put("format", "dc+sd-jwt")
        putJsonObject("meta") { putJsonArray("vct_values") { add(vct) } }
        putJsonArray("claims") { claims.forEach { addJsonObject { putJsonArray("path") { add(it) } } } }
    })

    /**
     * A derived credential's claims with [sets] as claim_sets, the first set the credential has answering: derived
     * credentials differ in which claims they hold, and a query without claims would disclose none.
     */
    private fun derived(vct: String, sets: List<List<String>>) = dcql(buildJsonObject {
        put("id", "q0"); put("format", "dc+sd-jwt")
        putJsonObject("meta") { putJsonArray("vct_values") { add(vct) } }
        putJsonArray("claims") { sets.flatten().distinct().forEach { c -> addJsonObject { put("id", c); putJsonArray("path") { add(c) } } } }
        putJsonArray("claim_sets") { sets.forEach { set -> add(buildJsonArray { set.forEach { add(it) } }) } }
    })

    /**
     * The passport-derived credential with the chip files, so passive authentication is redone here: every zone
     * claim, the photo and DG2 when the credential has them (the first claim set), else the claims every travel
     * document has (permit cards state no nationality, some chips hold no photo).
     */
    private fun travel() = with(TravelDocumentFields) {
        derived(TRAVEL_DERIVED_VCT, listOf(
            listOf(DOCUMENT_CODE, ISSUING_STATE, SURNAME, GIVEN_NAMES, DOCUMENT_NUMBER, NATIONALITY, BIRTH_DATE, SEX, EXPIRY_DATE, PICTURE, CLAIM_DG1, CLAIM_DG2, CLAIM_SOD),
            listOf(DOCUMENT_CODE, ISSUING_STATE, DOCUMENT_NUMBER, BIRTH_DATE, EXPIRY_DATE, CLAIM_DG1, CLAIM_SOD),
        ))
    }

    /** The document a credential was derived from: its title, and who signed it and when when it was signed. */
    private fun document() = with(DerivedCredentials) {
        derived(DOCUMENT_DERIVED_VCT, listOf(
            listOf(CLAIM_TITLE, CLAIM_SIGNER, CLAIM_SIGNED_AT),
            listOf(CLAIM_TITLE),
            listOf(CLAIM_FILE_NAME),
        ))
    }

    /** Who the holder is: the name (in the holder's script or as in a travel document), birth date and national ID number, as many as the bundle has. */
    private fun identity() = with(IdentityBundle) {
        // Names are kept by script: a holder whose documents use only Latin letters has no native name, and the
        // reverse; ask for both and fall back to either.
        derived(IdentityBundle.VCT, listOf(
            listOf(NAME_NATIVE, NAME_LATIN, BIRTH_DATE, NATIONAL_ID_NUMBER),
            listOf(NAME_NATIVE, BIRTH_DATE, NATIONAL_ID_NUMBER), listOf(NAME_LATIN, BIRTH_DATE, NATIONAL_ID_NUMBER),
            listOf(NAME_NATIVE, NAME_LATIN, BIRTH_DATE), listOf(NAME_NATIVE, BIRTH_DATE), listOf(NAME_LATIN, BIRTH_DATE),
            listOf(NAME_NATIVE), listOf(NAME_LATIN),
        ))
    }

    private fun w3c(format: String) = dcql(buildJsonObject {
        put("id", "q0"); put("format", format)
        putJsonObject("meta") { putJsonArray("type_values") { add(buildJsonArray { add("VerifiableCredential") }) } }
    })

    private fun dcql(query: JsonObject) = buildJsonObject { putJsonArray("credentials") { add(query) } }

    val all: List<VerifierPreset> = listOf(
        VerifierPreset("eudi-pid-sdjwt", "eudi", "pid_sdjwt", "dcql",
            sdJwt("urn:eudi:pid:1", listOf("family_name", "given_name", "birthdate", "nationalities")), catalog = "eudi-pid-sdjwt"),
        VerifierPreset("eudi-pid-mdoc", "eudi", "pid_mdoc", "dcql",
            mdoc(PID, mapOf(PID to listOf("family_name", "given_name", "birth_date", "nationality", "issuing_country", "expiry_date"))), catalog = "eudi-pid-mdoc"),
        VerifierPreset("eudi-pid-age", "eudi", "pid_age", "dcql", mdoc(PID, mapOf(PID to listOf("age_over_18"))), catalog = "eudi-pid-mdoc"),
        VerifierPreset("mdl-identity", "mdl", "mdl_identity", "dcql",
            mdoc(MDL, mapOf(MDL_NS to listOf("family_name", "given_name", "birth_date", "portrait", "document_number", "issuing_country", "issuing_authority", "issue_date", "expiry_date"))), catalog = "mdl"),
        VerifierPreset("mdl-driving", "mdl", "mdl_driving", "dcql",
            mdoc(MDL, mapOf(MDL_NS to listOf("family_name", "given_name", "portrait", "driving_privileges", "expiry_date"))), catalog = "mdl"),
        VerifierPreset("mdl-age18", "mdl", "age18", "dcql", mdoc(MDL, mapOf(MDL_NS to listOf("age_over_18", "portrait"))), catalog = "mdl"),
        VerifierPreset("photo-id", "passport", "photo_id", "dcql",
            mdoc(PHOTO_ID, mapOf(PHOTO_NS to listOf("family_name", "given_name", "birth_date", "portrait", "nationality", "issuing_country", "document_number", "expiry_date"),
                PHOTO_DG to listOf("dg1", "dg2", "sod"))), catalog = "photo-id"),
        VerifierPreset("travel-derived", "passport", "travel", "dcql", travel(), catalog = "travel-derived"),
        VerifierPreset("document-derived", "document", "document", "dcql", document(), claimsInput = true, catalog = "document-derived"),
        VerifierPreset("identity-bundle", "identity", "identity", "dcql",
            identity(), claimsInput = true, holderDerived = true, catalog = "identity-bundle"),
        VerifierPreset("bonds-household", "bonds", "household", "dcql",
            sdJwt(HolderDerivedTypes.household.vct, listOf("registered_in_city")),
            bonds = bonds(HolderDerivedTypes.household, DerivedRule.HOUSEHOLD,
                listOf(BondsParam("city", "city"), BondsParam("min_months", "months", required = false)),
                listOf(BondsClaim("registered_in_city"), BondsClaim("registered_at_least_months", needs = "min_months")))),
        VerifierPreset("bonds-income", "bonds", "income", "dcql",
            sdJwt(HolderDerivedTypes.income.vct, listOf("tax_year", "income_within_ceiling")),
            bonds = bonds(HolderDerivedTypes.income, DerivedRule.INCOME,
                listOf(BondsParam("tax_year", "tax_year"), BondsParam("ceiling_twd", "ceiling")),
                listOf(BondsClaim("tax_year"), BondsClaim("income_within_ceiling")))),
        VerifierPreset("bonds-insurance", "bonds", "insurance", "dcql",
            sdJwt(HolderDerivedTypes.laborInsurance.vct, listOf("on_date", "insured_on_date")),
            bonds = bonds(HolderDerivedTypes.laborInsurance, DerivedRule.INSURANCE,
                listOf(BondsParam("on_date", "date")),
                listOf(BondsClaim("on_date"), BondsClaim("insured_on_date")))),
        VerifierPreset("w3c-jwt", "w3c", "w3c_jwt", "dcql", w3c("jwt_vc_json"), typeInput = true),
        VerifierPreset("w3c-ldp", "w3c", "w3c_ldp", "dcql", w3c("ldp_vc"), typeInput = true),
        VerifierPreset("twdiw", "twdiw", "twdiw", "twdiw"),
        VerifierPreset("moica", "twdiw", "moica", "moica", catalog = "bonds-national-id"),
        VerifierPreset("custom", "custom", "custom", "dcql", sdJwt("urn:eudi:pid:1", listOf("given_name"))),
    )

    private fun JsonObjectBuilder.texts(language: String, group: String, text: String) {
        put("group", VerifierText.text(language, "group_$group"))
        put("title", VerifierText.text(language, "preset_$text"))
        put("detail", VerifierText.text(language, "preset_${text}_detail"))
    }

    /** The zkPassport choice, offered when the server verifies zkPassport answers (verifier_zk). */
    fun zkPassport(language: String = VerifierText.DEFAULT): JsonObject = buildJsonObject {
        put("id", "zkpassport"); texts(language, "passport", "zkpassport"); put("kind", "zkpassport")
    }

    /** The driving licence's "over 18" as a Longfellow proof, offered when this server can verify one ([query]). */
    fun mdocZkAge(query: JsonObject) = VerifierPreset("mdl-age18-zk", "mdl", "age18_zk", "dcql", query)

    /** Bonds' zero-knowledge age proof; [forwarded] when a federation member takes the proof and verifies it. */
    fun age(language: String, forwarded: Boolean): JsonObject = buildJsonObject {
        put("id", "zk-age"); texts(language, "bonds", "zk_age"); put("kind", "age"); put("forwarded", forwarded)
    }

    fun json(language: String = VerifierText.DEFAULT, more: List<VerifierPreset> = emptyList()): JsonArray = buildJsonArray {
        all.flatMap { p -> if (p.id == "mdl-age18") listOf(p) + more else listOf(p) }.forEach { p ->
            addJsonObject {
                put("id", p.id); texts(language, p.group, p.text); put("kind", p.kind)
                p.dcql?.let { put("dcql", it) }
                if (p.typeInput) put("typeInput", true)
                if (p.claimsInput) put("claimsInput", true)
                if (p.holderDerived || p.bonds != null) put("holderDerived", true)
                p.catalog?.let { put("catalog", it) }
                p.bonds?.let { b ->
                    putJsonObject("bonds") {
                        put("rule", b.rule)
                        putJsonArray("params") { b.params.forEach { addJsonObject {
                            put("name", it.name); put("required", it.required)
                            put("label", VerifierText.text(language, "param_${it.text}")); put("placeholder", VerifierText.text(language, "param_${it.text}_example"))
                        } } }
                        putJsonArray("claims") { b.claims.forEach { addJsonObject { put("claim", it.claim); it.needs?.let { n -> put("needs", n) } } } }
                    }
                }
            }
        }
    }
}

/** What a page asks the standard verifier for. */
data class StandardAsk(
    val dcql: JsonObject,
    val title: String,
    val purpose: String,
    val policy: VerificationPolicy,
    val risk: RiskLevel,
    /** x509_san_dns, x509_hash, decentralized_identifier or (in a federation) openid_federation. */
    val clientIdPrefix: String,
    /** direct_post.jwt (encrypted) or direct_post. */
    val responseMode: String,
    /** The question of a Bonds holder-derived request, sent as bonds_rule beside the DCQL query. */
    val bondsRule: DerivedRule? = null,
    /** The language the page showed when it asked. */
    val language: String = VerifierText.DEFAULT,
    /** Whether proofs this server cannot verify may go to a federation member. */
    val forward: ForwardChoice = ForwardChoice.ASK,
) {
    val formats: Set<String> get() = (dcql["credentials"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.str("format") }.toSet()

    companion object {
        const val MDOC_ZK = "mso_mdoc_zk"
        val FORMATS = setOf("mso_mdoc", MDOC_ZK, "dc+sd-jwt", "vc+sd-jwt") + PresentationVerifier.JWT_VC_FORMATS + PresentationVerifier.LDP_FORMATS
        val PREFIXES = listOf("x509_san_dns", "x509_hash", "decentralized_identifier", FederatedClient.PREFIX)
        private val ID = Regex("^[A-Za-z0-9_-]{1,40}$")
        const val MAX_QUERIES = 8

        /** The ask in a session request, or a message saying what is wrong. */
        fun parse(body: JsonObject, language: String = VerifierText.DEFAULT, prefixes: List<String> = PREFIXES): Result<StandardAsk> = runCatching {
            val dcql = body["dcql"] as? JsonObject ?: throw IllegalArgumentException("dcql is a DCQL query object")
            val credentials = (dcql["credentials"] as? JsonArray)?.map { it as? JsonObject ?: throw IllegalArgumentException("Each credential query is an object") }
                ?: throw IllegalArgumentException("dcql.credentials is required")
            require(credentials.size in 1..MAX_QUERIES) { "Ask for 1 to $MAX_QUERIES credentials" }
            require(credentials.mapNotNull { it.str("id") }.distinct().size == credentials.size) { "Every credential query needs a distinct id" }
            credentials.forEach { q ->
                require(ID.matches(q.str("id").orEmpty())) { "Query ids are letters, digits, _ and -" }
                require(q.str("format") in FORMATS) { "Unsupported format ${q.str("format")}" }
                if (q.str("format") == "mso_mdoc" || q.str("format") == MDOC_ZK) require(q["meta"].let { it is JsonObject && it.str("doctype_value") != null }) { "An mdoc query needs meta.doctype_value" }
                if (q.str("format") == "dc+sd-jwt" || q.str("format") == "vc+sd-jwt") {
                    require((q["meta"] as? JsonObject)?.get("vct_values").let { v -> v is JsonArray && v.isNotEmpty() && v.all { it is JsonPrimitive && it.isString } }) {
                        "An SD-JWT VC query needs meta.vct_values"
                    }
                }
            }
            val bondsRule = bondsRule(body, credentials)
            // Omitted means the default policy; an explicit list must name at least one level, or nothing could pass.
            val accepted = (body["accept"] as? JsonArray)?.mapNotNull { e -> AssuranceLevel.entries.firstOrNull { it.name == (e as? JsonPrimitive)?.content } }?.toSet()
                ?.also { require(it.isNotEmpty()) { "Accept at least one assurance level" } } ?: VerificationPolicy.DEFAULT
            val risk = RiskLevel.entries.firstOrNull { it.name == body.str("risk") } ?: RiskLevel.MEDIUM
            val prefix = body.str("clientIdPrefix")?.takeIf { it in prefixes } ?: prefixes.first()
            val mode = if (body.str("responseMode") == "direct_post") "direct_post" else "direct_post.jwt"
            val clean = { s: String?, max: Int -> s?.filter { !it.isISOControl() }?.trim()?.take(max)?.takeIf { it.isNotEmpty() } }
            StandardAsk(dcql, clean(body.str("title"), 60) ?: VerifierText.text(language, "title_default"),
                clean(body.str("purpose"), 100) ?: VerifierText.text(language, "purpose_default"),
                VerificationPolicy(accepted, body["requireZk"].let { it is JsonPrimitive && it.content == "true" }), risk, prefix, mode, bondsRule, language, ForwardChoice.parse(body))
        }

        /**
         * The bonds_rule of a request for a Bonds holder-derived credential: it must be a question this wallet answers,
         * with exactly its parameters, asked beside a single dc+sd-jwt query of a type that answers it. A Bonds type
         * without a question, or a question beside anything else, is refused.
         */
        private fun bondsRule(body: JsonObject, credentials: List<JsonObject>): DerivedRule? {
            val types = credentials.map { q -> ((q["meta"] as? JsonObject)?.get("vct_values") as? JsonArray).orEmpty().mapNotNull { HolderDerivedTypes.byVct((it as? JsonPrimitive)?.content) } }
            val raw = body["bondsRule"]
            if (raw == null || raw is kotlinx.serialization.json.JsonNull) {
                require(types.all { it.isEmpty() }) { "A Bonds holder-derived credential is requested with its question (bondsRule)" }
                return null
            }
            val rule = DerivedRule.parse(raw) ?: throw IllegalArgumentException("bondsRule is {\"id\", \"params\"} with string parameters")
            rule.problem()?.let { throw IllegalArgumentException(it) }
            require(credentials.size == 1 && credentials.single().str("format") == "dc+sd-jwt") { "A Bonds question goes with exactly one dc+sd-jwt query" }
            val type = types.single().singleOrNull() ?: throw IllegalArgumentException("A Bonds question needs the vct of a Bonds MyData type")
            require(rule.id in type.rules) { "${type.title} does not answer ${rule.id}" }
            val asked = (credentials.single()["claims"] as? JsonArray).orEmpty().mapNotNull { c ->
                ((c as? JsonObject)?.get("path") as? JsonArray)?.singleOrNull()?.let { (it as? JsonPrimitive)?.content }
            }
            require(asked.isNotEmpty() && asked.all { it in type.claims }) { "Ask for claims of ${type.title}: ${type.claims.joinToString()}" }
            return rule
        }
    }
}

/**
 * The standard web verifier (docs/DESIGN.md 3.6): OpenID4VP 1.0 with DCQL for every format the wallet holds (mdoc,
 * SD-JWT VC, W3C VC as JWT and Data Integrity), by a request_uri link or QR code, and the W3C Digital Credentials API
 * (OpenID4VP signed and unsigned, ISO/IEC 18013-7 Annex C). Requests are signed with the server's verifier
 * certificate ([x509], x509_san_dns or x509_hash) or the verifier DID ([did]), also as [federated]; responses are checked by core's
 * [PresentationVerifier] and judged with the page's [VerificationPolicy]. Sessions and results live in memory only.
 */
class StandardVerifier(
    private val publicUrl: String,
    private val limits: VerifierLimits,
    val x509: SigningIdentity,
    private val did: TwdiwVerifier.Identity,
    private val verifier: PresentationVerifier,
    /** Longfellow, when this server can verify `mso_mdoc_zk` proofs. */
    private val longfellow: LongfellowZk? = null,
    /** Has zero-knowledge proofs verified by a federation member; null when this server verifies them or cannot send them. */
    private val forwarding: ZkProofForwarding? = null,
    /** The openid_federation client; null outside a federation. */
    val federated: FederatedClient? = null,
    /** This server's Trust Chain for the requests [federated] signs; null when they go without. */
    private val trustChain: suspend () -> List<String>? = { null },
) {
    /** The client identifiers this server can present a request as, the default first. */
    val prefixes: List<String> = StandardAsk.PREFIXES.filter { it != FederatedClient.PREFIX || federated != null }

    /** The presets that need what only some servers have. */
    val morePresets: List<VerifierPreset> by lazy { longfellow?.let { listOf(VerifierPresets.mdocZkAge(it.ageOver18Query())) }.orEmpty() }

    class Session(
        val id: String,
        val token: String,
        val ask: StandardAsk,
        val created: Instant,
        val creator: String,
        val dcApi: Boolean,
        val verifierSession: VerifierSession,
        val requestObject: String?,
        val dcApiRequests: JsonArray?,
        val links: List<WalletLink>,
    ) {
        @Volatile var result: JsonObject? = null
        /** The language the page shows now (its polls say): the answer's checks are worded in it. */
        @Volatile var language: String = ask.language
        /** Creation order, finer than [created] (whole seconds), for dropping the oldest kept results. */
        val order: Long = TwdiwVerifier.ORDER.incrementAndGet()
        /** Whether a wallet fetched the request object: the holder scanned the code or opened the link. */
        @Volatile var fetched: Boolean = false
        /** The zero-knowledge proofs the answer's checks verified, for the page's browser check. */
        @Volatile var proofs: List<ZkBrowserProof> = emptyList()
        /** Checks the answer again with its proofs sent to a federation member; set while some are unchecked. */
        @Volatile var recheck: (suspend () -> Checked)? = null
        val expiresAt: Instant get() = created + TwdiwVerifier.LIFETIME
        val deadline: Instant get() = expiresAt + TwdiwVerifier.RESULT_KEPT

        /** Still waiting for the holder; an answered or expired session is only kept for its page to read. */
        fun open(now: Instant): Boolean = result == null && now <= expiresAt
    }

    /** A checked answer and what became of the proofs this server could not verify itself ([Forwarded]). */
    class Checked(val verification: PresentationVerification, val forwarded: Forwarded, val protocol: String?)

    /** The proofs of one check that needed another server: how many, who verified them, or why nobody did. */
    class Forwarded {
        @Volatile var proofs = 0
        @Volatile var by: String? = null
        @Volatile var unchecked: String? = null
    }

    sealed interface Created {
        data class Ok(val session: Session) : Created
        data class Refused(val message: String) : Created
    }

    private val sessions = ConcurrentHashMap<String, Session>()
    /** Sessions being built, by creator address; guarded by the sessions lock. */
    private val pending = HashMap<String, Int>()
    private val random = SecureRandom()
    private val host: String = URI(publicUrl).host

    /** The page's origin, which a Digital Credentials API response is bound to. */
    val origin: String = URI(publicUrl).let { u -> "${u.scheme}://${u.host}" + (if (u.port == -1) "" else ":${u.port}") }

    val x509HashClientId: String get() = x509HashClientId(x509.chain.first().encoded.toByteArray())

    suspend fun signer(prefix: String): JwsSigner = when (prefix) {
        "decentralized_identifier" -> DidJwsSigner(AsymmetricKey.AnonymousExplicit(did.key, Algorithm.ES256), did.did, DidKeys.verificationMethod(did.did))
        "x509_hash" -> KeyJwsSigner(x509.key, x509HashClientId, x5c())
        FederatedClient.PREFIX -> requireNotNull(federated) { "openid_federation needs the federation feature" }.signer(trustChain())
        else -> KeyJwsSigner(x509.key, "x509_san_dns:$host", x5c())
    }

    private fun x5c(): Map<String, JsonElement> = mapOf("x5c" to buildJsonArray { KeyJwsSigner.sendable(x509.chain).forEach { add(it.encoded.toByteArray().toBase64()) } })

    /** Creates a link session (signed request by reference) or, with [dcApi], a Digital Credentials API session. */
    suspend fun create(ask: StandardAsk, address: String, dcApi: Boolean): Created {
        val now = Clock.System.now()
        // Capacity is reserved under the same lock as the check, so concurrent requests cannot pass the limits together.
        synchronized(sessions) {
            sessions.values.removeIf { now > it.deadline }
            // Only sessions still waiting for a holder count: an answered, failed or expired one ends there, and its
            // result is kept a few minutes for the page without holding a place. Kept results have their own bound.
            TwdiwVerifier.evictFinished(sessions, address, limits, { !it.open(now) }, { it.creator }, { it.order })
            val open = sessions.values.filter { it.open(now) }
            if (open.size + pending.values.sum() >= limits.maxSessions ||
                open.count { it.creator == address } + (pending[address] ?: 0) >= limits.perAddress
            ) {
                return Created.Refused("Too many open sessions")
            }
            pending.merge(address, 1, Int::plus)
        }
        try {
            return Created.Ok(build(ask, address, dcApi, now))
        } finally {
            synchronized(sessions) { pending.computeIfPresent(address) { _, n -> (n - 1).takeIf { it > 0 } } }
        }
    }

    private suspend fun build(ask: StandardAsk, address: String, dcApi: Boolean, now: Instant): Session {
        require(longfellow != null || StandardAsk.MDOC_ZK !in ask.formats) { "this server cannot verify zero-knowledge mdoc proofs" }
        val id = token(16)
        val signer = signer(ask.clientIdPrefix)
        val federationKey = federated?.encryptionKey?.takeIf { ask.clientIdPrefix == FederatedClient.PREFIX }
        val session = if (dcApi) {
            // The Digital Credentials API requests carry no bonds_rule: a Bonds question goes by link or QR code.
            require(ask.bondsRule == null) { "a Bonds question goes by QR code or link, not through the Digital Credentials API" }
            val request = DcApiRequests.build(DcApiRequests.PROTOCOLS, ask.dcql, origin, signer, x509.key, federationKey)
            Session(id, token(32), ask, Instant.fromEpochSeconds(now.epochSeconds), address, true, request.session, null, request.requests, emptyList())
        } else {
            val responseUri = "$publicUrl/api/vp/response/$id"
            val encKey = if (ask.responseMode == "direct_post.jwt") federationKey ?: Crypto.createEcPrivateKey(EcCurve.P256) else null
            val nonce = token(32)
            val state = token(16)
            val spec = VerifierRequestSpec(
                clientId = signer.clientId,
                responseMode = ask.responseMode,
                nonce = nonce,
                dcqlQuery = ask.dcql,
                responseUri = responseUri,
                state = state,
                encryptionKey = encKey,
                extra = buildMap {
                    put("iat", JsonPrimitive(now.epochSeconds))
                    put("exp", JsonPrimitive((now + TwdiwVerifier.LIFETIME).epochSeconds))
                    ask.bondsRule?.let { put(BONDS_RULE, it.toJson()) }
                },
            )
            val jws = RequestObjectBuilder.sign(spec, signer)
            val requestUri = "$publicUrl/api/vp/request/$id"
            Session(id, token(32), ask, Instant.fromEpochSeconds(now.epochSeconds), address, false,
                VerifierSession(nonce, signer.clientId, ask.responseMode, ask.dcql, responseUri, state, encKey, bondsRule = ask.bondsRule?.toJson()), jws, null,
                WalletLinks.standard(signer.clientId, requestUri, ask.formats))
        }
        synchronized(sessions) { sessions[id] = session }
        return session
    }

    fun session(id: String, token: String?): Session? = sessions[id]?.takeIf {
        token != null && MessageDigest.isEqual(it.token.encodeToByteArray(), token.encodeToByteArray()) && Clock.System.now() <= it.deadline
    }

    /** The signed request object of an open link session, or null when it is unknown, expired or answered. */
    fun requestObject(id: String): String? =
        sessions[id]?.takeIf { !it.dcApi && it.open(Clock.System.now()) }?.also { it.fetched = true }?.requestObject

    /**
     * Ends [s] for its page (cancelled, replaced by a new attempt, or the page closed): the holder's wallet can no
     * longer fetch or answer it, and it stops counting against the limits at once.
     */
    fun cancel(s: Session) {
        sessions.remove(s.id, s)
    }

    /** The page's view of [s]: waiting, scanned (a wallet fetched the request), done with its result, or expired. */
    fun state(s: Session): JsonObject = buildJsonObject {
        val result = s.result
        put("state", when {
            result != null -> "done"
            Clock.System.now() > s.expiresAt -> "expired"
            s.fetched -> "scanned"
            else -> "waiting"
        })
        result?.let { put("result", it) }
    }

    /** The holder's direct_post. Returns the error to answer with, or null when the response was taken. */
    suspend fun respond(id: String, form: Map<String, String>): String? {
        val s = sessions[id]?.takeIf { !it.dcApi && Clock.System.now() <= it.expiresAt } ?: return "Unknown or expired request"
        val language = s.language
        return VerifierText.withLanguage(language) { answer(s, form, language) }
    }

    private suspend fun answer(s: Session, form: Map<String, String>, language: String): String? {
        val (check, checked) = check(s) { verifier.verifyDirectPost(form, s.verifierSession) }
        val verification = checked.verification
        val walletError = form["error"] != null
        // A wallet's error response ends the session only when it carries the request's state.
        if (walletError && verification.sessionChecks.any { it.name == "state" && it.status == CheckStatus.FAIL }) return "state mismatch"
        val refused = store(s, checked, check, language)
        // A wallet's error response (it will not answer) is taken: it is the session's answer.
        return refused.takeUnless { walletError }
    }

    /** A Digital Credentials API response (`{"protocol", "data"}`) the page received; returns the result or an error. */
    suspend fun respondDcApi(s: Session, response: JsonObject): Result<JsonObject> {
        if (!s.dcApi || Clock.System.now() > s.expiresAt) return Result.failure(IllegalStateException("Unknown or expired request"))
        if (!DcApiRequests.known(response)) return Result.failure(IllegalArgumentException("Unsupported protocol"))
        val language = s.language
        return VerifierText.withLanguage(language) {
            val (check, checked) = check(s, response.str("protocol")) { verifier.verifyDcApiResponse(response, s.verifierSession, origin) }
            store(s, checked, check, language)?.let { Result.failure(IllegalStateException(it)) } ?: Result.success(s.result!!)
        }
    }

    /**
     * A response the checks could not finish on: the exception's type and where it happened go to the log for the
     * operator (never its message, which may quote disclosed values), and the holder reads which kind of failure it was.
     */
    private fun unverifiable(e: Throwable): PresentationVerification {
        val at = e.stackTrace.firstOrNull { it.className.startsWith("diw.") }?.let { " at ${it.className.substringAfterLast('.')}.${it.methodName}:${it.lineNumber}" }.orEmpty()
        log.warn("Standard verifier: response check failed with ${e::class.qualifiedName}$at")
        return PresentationVerification(emptyList(), "invalid_response", "response could not be verified (${e::class.simpleName})")
    }

    /**
     * Runs [verify], sending proofs this server cannot verify on only when the page allowed it before the request;
     * returns the check to run again once its verifier agrees, with this first outcome.
     */
    private suspend fun check(s: Session, protocol: String? = null, verify: suspend () -> PresentationVerification): Pair<suspend () -> Checked, Checked> {
        suspend fun run(agreed: Boolean): Checked {
            val forwarded = Forwarded()
            val checker = ZkProofChecker { proofs ->
                forwarded.proofs += proofs.size
                val answer = if (agreed && forwarding != null) forwarding.check(proofs, s.creator, s.language)
                    else ZkProofForwarding.unchecked(ZkProofForwarding.DECLINED, s.language)
                when (answer) {
                    is ZkProofCheck.Verified -> forwarded.by = answer.by
                    is ZkProofCheck.Rejected -> forwarded.by = answer.by
                    is ZkProofCheck.Unchecked -> forwarded.unchecked = answer.code
                }
                answer
            }
            val v = try {
                if (forwarding == null) verify() else withContext(RunningProofCheck(checker)) { verify() }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                unverifiable(e)
            }
            return Checked(v, forwarded, protocol)
        }
        val again: suspend () -> Checked = { run(true) }
        return again to run(s.ask.forward == ForwardChoice.ALWAYS)
    }

    /**
     * Checks the answer of [s] again with its unchecked proofs verified by a federation member, as its verifier agreed
     * to; returns the result now in place. Asked twice at once, the second reads the current result.
     */
    suspend fun forward(s: Session): JsonObject? {
        val check = synchronized(s) { s.recheck.also { s.recheck = null } } ?: return s.result
        val language = s.language
        return VerifierText.withLanguage(language) {
            try {
                val checked = check()
                val result = resultJson(checked, s.ask, language)
                synchronized(s) {
                    s.recheck = check.takeIf { checked.forwarded.unchecked != null }
                    s.proofs = checked.verification.credentials.flatMap { it.browserProofs }
                    s.result = result
                }
                result
            } catch (e: CancellationException) {
                // The page left while it waited; it may ask again.
                s.recheck = check
                throw e
            }
        }
    }

    private fun store(s: Session, checked: Checked, again: suspend () -> Checked, language: String): String? {
        val v = checked.verification
        val result = resultJson(checked, s.ask, language)
        synchronized(s) {
            if (s.result != null) return "This request was already answered"
            s.proofs = v.credentials.flatMap { it.browserProofs }
            if (checked.forwarded.unchecked != null && s.ask.forward != ForwardChoice.NEVER) s.recheck = again
            s.result = result
        }
        // A response that verified, even with a negative verdict, is taken; only a broken one is refused.
        return if (v.error != null) (v.errorDescription ?: v.error) else null
    }

    /**
     * The verdict as the page shows it; disclosed values stay in memory only and are never logged. Core's wording of the
     * checks is in the language of the running [VerifierText.withLanguage], which [language] names for the page.
     */
    private fun resultJson(checked: Checked, ask: StandardAsk, language: String): JsonObject = buildJsonObject {
        val v = checked.verification
        val forwarded = checked.forwarded
        val creds = v.credentials.map { c -> Triple(c, VerificationPolicy.assurance(c), ask.policy.evaluate(c, statusJudgedApart = true)) }
        val accepted = v.passedAt(ask.risk) && creds.all { it.third.status == CheckStatus.PASS }
        put("accepted", accepted)
        val error = v.error
        put("summary", when {
            error in WALLET_ERRORS -> Msg("wallet_$error").let { m -> v.errorDescription?.let { Msg("with_detail", m, it) } ?: m }
            error != null -> Msg("sum_unverifiable", v.errorDescription ?: error)
            v.credentials.isEmpty() -> Msg("sum_none")
            accepted -> Msg("sum_passed")
            v.credentials.any { !it.passedExceptStatus } -> Msg("sum_failed_checks")
            else -> Msg("sum_failed_policy")
        }, language)
        put("language", language)
        checked.protocol?.let { put("protocol", it) }
        if (forwarded.proofs > 0) putJsonObject("forward") {
            put("proofs", forwarded.proofs)
            forwarded.by?.let { put("by", it) }
            forwarded.unchecked?.let { code ->
                put("unchecked", code)
                put("reason", Msg("forward_$code"), language)
                // The page asks its user, unless they said no before the request.
                put("ask", ask.forward != ForwardChoice.NEVER)
            }
        }
        v.error?.let { put("error", it) }
        put("risk", ask.risk.name)
        put("testEnvironment", v.testEnvironmentOnly)
        put("browserProofs", v.credentials.sumOf { it.browserProofs.size })
        putJsonArray("sessionChecks") { v.sessionChecks.forEach { addJsonObject { put("name", it.name); put("status", it.status.name); put("detail", it.detail) } } }
        putJsonArray("credentials") {
            creds.forEach { (c, level, rule) ->
                addJsonObject {
                    put("id", c.queryId); put("format", c.format); put("type", c.typeName)
                    put("passed", c.passedAt(ask.risk) && rule.status == CheckStatus.PASS)
                    level?.let { put("assurance", it.name); put("assuranceTitle", it.title) }
                    putJsonObject("rule") { put("status", rule.status.name); put("detail", rule.detail) }
                    val status = c.statusDecision(ask.risk)
                    putJsonObject("status") { put("verdict", status.verdict.name); put("finding", status.finding.name) }
                    putJsonObject("issuer") {
                        put("tier", c.issuerTrust.tier.name)
                        c.issuerTrust.environment?.let { put("environment", it.id) }
                        c.issuerTrust.anchorName?.let { put("anchor", it) }
                        put("official", c.issuerTrust.official)
                    }
                    put("browserProofs", c.browserProofs.size)
                    putJsonArray("checks") { c.checks.forEach { addJsonObject { put("name", it.name); put("status", it.status.name); put("detail", it.detail) } } }
                    putJsonArray("evidence") { c.evidence.forEach { addJsonObject { put("name", it.name); put("status", it.status.name); put("detail", it.detail) } } }
                    putJsonArray("claims") {
                        c.claims.forEach { (k, raw) ->
                            val value = if (c.typeName == IdentityBundle.VCT) bundleText(raw) else raw
                            addJsonObject {
                                put("name", k)
                                if (value.length > MAX_VALUE) put("value", Msg("value_hidden", value.length), language) else put("value", value)
                            }
                        }
                    }
                }
            }
        }
    }

    /** An identity bundle claim as text: it holds every name, place or number of its kind, a number with its country, name and expiry. */
    private fun bundleText(value: String): String =
        if (!value.startsWith("[")) value
        else runCatching { Json.parseToJsonElement(value) as JsonArray }.getOrNull()?.joinToString(" / ") { IdentityBundle.elementText(it) } ?: value

    /** Requests of a Digital Credentials API session, as navigator.credentials.get takes them. */
    fun dcApiOptions(s: Session): JsonObject = buildJsonObject {
        putJsonObject("digital") { put("requests", s.dcApiRequests ?: JsonArray(emptyList())) }
    }

    private fun token(bytes: Int): String = ByteArray(bytes).also(random::nextBytes).toBase64Url()

    companion object {
        const val MAX_VALUE = 600

        /**
         * What the holder's wallet says when it will not answer (OpenID4VP 1.0 section 8.5): the session ends there
         * instead of waiting until the request expires. Each has a message wallet_<error>.
         */
        val WALLET_ERRORS = setOf("access_denied", "invalid_request", "vp_formats_not_supported", "invalid_request_uri_method", "wallet_unavailable")
        const val BONDS_RULE = "bonds_rule"
        private val log = org.slf4j.LoggerFactory.getLogger(StandardVerifier::class.java)
        const val DCQL_MAX_BYTES = 16 shl 10

        fun parseJson(text: String): JsonObject? = runCatching { DiwJson.parseToJsonElement(text) as? JsonObject }.getOrNull()
    }
}
