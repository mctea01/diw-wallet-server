package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.profile.bonds.DerivedRule
import diw.wallet.core.profile.bonds.HolderDerivedType
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.status.RiskLevel
import diw.wallet.core.util.DiwJson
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
import diw.wallet.core.zk.ZkBrowserProof
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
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

/** A wallet a page can open directly: what it is called and the link that opens it. */
data class WalletLink(val id: String, val label: String, val url: String, val note: String? = null)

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
        val mdoc = "mso_mdoc" in formats
        val sdJwt = formats.any { it == "dc+sd-jwt" || it == "vc+sd-jwt" }
        val w3c = formats.any { it in PresentationVerifier.JWT_VC_FORMATS || it in PresentationVerifier.LDP_FORMATS }
        return buildList {
            add(WalletLink("diw", "本錢包（DIW 皮夾）", intent("openid4vp", "", q, DIW_PACKAGE), "Android 直接開啟本錢包；其他系統請改用掃描或「其他標準皮夾」"))
            add(WalletLink("openid4vp", "其他標準皮夾（openid4vp://）", "openid4vp://?$q"))
            if ((mdoc || sdJwt) && !w3c) {
                add(WalletLink("haip", "HAIP 皮夾（haip-vp://）", "haip-vp://?$q", "高保證互通 Profile，EUDI 與 Multipaz 皮夾支援"))
                add(WalletLink("eudi", "EUDI 參考皮夾（eudi-openid4vp://）", "eudi-openid4vp://?$q", "歐盟數位身分皮夾參考實作的官方入口"))
            }
            if (mdoc && !sdJwt && !w3c) add(WalletLink("mdoc", "mdoc 皮夾（mdoc-openid4vp://）", "mdoc-openid4vp://?$q", "ISO 18013-7 附錄 B 的 mdoc 入口"))
        }
    }

    /** Links for a request in the government wallet's dialect (TWDIW cards, Bonds' self-issued card). */
    fun twdiw(clientId: String, requestUri: String, moica: Boolean): List<WalletLink> {
        val q = query(clientId, requestUri)
        return buildList {
            add(WalletLink("diw", "本錢包（DIW 皮夾）", intent(if (moica) "openid4vp" else "modadigitalwallet", "authorize", q, DIW_PACKAGE), "Android 直接開啟本錢包"))
            if (moica) {
                add(WalletLink("bonds", "Bonds（openid4vp://）", "openid4vp://authorize?$q", "自然人憑證自發卡的發卡 App"))
            } else {
                add(WalletLink("twdiw", "數位憑證皮夾（官方 App）", "modadigitalwallet://authorize?$q", "數位發展部的官方 App；本錢包也會出現在選單中"))
                add(WalletLink("twdiw-android", "數位憑證皮夾（Android 指定官方 App）", intent("modadigitalwallet", "authorize", q, TWDIW_PACKAGE), "只開官方 App，不出現選單"))
                add(WalletLink("openid4vp", "其他皮夾（openid4vp://）", "openid4vp://authorize?$q"))
            }
        }
    }

    fun json(links: List<WalletLink>): JsonArray = buildJsonArray {
        links.forEach { l -> addJsonObject { put("id", l.id); put("label", l.label); put("url", l.url); l.note?.let { put("note", it) } } }
    }
}

/** One choice on the verifier page: a DCQL query, or the government wallet's dialect ([kind] twdiw or moica). */
data class VerifierPreset(
    val id: String,
    val group: String,
    val title: String,
    val detail: String,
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

data class BondsParam(val name: String, val label: String, val placeholder: String, val required: Boolean = true)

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
    private const val BONDS = "Bonds 文件衍生（MyData）"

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
        VerifierPreset("eudi-pid-sdjwt", "歐盟數位身分（EUDI）", "個人身分資料 PID（SD-JWT VC）", "urn:eudi:pid:1：姓名、出生日期、國籍", "dcql",
            sdJwt("urn:eudi:pid:1", listOf("family_name", "given_name", "birthdate", "nationalities")), catalog = "eudi-pid-sdjwt"),
        VerifierPreset("eudi-pid-mdoc", "歐盟數位身分（EUDI）", "個人身分資料 PID（mdoc）", "eu.europa.ec.eudi.pid.1：姓名、出生日期、國籍、發證國與效期", "dcql",
            mdoc(PID, mapOf(PID to listOf("family_name", "given_name", "birth_date", "nationality", "issuing_country", "expiry_date"))), catalog = "eudi-pid-mdoc"),
        VerifierPreset("eudi-pid-age", "歐盟數位身分（EUDI）", "PID 年滿 18 歲", "只揭露 age_over_18", "dcql", mdoc(PID, mapOf(PID to listOf("age_over_18"))), catalog = "eudi-pid-mdoc"),
        VerifierPreset("mdl-identity", "行動駕照（ISO 18013-5 mDL）", "駕照身分", "姓名、出生日期、相片、證號、發證機關與效期", "dcql",
            mdoc(MDL, mapOf(MDL_NS to listOf("family_name", "given_name", "birth_date", "portrait", "document_number", "issuing_country", "issuing_authority", "issue_date", "expiry_date"))), catalog = "mdl"),
        VerifierPreset("mdl-driving", "行動駕照（ISO 18013-5 mDL）", "駕駛資格", "姓名、相片、駕駛類別與效期", "dcql",
            mdoc(MDL, mapOf(MDL_NS to listOf("family_name", "given_name", "portrait", "driving_privileges", "expiry_date"))), catalog = "mdl"),
        VerifierPreset("mdl-age18", "行動駕照（ISO 18013-5 mDL）", "年滿 18 歲", "age_over_18 與相片", "dcql", mdoc(MDL, mapOf(MDL_NS to listOf("age_over_18", "portrait"))), catalog = "mdl"),
        VerifierPreset("photo-id", "電子護照與 Photo ID", "Photo ID（ISO 23220）", "持卡人以電子護照建立的 Photo ID，附晶片檔案以重做被動驗證", "dcql",
            mdoc(PHOTO_ID, mapOf(PHOTO_NS to listOf("family_name", "given_name", "birth_date", "portrait", "nationality", "issuing_country", "document_number", "expiry_date"),
                PHOTO_DG to listOf("dg1", "dg2", "sod"))), catalog = "photo-id"),
        VerifierPreset("travel-derived", "電子護照與 Photo ID", "護照衍生憑證（SD-JWT VC）", "本錢包由護照晶片衍生，附 DG1、DG2 與 SOD，伺服器重做被動驗證並比對每個欄位", "dcql", travel(), catalog = "travel-derived"),
        VerifierPreset("document-derived", "文件衍生憑證", "文件衍生憑證（SD-JWT VC）", "本錢包由文件衍生，可附 zkPDF 證明與時戳；要求文件標題與簽章者，可再加上文件內容的欄位", "dcql", document(), claimsInput = true, catalog = "document-derived"),
        VerifierPreset("identity-bundle", "彙整身分憑證", "彙整身分憑證（SD-JWT VC）", "本錢包以持有人的個人資訊為基礎，彙整已有憑證、已簽署與未簽署檔案的身分欄位，證據逐欄列出來源與信任等級。要求姓名、出生日期與身分證號，憑證沒有的欄位改以較少的欄位回答；可再加上其他欄位。屬於持有人衍生", "dcql",
            identity(), claimsInput = true, holderDerived = true, catalog = "identity-bundle"),
        VerifierPreset("bonds-household", BONDS, "戶籍：設籍縣市與設籍月數", "持有人從 MyData 下載的現戶全戶戶籍資料，錢包當場回答是否設籍於指定縣市（可加設籍滿幾個月），不揭露地址、身分證號與家人", "dcql",
            sdJwt(HolderDerivedTypes.household.vct, listOf("registered_in_city")),
            bonds = bonds(HolderDerivedTypes.household, DerivedRule.HOUSEHOLD,
                listOf(BondsParam("city", "設籍縣市", "例如 臺北市"), BondsParam("min_months", "設籍滿幾個月（選填）", "例如 6", required = false)),
                listOf(BondsClaim("registered_in_city"), BondsClaim("registered_at_least_months", needs = "min_months")))),
        VerifierPreset("bonds-income", BONDS, "所得：是否在門檻內", "持有人從 MyData 下載的個人所得資料，錢包當場回答指定年度的所得是否不超過門檻，不揭露金額", "dcql",
            sdJwt(HolderDerivedTypes.income.vct, listOf("tax_year", "income_within_ceiling")),
            bonds = bonds(HolderDerivedTypes.income, DerivedRule.INCOME,
                listOf(BondsParam("tax_year", "所得年度（西元）", "例如 2025"), BondsParam("ceiling_twd", "所得門檻（新臺幣元）", "例如 600000")),
                listOf(BondsClaim("tax_year"), BondsClaim("income_within_ceiling")))),
        VerifierPreset("bonds-insurance", BONDS, "勞保：指定日期是否在保", "持有人從 MyData 下載的被保險人投保資料，錢包當場回答指定日期是否有勞保，不揭露投保單位與薪資", "dcql",
            sdJwt(HolderDerivedTypes.laborInsurance.vct, listOf("on_date", "insured_on_date")),
            bonds = bonds(HolderDerivedTypes.laborInsurance, DerivedRule.INSURANCE,
                listOf(BondsParam("on_date", "查詢日期", "例如 2026-12-01")),
                listOf(BondsClaim("on_date"), BondsClaim("insured_on_date")))),
        VerifierPreset("w3c-jwt", "W3C 可驗證憑證", "W3C VC（JWT，jwt_vc_json）", "VCDM 1.1 與 2.0 的 JWT 憑證，含 SD-JWT 包裝的 W3C 憑證；Microsoft Verified ID 卡片也是此格式", "dcql", w3c("jwt_vc_json"), typeInput = true),
        VerifierPreset("w3c-ldp", "W3C 可驗證憑證", "W3C VC（JSON-LD，Data Integrity）", "ldp_vc：ECDSA、EdDSA 與 bbs-2023（選擇性揭露、假名）", "dcql", w3c("ldp_vc"), typeInput = true),
        VerifierPreset("twdiw", "台灣數位憑證皮夾", "數位憑證皮夾卡片（官方方言）", "以官方查驗端的方言請求，填卡片類型代碼與欄位。因數發部系統更新未公開實作細節，數發部提供的憑證及驗證目前不支援，有需求請使用官方 App", "twdiw"),
        VerifierPreset("moica", "台灣數位憑證皮夾", "自然人憑證自發卡（Bonds）", "持卡人以自然人憑證自行簽署的卡片", "moica"),
        VerifierPreset("custom", "自訂", "自訂 DCQL", "直接編輯 DCQL，可同時要求多張證件（credential_sets）", "dcql", sdJwt("urn:eudi:pid:1", listOf("given_name"))),
    )

    /** The zkPassport choice, offered when the server verifies zkPassport answers (verifier_zk). */
    fun zkPassport(): JsonObject = buildJsonObject {
        put("id", "zkpassport"); put("group", "電子護照與 Photo ID"); put("title", "zkPassport 零知識護照證明")
        put("detail", "持有人以 zkPassport App 或本錢包讀取護照晶片，只證明要求的欄位與條件（例如年滿 18 歲、國籍），伺服器以原生程式庫驗證證明"); put("kind", "zkpassport")
    }

    fun json(): JsonArray = buildJsonArray {
        all.forEach { p ->
            addJsonObject {
                put("id", p.id); put("group", p.group); put("title", p.title); put("detail", p.detail); put("kind", p.kind)
                p.dcql?.let { put("dcql", it) }
                if (p.typeInput) put("typeInput", true)
                if (p.claimsInput) put("claimsInput", true)
                if (p.holderDerived || p.bonds != null) put("holderDerived", true)
                p.catalog?.let { put("catalog", it) }
                p.bonds?.let { b ->
                    putJsonObject("bonds") {
                        put("rule", b.rule)
                        putJsonArray("params") { b.params.forEach { addJsonObject { put("name", it.name); put("label", it.label); put("placeholder", it.placeholder); put("required", it.required) } } }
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
    /** x509_san_dns, x509_hash or decentralized_identifier. */
    val clientIdPrefix: String,
    /** direct_post.jwt (encrypted) or direct_post. */
    val responseMode: String,
    /** The question of a Bonds holder-derived request, sent as bonds_rule beside the DCQL query. */
    val bondsRule: DerivedRule? = null,
) {
    val formats: Set<String> get() = (dcql["credentials"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.str("format") }.toSet()

    companion object {
        val FORMATS = setOf("mso_mdoc", "dc+sd-jwt", "vc+sd-jwt") + PresentationVerifier.JWT_VC_FORMATS + PresentationVerifier.LDP_FORMATS
        val PREFIXES = listOf("x509_san_dns", "x509_hash", "decentralized_identifier")
        private val ID = Regex("^[A-Za-z0-9_-]{1,40}$")
        const val MAX_QUERIES = 8

        /** The ask in a session request, or a message saying what is wrong. */
        fun parse(body: JsonObject): Result<StandardAsk> = runCatching {
            val dcql = body["dcql"] as? JsonObject ?: throw IllegalArgumentException("dcql is a DCQL query object")
            val credentials = (dcql["credentials"] as? JsonArray)?.map { it as? JsonObject ?: throw IllegalArgumentException("Each credential query is an object") }
                ?: throw IllegalArgumentException("dcql.credentials is required")
            require(credentials.size in 1..MAX_QUERIES) { "Ask for 1 to $MAX_QUERIES credentials" }
            require(credentials.mapNotNull { it.str("id") }.distinct().size == credentials.size) { "Every credential query needs a distinct id" }
            credentials.forEach { q ->
                require(ID.matches(q.str("id").orEmpty())) { "Query ids are letters, digits, _ and -" }
                require(q.str("format") in FORMATS) { "Unsupported format ${q.str("format")}" }
                if (q.str("format") == "mso_mdoc") require(q["meta"].let { it is JsonObject && it.str("doctype_value") != null }) { "An mdoc query needs meta.doctype_value" }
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
            val prefix = body.str("clientIdPrefix")?.takeIf { it in PREFIXES } ?: PREFIXES.first()
            val mode = if (body.str("responseMode") == "direct_post") "direct_post" else "direct_post.jwt"
            val clean = { s: String?, max: Int -> s?.filter { !it.isISOControl() }?.trim()?.take(max)?.takeIf { it.isNotEmpty() } }
            StandardAsk(dcql, clean(body.str("title"), 60) ?: "證件查驗", clean(body.str("purpose"), 100) ?: "身分查驗",
                VerificationPolicy(accepted, body["requireZk"].let { it is JsonPrimitive && it.content == "true" }), risk, prefix, mode, bondsRule)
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
 * certificate ([x509], x509_san_dns or x509_hash) or the verifier DID ([did]); responses are checked by core's
 * [PresentationVerifier] and judged with the page's [VerificationPolicy]. Sessions and results live in memory only.
 */
class StandardVerifier(
    private val publicUrl: String,
    private val limits: VerifierLimits,
    val x509: SigningIdentity,
    private val did: TwdiwVerifier.Identity,
    private val verifier: PresentationVerifier,
) {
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
        /** Creation order, finer than [created] (whole seconds), for dropping the oldest kept results. */
        val order: Long = TwdiwVerifier.ORDER.incrementAndGet()
        /** Whether a wallet fetched the request object: the holder scanned the code or opened the link. */
        @Volatile var fetched: Boolean = false
        /** The zero-knowledge proofs the answer's checks verified, for the page's browser check. */
        @Volatile var proofs: List<ZkBrowserProof> = emptyList()
        val expiresAt: Instant get() = created + TwdiwVerifier.LIFETIME
        val deadline: Instant get() = expiresAt + TwdiwVerifier.RESULT_KEPT

        /** Still waiting for the holder; an answered or expired session is only kept for its page to read. */
        fun open(now: Instant): Boolean = result == null && now <= expiresAt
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

    fun signer(prefix: String): JwsSigner = when (prefix) {
        "decentralized_identifier" -> DidJwsSigner(AsymmetricKey.AnonymousExplicit(did.key, Algorithm.ES256), did.did, DidKeys.verificationMethod(did.did))
        "x509_hash" -> KeyJwsSigner(x509.key, x509HashClientId, x5c())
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
        val id = token(16)
        val signer = signer(ask.clientIdPrefix)
        val session = if (dcApi) {
            // The Digital Credentials API requests carry no bonds_rule: a Bonds question goes by link or QR code.
            require(ask.bondsRule == null) { "Bonds 文件衍生的問題請用 QR Code 或連結出示，瀏覽器數位憑證 API 不帶問題" }
            val request = DcApiRequests.build(DcApiRequests.PROTOCOLS, ask.dcql, origin, signer, x509.key)
            Session(id, token(32), ask, Instant.fromEpochSeconds(now.epochSeconds), address, true, request.session, null, request.requests, emptyList())
        } else {
            val responseUri = "$publicUrl/api/vp/response/$id"
            val encKey = if (ask.responseMode == "direct_post.jwt") Crypto.createEcPrivateKey(EcCurve.P256) else null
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
        val verification = runCatching { verifier.verifyDirectPost(form, s.verifierSession) }.getOrElse { unverifiable(it) }
        val walletError = form["error"] != null
        // A wallet's error response ends the session only when it carries the request's state.
        if (walletError && verification.sessionChecks.any { it.name == "state" && it.status == CheckStatus.FAIL }) return "state mismatch"
        val refused = store(s, verification)
        // A wallet's error response (it will not answer) is taken: it is the session's answer.
        return refused.takeUnless { walletError }
    }

    /** A Digital Credentials API response (`{"protocol", "data"}`) the page received; returns the result or an error. */
    suspend fun respondDcApi(s: Session, response: JsonObject): Result<JsonObject> {
        if (!s.dcApi || Clock.System.now() > s.expiresAt) return Result.failure(IllegalStateException("Unknown or expired request"))
        if (!DcApiRequests.known(response)) return Result.failure(IllegalArgumentException("Unsupported protocol"))
        val verification = runCatching { verifier.verifyDcApiResponse(response, s.verifierSession, origin) }.getOrElse { unverifiable(it) }
        store(s, verification, response.str("protocol"))?.let { return Result.failure(IllegalStateException(it)) }
        return Result.success(s.result!!)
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

    private fun store(s: Session, v: PresentationVerification, protocol: String? = null): String? {
        val result = resultJson(v, s.ask, protocol)
        synchronized(s) {
            if (s.result != null) return "This request was already answered"
            s.proofs = v.credentials.flatMap { it.browserProofs }
            s.result = result
        }
        // A response that verified, even with a negative verdict, is taken; only a broken one is refused.
        return if (v.error != null) (v.errorDescription ?: v.error) else null
    }

    /** The verdict as the page shows it; disclosed values stay in memory only and are never logged. */
    fun resultJson(v: PresentationVerification, ask: StandardAsk, protocol: String?): JsonObject = buildJsonObject {
        val creds = v.credentials.map { c -> Triple(c, VerificationPolicy.assurance(c), ask.policy.evaluate(c, statusJudgedApart = true)) }
        val accepted = v.passedAt(ask.risk) && creds.all { it.third.status == CheckStatus.PASS }
        put("accepted", accepted)
        put("summary", when {
            v.error != null -> WALLET_ERRORS[v.error]?.let { it + (v.errorDescription?.let { d -> "（$d）" } ?: "") }
                ?: ("出示內容無法驗證：" + (v.errorDescription ?: v.error))
            v.credentials.isEmpty() -> "沒有收到任何證件"
            accepted -> "通過：每一張證件都通過檢查，且符合接受的保證層級"
            v.credentials.any { !it.passedExceptStatus } -> "未通過：有證件沒有通過檢查"
            else -> "未通過：證件不符合接受的保證層級或狀態要求"
        })
        protocol?.let { put("protocol", it) }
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
                        c.claims.forEach { (k, value) ->
                            addJsonObject { put("name", k); put("value", if (value.length > MAX_VALUE) "（${value.length} 字元，未顯示）" else value) }
                        }
                    }
                }
            }
        }
    }

    /** Requests of a Digital Credentials API session, as navigator.credentials.get takes them. */
    fun dcApiOptions(s: Session): JsonObject = buildJsonObject {
        putJsonObject("digital") { put("requests", s.dcApiRequests ?: JsonArray(emptyList())) }
    }

    private fun token(bytes: Int): String = ByteArray(bytes).also(random::nextBytes).toBase64Url()

    companion object {
        const val MAX_VALUE = 600

        /**
         * What the holder's wallet said when it would not answer (OpenID4VP 1.0 section 8.5): the session ends there
         * instead of waiting until the request expires.
         */
        val WALLET_ERRORS = mapOf(
            "access_denied" to "持卡人拒絕出示，或錢包裡沒有符合要求的證件；這次查驗已結束",
            "invalid_request" to "持卡人的錢包認為這個請求有誤，沒有出示；這次查驗已結束",
            "vp_formats_not_supported" to "持卡人的錢包不支援要求的證件格式；這次查驗已結束",
            "invalid_request_uri_method" to "持卡人的錢包無法以這種方式取得請求；這次查驗已結束",
            "wallet_unavailable" to "持卡人的錢包目前無法處理請求；這次查驗已結束",
        )
        const val BONDS_RULE = "bonds_rule"
        private val log = org.slf4j.LoggerFactory.getLogger(StandardVerifier::class.java)
        const val DCQL_MAX_BYTES = 16 shl 10

        fun parseJson(text: String): JsonObject? = runCatching { DiwJson.parseToJsonElement(text) as? JsonObject }.getOrNull()
    }
}
