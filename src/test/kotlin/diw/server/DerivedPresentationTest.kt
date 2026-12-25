package diw.server

import diw.wallet.core.did.DidKeys
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DerivedCredentials
import kotlinx.serialization.json.add
import kotlinx.serialization.json.putJsonArray
import diw.wallet.core.document.derived.DerivedClaim
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.DerivedDocument
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.document.mrtd.BerTlv
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.MrtdOids
import diw.wallet.core.document.mrtd.Mrz
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderIdentities
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.oid4vp.Oid4vpHolder
import diw.wallet.core.oid4vp.PresentationOutcome
import diw.wallet.core.oid4vp.WalletTransactionTypes
import diw.wallet.core.profile.bonds.HolderDerivedSource
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.w3c.addDiwCredentialImplementations
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.Date
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Derived credentials presented by the wallet's own holder code (core's Oid4vpHolder) to the standard web verifier:
 * a credential derived from a passport chip, with the chip files for passive authentication, and Bonds holder-derived
 * answers from a MyData document. All personal data and keys are made up.
 */
class DerivedPresentationTest {
    private val bc = BouncyCastleProvider()
    private val now = Date()

    private fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    private fun cert(subject: String, issuer: String, key: KeyPair, signer: KeyPair, ca: Boolean): X509CertificateHolder {
        val b = JcaX509v3CertificateBuilder(X500Name(issuer), BigInteger.valueOf(System.nanoTime()), Date(now.time - 86_400_000), Date(now.time + 86_400_000L * 365), X500Name(subject), key.public)
        val ext = JcaX509ExtensionUtils()
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(signer.public))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        b.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature))
        return b.build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(signer.private))
    }

    private val cscaKey = rsa()
    private val csca = cert("C=TW,O=Test Ministry,CN=Test CSCA", "C=TW,O=Test Ministry,CN=Test CSCA", cscaKey, cscaKey, true)
    private val dscKey = rsa()
    private val dsc = cert("C=TW,O=Test Ministry,CN=Test DSC", "C=TW,O=Test Ministry,CN=Test CSCA", dscKey, cscaKey, false)

    private fun line2(number: String, nat: String, birth: String, sex: Char, expiry: String, personal: String): String {
        val n = number.padEnd(9, '<')
        val p = personal.padEnd(14, '<')
        val body = n + Mrz.checkDigit(n) + nat + birth + Mrz.checkDigit(birth) + sex + expiry + Mrz.checkDigit(expiry) + p + Mrz.checkDigit(p)
        val composite = body.substring(0, 10) + body.substring(13, 20) + body.substring(21, 43)
        return body + Mrz.checkDigit(composite)
    }

    private fun jpeg(): ByteArray {
        val img = BufferedImage(24, 32, BufferedImage.TYPE_INT_RGB)
        for (x in 0 until 24) for (y in 0 until 32) img.setRGB(x, y, (x * 10 shl 16) or (y * 8 shl 8) or 0x40)
        return ByteArrayOutputStream().also { ImageIO.write(img, "jpg", it) }.toByteArray()
    }

    /** An ISO/IEC 19794-5 facial record around [image]. */
    private fun dg2(image: ByteArray): ByteArray {
        fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
        fun u32(v: Int) = u16(v shr 16) + u16(v)
        val facial = u32(20 + 12 + image.size) + u16(0) + byteArrayOf(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) +
            byteArrayOf(1, 0) + u16(24) + u16(32) + byteArrayOf(1, 0) + u16(0) + u16(0) + image
        val record = "FAC".encodeToByteArray() + byteArrayOf(0) + "010".encodeToByteArray() + byteArrayOf(0) + u32(14 + facial.size) + u16(1) + facial
        val bit = BerTlv.encode(0x7F60, BerTlv.encode(0xA1, BerTlv.encode(0x80, byteArrayOf(1, 1))) + BerTlv.encode(0x5F2E, record))
        return BerTlv.encode(0x75, BerTlv.encode(0x7F61, BerTlv.encode(0x02, byteArrayOf(1)) + bit))
    }

    private fun sod(files: Map<LdsFile, ByteArray>): ByteArray {
        val hashes = ASN1EncodableVector()
        for ((f, b) in files) {
            val n = f.dataGroup ?: continue
            hashes.add(DERSequence(arrayOf(ASN1Integer(n.toLong()), DEROctetString(MessageDigest.getInstance("SHA-256").digest(b)))))
        }
        val lso = DERSequence(arrayOf(ASN1Integer(0), AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), DERSequence(hashes))).encoded
        val gen = CMSSignedDataGenerator()
        gen.addSignerInfoGenerator(JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
            .build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(dscKey.private), dsc))
        gen.addCertificates(JcaCertStore(listOf(dsc)))
        val cms = gen.generate(CMSProcessableByteArray(ASN1ObjectIdentifier(MrtdOids.LDS_SECURITY_OBJECT), lso), true).encoded
        return BerTlv.encode(0x77, cms)
    }

    /** A made-up passport read from its chip: DG1, DG2 and the security object signed under the test CSCA. */
    private fun passport(): MrtdDump {
        val mrz = "P<TWNWANG<<HSIAO<MING".padEnd(44, '<') + line2("312345678", "TWN", "900115", 'F', "350101", "A123456789")
        val files = linkedMapOf(
            LdsFile.DG1 to BerTlv.encode(0x61, BerTlv.encode(0x5F1F, mrz.encodeToByteArray())),
            LdsFile.DG2 to dg2(jpeg()),
        )
        val all = files + (LdsFile.SOD to sod(files))
        return MrtdDump(files = all.mapKeys { it.key.name }.mapValues { kotlin.io.encoding.Base64.encode(it.value) }, access = "PACE", readAt = Clock.System.now().epochSeconds)
    }

    private fun server() = Server(
        ServerConfig(
            publicUrl = "https://diw.example.org",
            features = setOf(ServerConfig.FEATURE_VERIFIER),
            dataDir = Files.createTempDirectory("diw-server-test").toFile(),
        ),
        didTrust = DidTrust.NONE, checkStatus = false,
    ).also { s ->
        // The test CSCA stands in for a state's CSCA among the built-in ones.
        kotlinx.coroutines.runBlocking {
            s.verifierRegistry.addAnchor(TrustRole.TRAVEL_DOCUMENT, TrustEnvironment.USER, X509Cert(ByteString(csca.encoded)), "Test CSCA", official = false, source = "test")
        }
    }

    /** A JVM wallet built from core, presenting through [http] (the test application). */
    private class Wallet(val holder: Oid4vpHolder, val store: DocumentStore, val area: SoftwareSecureArea)

    private suspend fun wallet(http: HttpClient, server: Server, sources: List<HolderDerivedSource> = emptyList()): Wallet {
        val storage = EphemeralStorage()
        val env = EnvironmentPolicy()
        val trust = TrustRegistry(storage, env)
        // The wallet trusts the server's root, as after comparing its fingerprint.
        trust.addAnchor(TrustRole.VERIFIER, TrustEnvironment.USER, server.trustRoot!!.root, "DIW Wallet Server", false, "test")
        val area = SoftwareSecureArea.create(storage)
        val areas = SecureAreaRepository.Builder().add(area).build()
        val store = buildDocumentStore(storage, areas) { addDiwCredentialImplementations(areas) }
        val types = DocumentTypeRepository().apply {
            addDocumentType(DrivingLicense.getDocumentType()); addDocumentType(EUPersonalID.getDocumentType()); addDocumentType(PhotoID.getDocumentType())
            WalletTransactionTypes.all.forEach { addTransactionType(it) }
        }
        val source = SimplePresentmentSource(documentStore = store, documentTypeRepository = types, domainsMdocSignature = listOf("mdoc"), domainsKeyBoundSdJwt = listOf("sdjwt"))
        val holder = Oid4vpHolder(http, trust, source, env, holderIdentities = HolderIdentities(storage, areas), derivedSources = { sources },
            derivedHolders = { listOf(HolderHint("A223456789", "王小明")) })
        return Wallet(holder, store, area)
    }

    /** Derives the travel document credential from [dump] the way the wallet's Files tab does, and stores it. */
    private suspend fun derive(w: Wallet, dump: MrtdDump) {
        val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
        registry.addAnchor(TrustRole.TRAVEL_DOCUMENT, TrustEnvironment.USER, X509Cert(ByteString(csca.encoded)), "Test CSCA", official = false, source = "test")
        val chipTrust = object : DocumentTrustSource {
            override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = registry.decide(role, chain, at)
            override suspend fun fetchIssuerCertificates(url: String) = emptyList<ByteArray>()
        }
        val data = dump.encode()
        val report = DocumentInspector.inspect(data, "電子護照 WANG HSIAO MING.emrtd.json", chipTrust)
        val claims = TravelDocumentFields.claims(dump, Clock.System.now().toString().take(4).toInt())
        issue(w, TravelDocumentFields.VCT, DerivedDocument(report.sha256, report.format.mediaType, report.size),
            listOfNotNull(TravelDocumentFields.evidence(report, dump)), claims)
    }

    /** Stores a credential of [vct] with [claims], issued by a one-time key of the wallet as the Files tab does. */
    private suspend fun issue(w: Wallet, vct: String, document: DerivedDocument, evidence: List<JsonObject>, claims: List<DerivedClaim>) {
        val issuerInfo = w.area.createKey(null, SoftwareCreateKeySettings.Builder().build())
        val issuer = HolderKey(w.area, issuerInfo, shared = true, did = DidKeys.didKey(issuerInfo.ecPublicKey))
        val doc = w.store.createDocument(displayName = vct)
        val cred = KeyBoundSdJwtVcCredential.create(doc, null, "sdjwt", w.area, vct, SoftwareCreateKeySettings.Builder().build())
        val key = w.area.getKeyInfo(cred.alias).ecPublicKey
        val compact = DerivedCredentials.sdJwtVc(issuer, key, document, evidence, DerivedCredentials.disclosures(claims), vct = vct)
        cred.certify(compact.encodeToByteString())
        doc.edit { provisioned = true }
    }

    /** The server at its public address too, where the wallet fetches requests and posts responses. */
    private fun ApplicationTestBuilder.serve(server: Server) {
        application { module(server) }
        externalServices { hosts("https://diw.example.org") { module(server) } }
    }

    private suspend fun ApplicationTestBuilder.session(body: JsonObject): JsonObject {
        val r = client.post("/api/vp/sessions") { contentType(ContentType.Application.Json); setBody(body.toString()) }
        assertEquals(HttpStatusCode.OK, r.status, r.bodyAsText())
        return Json.parseToJsonElement(r.bodyAsText()).jsonObject
    }

    private fun link(s: JsonObject) = s["links"]!!.jsonArray.first { it.jsonObject.str("id") == "openid4vp" }.jsonObject.str("url")!!

    private suspend fun ApplicationTestBuilder.result(s: JsonObject): JsonObject {
        val done = Json.parseToJsonElement(client.get("/api/vp/sessions/${s.str("sessionId")}?token=${s.str("token")}").bodyAsText()).jsonObject
        assertEquals("done", done.str("state"), done.toString())
        return done.obj("result")!!
    }

    private fun preset(id: String): JsonObject = VerifierPresets.json().first { it.jsonObject.str("id") == id }.jsonObject

    @Test
    fun aPassportDerivedCredentialIsVerifiedWithPassiveAuthentication() = testApplication {
        val server = server()
        serve(server)
        val w = wallet(createClient { followRedirects = false }, server)
        derive(w, passport())
        val s = session(buildJsonObject {
            put("dcql", preset("travel-derived")["dcql"]!!); put("responseMode", "direct_post.jwt"); put("purpose", "護照查驗")
        })
        val request = w.holder.resolveUri(link(s))
        assertEquals(diw.wallet.core.trust.TrustTier.T2, request.verifier.trust.tier, "the wallet trusts the server's verifier certificate")
        assertTrue(w.holder.respondDefault(w.holder.prepare(request)) is PresentationOutcome.Posted)
        val result = result(s)
        val cred = result["credentials"]!!.jsonArray.single().jsonObject
        assertEquals("DOCUMENT_DERIVED", cred.str("assurance"), cred.toString())
        assertTrue(result["accepted"]!!.jsonPrimitive.content.toBoolean(), result.toString())
        val claims = cred["claims"]!!.jsonArray.associate { it.jsonObject.str("name") to it.jsonObject.str("value") }
        assertEquals("312345678", claims[TravelDocumentFields.DOCUMENT_NUMBER], claims.toString())
        assertEquals("WANG", claims[TravelDocumentFields.SURNAME])
        assertTrue(cred["evidence"]!!.jsonArray.any { it.jsonObject.str("status") == "PASS" && "被動驗證" in it.jsonObject.str("name")!! }, cred.toString())
    }

    @Test
    fun anSdJwtQueryWithoutClaimsIsAnsweredNotRefused() = testApplication {
        val server = server()
        serve(server)
        val w = wallet(createClient { followRedirects = false }, server)
        derive(w, passport())
        val dcql = Json.parseToJsonElement("""{"credentials":[{"id":"q0","format":"dc+sd-jwt","meta":{"vct_values":["${TravelDocumentFields.VCT}"]}}]}""")
        val s = session(buildJsonObject { put("dcql", dcql); put("responseMode", "direct_post") })
        val outcome = w.holder.respondDefault(w.holder.prepare(w.holder.resolveUri(link(s))))
        assertTrue(outcome is PresentationOutcome.Posted, outcome.toString())
        val cred = result(s)["credentials"]!!.jsonArray.single().jsonObject
        assertEquals(TravelDocumentFields.VCT, cred.str("type"))
        assertTrue(cred["checks"]!!.jsonArray.all { it.jsonObject.str("status") == "PASS" }, cred.toString())
        // No claims asked: nothing selectively disclosable goes out, so only the wallet's own statement is there.
        assertTrue(cred["claims"]!!.jsonArray.none { it.jsonObject.str("name") == TravelDocumentFields.DOCUMENT_NUMBER }, cred.toString())
        assertEquals("HOLDER_DERIVED", cred.str("assurance"), cred.toString())
    }

    private suspend fun ApplicationTestBuilder.presentPreset(w: Wallet, id: String): JsonObject {
        val s = session(buildJsonObject { put("dcql", preset(id)["dcql"]!!); put("responseMode", "direct_post"); putJsonArray("accept") { add("HOLDER_DERIVED") } })
        val outcome = w.holder.respondDefault(w.holder.prepare(w.holder.resolveUri(link(s))))
        assertTrue(outcome is PresentationOutcome.Posted, outcome.toString())
        return result(s)["credentials"]!!.jsonArray.single().jsonObject
    }

    private fun claimsOf(cred: JsonObject) = cred["claims"]!!.jsonArray.associate { it.jsonObject.str("name") to it.jsonObject.str("value") }

    @Test
    fun theDocumentDerivedChoiceAsksForTheDocumentsTitleAndSigner() = testApplication {
        val server = server()
        serve(server)
        val w = wallet(createClient { followRedirects = false }, server)
        issue(w, DerivedCredentials.VCT, DerivedDocument("00".repeat(32), "application/pdf", 1000), emptyList(), listOf(
            DerivedClaim(DerivedCredentials.CLAIM_TITLE, "在職證明書"), DerivedClaim(DerivedCredentials.CLAIM_FILE_NAME, "在職證明.pdf"),
        ))
        val claims = claimsOf(presentPreset(w, "document-derived"))
        assertEquals("在職證明書", claims[DerivedCredentials.CLAIM_TITLE], claims.toString())
        assertEquals(null, claims[DerivedCredentials.CLAIM_FILE_NAME], "a set it has comes first, so the file name stays back")
    }

    @Test
    fun theIdentityBundleChoiceAsksForWhatTheBundleHas() = testApplication {
        val server = server()
        serve(server)
        val w = wallet(createClient { followRedirects = false }, server)
        issue(w, IdentityBundle.VCT, DerivedDocument("00".repeat(32), "application/json", 100), emptyList(), listOf(
            DerivedClaim(IdentityBundle.NAME_NATIVE, "王小明"), DerivedClaim(IdentityBundle.BIRTH_DATE, "1990-01-15"),
            DerivedClaim(IdentityBundle.NATIONAL_ID_NUMBER, "A123456789, 1234567", json = buildJsonArray {
                addJsonObject { put("number", "A123456789"); put("country", "TW"); put("scheme", IdentityBundle.SCHEME_TW_ID) }
                addJsonObject { put("number", "1234567"); put("country", "DE"); put("name", "Personalausweis"); put("validUntil", "2031-05-01") }
            }),
            DerivedClaim(IdentityBundle.HOUSEHOLD_ADDRESS, "臺北市大安區仁愛路四段1號"),
        ))
        val cred = presentPreset(w, "identity-bundle")
        val claims = claimsOf(cred)
        assertTrue("王小明" in claims[IdentityBundle.NAME_NATIVE].orEmpty(), cred.toString())
        assertEquals("1990-01-15", claims[IdentityBundle.BIRTH_DATE])
        assertEquals(null, claims[IdentityBundle.HOUSEHOLD_ADDRESS], "the address is not asked")
        val numbers = claims[IdentityBundle.NATIONAL_ID_NUMBER].orEmpty().split(" / ")
        assertEquals(2, numbers.size, numbers.toString())
        assertTrue(numbers[0].startsWith("A123456789（TW"), numbers[0])
        assertTrue(numbers[1].startsWith("1234567（DE") && "Personalausweis" in numbers[1] && "2031-05-01" in numbers[1], numbers[1])
        assertTrue(preset("identity-bundle")["holderDerived"]!!.jsonPrimitive.content.toBoolean())
    }

    private val household = """
        現戶全戶戶籍資料
        戶號：F1234567
        戶長：王大明
        戶籍地址：臺北市大安區和平里1鄰仁愛路四段1號
        稱謂：戶長 姓名：王大明 出生日期：民國60年1月1日 統一編號：A100000001
        記事：民國100年5月3日遷入
        稱謂：女 姓名：王小明 出生日期：民國79年1月15日 統一編號：A223456789
        記事：民國100年5月3日遷入
    """.trimIndent()

    private fun bondsAsk(city: String, months: String?) = buildJsonObject {
        val p = preset("bonds-household")
        val claims = buildString {
            append("""{"path":["registered_in_city"]}""")
            if (months != null) append(""",{"path":["registered_at_least_months"]}""")
        }
        put("dcql", Json.parseToJsonElement("""{"credentials":[{"id":"q0","format":"dc+sd-jwt","meta":{"vct_values":["${HolderDerivedTypes.household.vct}"]},"claims":[$claims]}]}"""))
        put("bondsRule", buildJsonObject {
            put("id", p.obj("bonds")!!.str("rule"))
            put("params", buildJsonObject { put("city", city); months?.let { put("min_months", it) } })
        })
        put("accept", Json.parseToJsonElement("""["HOLDER_DERIVED"]"""))
        put("responseMode", "direct_post.jwt")
    }

    @Test
    fun aBondsHouseholdQuestionIsAnsweredFromTheMyDataDocument() = testApplication {
        val server = server()
        serve(server)
        val doc = HolderDerivedSource("h1", "household.pdf", HolderDerivedTypes.HOUSEHOLD, "ab".repeat(32)) { household }
        val w = wallet(createClient { followRedirects = false }, server, listOf(doc))
        val s = session(bondsAsk("台北市", "12"))
        val prepared = w.holder.prepare(w.holder.resolveUri(link(s)))
        assertTrue(w.holder.respondDefault(prepared) is PresentationOutcome.Posted)
        val result = result(s)
        assertTrue(result["accepted"]!!.jsonPrimitive.content.toBoolean(), result.toString())
        val cred = result["credentials"]!!.jsonArray.single().jsonObject
        assertEquals("HOLDER_DERIVED", cred.str("assurance"))
        val claims = cred["claims"]!!.jsonArray.associate { it.jsonObject.str("name") to it.jsonObject.str("value") }
        assertEquals(mapOf<String?, String?>("registered_in_city" to "true", "registered_at_least_months" to "true"), claims)
        assertTrue(cred["evidence"]!!.jsonArray.any { it.jsonObject.str("name") == "查驗問題" && it.jsonObject.str("status") == "PASS" }, cred.toString())

        // Another city is answered "false", still a verified answer to the question asked.
        val s2 = session(bondsAsk("高雄市", null))
        assertTrue(w.holder.respondDefault(w.holder.prepare(w.holder.resolveUri(link(s2)))) is PresentationOutcome.Posted)
        val c2 = result(s2)["credentials"]!!.jsonArray.single().jsonObject
        assertEquals("false", c2["claims"]!!.jsonArray.single().jsonObject.str("value"))
    }

    @Test
    fun aBondsTypeNeedsItsQuestionAndGoesByLinkOnly() = testApplication {
        val server = server()
        serve(server)
        val noRule = JsonObject(bondsAsk("臺北市", null) - "bondsRule")
        val r = client.post("/api/vp/sessions") { contentType(ContentType.Application.Json); setBody(noRule.toString()) }
        assertEquals(HttpStatusCode.BadRequest, r.status)
        val dc = JsonObject(bondsAsk("臺北市", null) + ("mode" to kotlinx.serialization.json.JsonPrimitive("dcapi")))
        val r2 = client.post("/api/vp/sessions") { contentType(ContentType.Application.Json); setBody(dc.toString()) }
        assertEquals(HttpStatusCode.BadRequest, r2.status)
        assertFalse(r2.bodyAsText().isEmpty())
    }
}
