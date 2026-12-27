package diw.server

import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.ZkPdfContext
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.verifier.PresentationVerifier
import diw.wallet.core.oid4vp.WalletTransactionTypes
import io.ktor.client.HttpClient
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.X509Cert
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.io.File
import kotlin.time.Instant

/**
 * What the standard web verifier trusts: the anchors the wallet has built in (Taiwan GPKI, the Multipaz and Google
 * test issuers as test anchors, the BSI CSCA master list for Photo ID chip files), the operator's extra issuer roots
 * ([anchorsFile], user anchors, T2) and the TWDIW trust list for DID issuers. Nothing is fetched from AIA links.
 */
object VerifierTrust {
    private val PEM = Regex("-----BEGIN CERTIFICATE-----[\\s\\S]+?-----END CERTIFICATE-----")

    /** The certificates of [file]; it must hold at least one. */
    fun anchors(file: File): List<X509Cert> {
        require(file.isFile) { "verifier_anchors_file not found: ${file.path}" }
        return PEM.findAll(file.readText()).map { X509Cert.fromPem(it.value) }.toList()
            .also { require(it.isNotEmpty()) { "verifier_anchors_file holds no certificate" } }
    }

    fun registry(anchorsFile: File?): TrustRegistry = runBlocking {
        TrustRegistry(EphemeralStorage(), EnvironmentPolicy()).also { trust ->
            trust.seedBuiltInAnchors()
            anchorsFile?.let { anchors(it) }?.forEach { cert ->
                val name = cert.subject.name
                for (role in listOf(TrustRole.ISSUER, TrustRole.STATUS_LIST)) {
                    trust.addAnchor(role, TrustEnvironment.USER, cert, name, official = false, source = "verifier_anchors_file")
                }
            }
        }
    }

    fun documentTypes(): DocumentTypeRepository = DocumentTypeRepository().apply {
        addDocumentType(DrivingLicense.getDocumentType())
        addDocumentType(EUPersonalID.getDocumentType())
        addDocumentType(PhotoID.getDocumentType())
        WalletTransactionTypes.all.forEach { addTransactionType(it) }
    }

    /**
     * [zkPdf] checks the zkPDF evidence of document-derived credentials (verifier_zk); null leaves it unchecked.
     * [zkMdoc] verifies Longfellow proofs of mdoc claims (`mso_mdoc_zk`); null refuses the format.
     */
    fun presentationVerifier(
        http: HttpClient,
        didTrust: DidTrust,
        trust: TrustRegistry,
        checkStatus: Boolean,
        zkPdf: ZkPdfContext? = null,
        zkMdoc: ZkSystemRepository? = null,
    ): PresentationVerifier {
        // Chip files of a Photo ID and document-derived evidence are judged by the same registry, without fetching.
        val documentTrust = object : DocumentTrustSource {
            override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant) = trust.decide(role, chain, at)
            override suspend fun fetchIssuerCertificates(url: String) = emptyList<ByteArray>()
        }
        return PresentationVerifier(
            trust, documentTypes(), if (checkStatus) CachingRevocationChecker(EphemeralStorage(), http) else null,
            didResolver = DidResolver(http),
            documentTrust = documentTrust,
            zkPdf = zkPdf,
            zkSystemRepository = zkMdoc,
            didTrust = didTrust,
        )
    }
}
