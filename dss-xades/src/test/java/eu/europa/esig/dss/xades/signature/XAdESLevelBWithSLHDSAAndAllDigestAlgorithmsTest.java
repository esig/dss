package eu.europa.esig.dss.xades.signature;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@Tag("enableDraftUsage")
@Tag("slow")
class XAdESLevelBWithSLHDSAAndAllDigestAlgorithmsTest extends AbstractXAdESTestSignature {

    private static final String HELLO_WORLD = "Hello World";
    private static final String PROPERTY = "eu.europa.esig.dss.xades.pqc.enable_ietf_draft_eastlake_rfc9231bis_xmlsec_uris";
    private static String original;

    @BeforeAll
    static void before() {
        original = System.getProperty(PROPERTY);
        System.setProperty(PROPERTY, "true");
    }

    @AfterAll
    static void after() {
        if (original == null) {
            System.clearProperty(PROPERTY);
        } else {
            System.setProperty(PROPERTY, original);
        }
    }

    private DocumentSignatureService<XAdESSignatureParameters, XAdESTimestampParameters> service;
    private XAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private String signingAlias;

    private static Stream<Arguments> data() {
        List<Arguments> args = new ArrayList<>();
        for (DigestAlgorithm digestAlgorithm : DigestAlgorithm.values()) {
            if (digestAlgorithm.getUri() != null && DigestAlgorithm.MD2 != digestAlgorithm) {
                args.add(Arguments.of(SLH_DSA_SHA2_128S_GOOD_USER, DigestAlgorithm.SHA256, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHA2_128F_GOOD_USER, DigestAlgorithm.SHA256, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHA2_192S_GOOD_USER, DigestAlgorithm.SHA512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHA2_192F_GOOD_USER, DigestAlgorithm.SHA512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHA2_256S_GOOD_USER, DigestAlgorithm.SHA512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHA2_256F_GOOD_USER, DigestAlgorithm.SHA512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_128S_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_128F_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_192S_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_192F_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_256S_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
                args.add(Arguments.of(SLH_DSA_SHAKE_256F_GOOD_USER, DigestAlgorithm.SHAKE256_512, digestAlgorithm));
            }
        }
        return args.stream();
    }

    @ParameterizedTest(name = "Sign with SLH-DSA certificate with alias {0}. Digest : {1} - {2}")
    @MethodSource("data")
    void init(String alias, DigestAlgorithm digestAlgorithm, DigestAlgorithm referenceDigestAlgorithm) {
        this.signingAlias = alias;

        documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes());
        signatureParameters = new XAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(referenceDigestAlgorithm);

        service = new XAdESService(getOfflineCertificateVerifier());

        super.signAndVerify();
    }

    @Override
    public void signAndVerify() {
        // skip global test
    }

    @Override
    protected void checkDigestAlgorithm(DiagnosticData diagnosticData) {
        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            assertNotNull(signatureWrapper.getDigestAlgorithm());
        }
    }

    @Override
    protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
        super.checkSignatureAlgorithm(diagnosticData);

        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
            assertEquals(EncryptionAlgorithm.SLH_DSA, signatureWrapper.getEncryptionAlgorithm());
            assertEquals(signatureParameters.getSignatureAlgorithm().getDigestAlgorithm(), signatureWrapper.getDigestAlgorithm());
            for (XmlDigestMatcher xmlDigestMatcher : signatureWrapper.getDigestMatchers()) {
                assertEquals(signatureParameters.getReferenceDigestAlgorithm(), xmlDigestMatcher.getDigestMethod());
            }
        }
    }

    @Override
    protected DocumentSignatureService<XAdESSignatureParameters, XAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected XAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected DSSDocument getDocumentToSign() {
        return documentToSign;
    }

    @Override
    protected String getSigningAlias() {
        return signingAlias;
    }

}
