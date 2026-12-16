package eu.europa.esig.dss.xades.signature;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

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

@Tag("enableDraftUsage")
class XAdESLevelBWithMLDSATest extends AbstractXAdESTestSignature {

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
        args.add(Arguments.of(ML_DSA_44_GOOD_USER));
        args.add(Arguments.of(ML_DSA_65_GOOD_USER));
        args.add(Arguments.of(ML_DSA_87_GOOD_USER));
        return args.stream();
    }

    @ParameterizedTest(name = "Sign with ML-DSA certificate with alias {0}")
    @MethodSource("data")
    void init(String alias) {
        this.signingAlias = alias;

        documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes());
        signatureParameters = new XAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(DigestAlgorithm.SHAKE256_512);
        signatureParameters.setReferenceDigestAlgorithm(DigestAlgorithm.SHA512);

        service = new XAdESService(getOfflineCertificateVerifier());

        super.signAndVerify();
    }

    @Override
    public void signAndVerify() {
        // skip global test
    }

    @Override
    protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
        super.checkSignatureAlgorithm(diagnosticData);

        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
            assertEquals(EncryptionAlgorithm.ML_DSA, signatureWrapper.getEncryptionAlgorithm());
            assertEquals(DigestAlgorithm.SHAKE256_512, signatureWrapper.getDigestAlgorithm());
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
