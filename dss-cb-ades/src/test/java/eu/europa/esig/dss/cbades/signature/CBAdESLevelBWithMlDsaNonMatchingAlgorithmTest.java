package eu.europa.esig.dss.cbades.signature;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.stream.Stream;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;

@Tag("slow")
class CBAdESLevelBWithMlDsaNonMatchingAlgorithmTest extends AbstractCBAdESTestSignature {

    private static final String HELLO_WORLD = "Hello World";

    private DocumentSignatureService<CBAdESSignatureParameters, CBAdESTimestampParameters> service;
    private CBAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private String signingAlias;

    private static Stream<Arguments> data() {
        return Stream.of(
                Arguments.of(ML_DSA_44_GOOD_USER, SignatureAlgorithm.ML_DSA_65),
                Arguments.of(ML_DSA_44_GOOD_USER, SignatureAlgorithm.ML_DSA_87),
                Arguments.of(ML_DSA_65_GOOD_USER, SignatureAlgorithm.ML_DSA_44),
                Arguments.of(ML_DSA_65_GOOD_USER, SignatureAlgorithm.ML_DSA_87),
                Arguments.of(ML_DSA_87_GOOD_USER, SignatureAlgorithm.ML_DSA_44),
                Arguments.of(ML_DSA_87_GOOD_USER, SignatureAlgorithm.ML_DSA_65)
        );
    }

    @ParameterizedTest(name = "Sign with certificate {0} but use {1} algorithm")
    @MethodSource("data")
    void init(String signingAlias, SignatureAlgorithm signatureAlgorithm) {
        this.signingAlias = signingAlias;

        documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes(), "doc.txt");

        signatureParameters = new CBAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.CB_AdES_BASELINE_B);
        signatureParameters.setSignatureAlgorithm(signatureAlgorithm);

        service = new CBAdESService(getOfflineCertificateVerifier());

        signAndVerify();
    }

    @Override
    public void signAndVerify() {
        assertThrows(IllegalArgumentException.class, super::signAndVerify);
    }

    @Override
    protected DocumentSignatureService<CBAdESSignatureParameters, CBAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected CBAdESSignatureParameters getSignatureParameters() {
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
