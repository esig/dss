package eu.europa.esig.dss.pades.signature.suite;

import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.PAdESTimestampParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.signature.DocumentSignatureService;

class PAdESLevelLTAWithSLHDSATest extends AbstractPAdESTestSignature {

    private DocumentSignatureService<PAdESSignatureParameters, PAdESTimestampParameters> service;
    private PAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private String signingAlias;

    private static Stream<Arguments> data() {
        return Stream.of(
                Arguments.of(SLH_DSA_SHA2_128S_GOOD_USER, 120000),
                Arguments.of(SLH_DSA_SHA2_128F_GOOD_USER, 130000),
                Arguments.of(SLH_DSA_SHA2_192S_GOOD_USER, 130000),
                Arguments.of(SLH_DSA_SHA2_192F_GOOD_USER, 150000),
                Arguments.of(SLH_DSA_SHA2_256S_GOOD_USER, 150000),
                Arguments.of(SLH_DSA_SHA2_256F_GOOD_USER, 160000),
                Arguments.of(SLH_DSA_SHAKE_128S_GOOD_USER, 120000),
                Arguments.of(SLH_DSA_SHAKE_128F_GOOD_USER, 130000),
                Arguments.of(SLH_DSA_SHAKE_192S_GOOD_USER, 130000),
                Arguments.of(SLH_DSA_SHAKE_192F_GOOD_USER, 150000),
                Arguments.of(SLH_DSA_SHAKE_256S_GOOD_USER, 150000),
                Arguments.of(SLH_DSA_SHAKE_256F_GOOD_USER, 160000)
        );
    }

    @ParameterizedTest(name = "Sign with SLH-DSA certificate with alias {0}")
    @MethodSource("data")
    void init(String signingAlias, int contentSize) throws Exception {
        this.signingAlias = signingAlias;

        documentToSign = new InMemoryDocument(getClass().getResourceAsStream("/sample.pdf"));

        signatureParameters = new PAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_LTA);
        signatureParameters.setContentSize(contentSize);

        service = new PAdESService(getCompleteCertificateVerifier());
        service.setTspSource(getGoodTsa());

        super.signAndVerify();
    }

    @Override
    public void signAndVerify() {
        // skip global test
    }

    @Override
    protected DocumentSignatureService<PAdESSignatureParameters, PAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected PAdESSignatureParameters getSignatureParameters() {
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
