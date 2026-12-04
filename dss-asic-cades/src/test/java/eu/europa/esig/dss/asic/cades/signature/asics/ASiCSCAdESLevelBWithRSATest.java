package eu.europa.esig.dss.asic.cades.signature.asics;

import eu.europa.esig.dss.asic.cades.ASiCWithCAdESSignatureParameters;
import eu.europa.esig.dss.asic.cades.ASiCWithCAdESTimestampParameters;
import eu.europa.esig.dss.asic.cades.signature.ASiCWithCAdESService;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.utils.Utils;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

@Tag("slow")
class ASiCSCAdESLevelBWithRSATest extends AbstractASiCSCAdESTestSignature {

    private DocumentSignatureService<ASiCWithCAdESSignatureParameters, ASiCWithCAdESTimestampParameters> service;
    private ASiCWithCAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private static Stream<Arguments> data() {

        List<Arguments> args = new ArrayList<>();

        for (DigestAlgorithm digestAlgo : DigestAlgorithm.values()) {
            if (isSha(digestAlgo) && SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSA, digestAlgo) != null) {
                for (DigestAlgorithm digestRef : DigestAlgorithm.values()) {
                    if (Utils.isStringNotBlank(digestRef.getUri())) {
                        args.add(Arguments.of(digestAlgo, digestRef));
                    }
                }
            }
        }

        return args.stream();
    }

    private static boolean isSha(DigestAlgorithm digestAlgorithm) {
        switch (digestAlgorithm) {
            case SHA224:
            case SHA256:
            case SHA384:
            case SHA512:
            case SHA3_224:
            case SHA3_256:
            case SHA3_384:
            case SHA3_512:
                return true;
            default:
                return false;
        }
    }

    @ParameterizedTest(name = "Combination {index} of RSA with {0} and reference digest algorithm {1}")
    @MethodSource("data")
    void init(DigestAlgorithm digestAlgo, DigestAlgorithm referenceDigestAlgorithm) {
        documentToSign = new InMemoryDocument("Hello World !".getBytes(), "test.text");

        signatureParameters = new ASiCWithCAdESSignatureParameters();
        signatureParameters.aSiC().setContainerType(ASiCContainerType.ASiC_S);
        signatureParameters.bLevel().setSigningDate(new Date());
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(digestAlgo);
        signatureParameters.setReferenceDigestAlgorithm(referenceDigestAlgorithm);

        service = new ASiCWithCAdESService(getOfflineCertificateVerifier());

        super.signAndVerify();
    }

    @Override
    public void signAndVerify() {
        // skip global test
    }

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        super.checkBLevelValid(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertEquals(EncryptionAlgorithm.RSA, signature.getEncryptionAlgorithm());
        assertEquals(getSignatureParameters().getDigestAlgorithm(), signature.getDigestAlgorithm());
        for (XmlDigestMatcher xmlDigestMatcher : signature.getDigestMatchers()) {
            assertEquals(getSignatureParameters().getReferenceDigestAlgorithm(), xmlDigestMatcher.getDigestMethod());
        }
    }

    @Override
    protected String getSigningAlias() {
        return GOOD_USER;
    }

    @Override
    protected DocumentSignatureService<ASiCWithCAdESSignatureParameters, ASiCWithCAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected ASiCWithCAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected DSSDocument getDocumentToSign() {
        return documentToSign;
    }

}
