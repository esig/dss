package eu.europa.esig.dss.cades.signature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.stream.Stream;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.validationreport.jaxb.SignatureIdentifierType;
import eu.europa.esig.xmldsig.jaxb.DigestMethodType;

@Tag("slow")
class CAdESLevelBWithSLHDSATest extends AbstractCAdESTestSignature {

	private static final String HELLO_WORLD = "Hello World";

	private DocumentSignatureService<CAdESSignatureParameters, CAdESTimestampParameters> service;
	private CAdESSignatureParameters signatureParameters;
	private DSSDocument documentToSign;

    private String signingAlias;

    private static Stream<Arguments> data() {
        return Stream.of(
				Arguments.of(SLH_DSA_SHA2_128S_GOOD_USER, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256),
                Arguments.of(SLH_DSA_SHA2_128F_GOOD_USER, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256),
				Arguments.of(SLH_DSA_SHA2_192S_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHA2_192F_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHA2_256S_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHA2_256F_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHAKE_128S_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256),
				Arguments.of(SLH_DSA_SHAKE_128F_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256),
				Arguments.of(SLH_DSA_SHAKE_192S_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHAKE_192F_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHAKE_256S_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
				Arguments.of(SLH_DSA_SHAKE_256F_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512)
        );
    }

    @ParameterizedTest(name = "Sign with SLH-DSA certificate with alias {0}")
	@MethodSource("data")
	void init(String alias, DigestAlgorithm digestAlgorithm, DigestAlgorithm referenceDigestAlgorithm) {
        this.signingAlias = alias;

		documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes());

		signatureParameters = new CAdESSignatureParameters();
		signatureParameters.setSigningCertificate(getSigningCert());
		signatureParameters.setCertificateChain(getCertificateChain());
		signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
		signatureParameters.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(referenceDigestAlgorithm);

		service = new CAdESService(getOfflineCertificateVerifier());

		super.signAndVerify();
	}

	@Override
	protected void checkBLevelValid(DiagnosticData diagnosticData) {
		super.checkBLevelValid(diagnosticData);

		SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
		assertEquals(EncryptionAlgorithm.SLH_DSA, signature.getEncryptionAlgorithm());
	}

	@Override
	public void signAndVerify() {
		// skip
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
        }
    }

    @Override
	protected DocumentSignatureService<CAdESSignatureParameters, CAdESTimestampParameters> getService() {
		return service;
	}

	@Override
	protected CAdESSignatureParameters getSignatureParameters() {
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
