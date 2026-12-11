package eu.europa.esig.dss.jades.signature;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.JWSSerializationType;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.jades.DSSJsonUtils;
import eu.europa.esig.dss.jades.JAdESDigestAlgorithmIdentifierType;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.JAdESTimestampParameters;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import org.jose4j.jwx.CompactSerializer;
import org.junit.jupiter.api.BeforeEach;

import java.io.File;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JAdESWithIANAHashAlgoIdTest extends AbstractJAdESTestSignature {

    private DocumentSignatureService<JAdESSignatureParameters, JAdESTimestampParameters> service;
    private JAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    @BeforeEach
    void init() throws Exception {
        documentToSign = new FileDocument(new File("src/test/resources/sample.json"));

        signatureParameters = new JAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        signatureParameters.setJwsSerializationType(JWSSerializationType.COMPACT_SERIALIZATION);
        signatureParameters.setSigningCertificateDigestMethod(DigestAlgorithm.SHA224);
        signatureParameters.setDigestAlgorithmIdentifierType(JAdESDigestAlgorithmIdentifierType.IANA);

        service = new JAdESService(getOfflineCertificateVerifier());
    }

    @Override
    protected DSSDocument sign() {
        Exception exception = assertThrows(IllegalArgumentException.class, super::sign);
        assertEquals("Unsupported hash algorithm for JAdES : SHA224", exception.getMessage());
        signatureParameters.setSigningCertificateDigestMethod(DigestAlgorithm.SHA512);
        return super.sign();
    }

    @SuppressWarnings("unchecked")
    @Override
    protected void onDocumentSigned(byte[] byteArray) {
        super.onDocumentSigned(byteArray);

        String[] parts = CompactSerializer.deserialize(new String(byteArray));
        String protectedHeader = parts[0];
        assertTrue(DSSJsonUtils.isBase64UrlEncoded(protectedHeader));

        String jsonString = new String(DSSJsonUtils.fromBase64Url(protectedHeader));
        Map<String, Object> protectedHeaderMap = DSSJsonUtils.parseJsonStringToMap(jsonString);
        Object x5tNo = protectedHeaderMap.get("x5t#o");
        assertNotNull(x5tNo);

        Map<String, Object> x5tNoMap = (Map<String, Object>) x5tNo;
        String digAlg = (String) x5tNoMap.get("digAlg");
        assertEquals("sha-512", digAlg);
        assertTrue(DSSJsonUtils.isBase64UrlEncoded((String) x5tNoMap.get("digVal")));
    }

    @Override
    protected DocumentSignatureService<JAdESSignatureParameters, JAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected JAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected DSSDocument getDocumentToSign() {
        return documentToSign;
    }

    @Override
    protected String getSigningAlias() {
        return GOOD_USER;
    }

}
