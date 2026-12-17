/**
 * DSS - Digital Signature Services
 * Copyright (C) 2015 European Commission, provided under the CEF programme
 * <p>
 * This file is part of the "DSS - Digital Signature Services" project.
 * <p>
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 * <p>
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 * <p>
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package eu.europa.esig.dss.pades.signature.suite;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.PAdESTimestampParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.simplereport.jaxb.XmlTimestamp;
import eu.europa.esig.dss.utils.Utils;

@Tag("slow")
class PAdESLevelLTAWithHashSLHDSATest extends AbstractPAdESTestSignature {

    private DocumentSignatureService<PAdESSignatureParameters, PAdESTimestampParameters> service;
    private PAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private String signingAlias;

    private static Stream<Arguments> data() {
        return Stream.of(
                Arguments.of(HASH_SLH_DSA_SHA2_128S_SHA256_GOOD_USER, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256, 120000),
                Arguments.of(HASH_SLH_DSA_SHA2_128F_SHA256_GOOD_USER, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256, 130000),
                Arguments.of(HASH_SLH_DSA_SHA2_192S_SHA512_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512, 130000),
                Arguments.of(HASH_SLH_DSA_SHA2_192F_SHA512_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512, 150000),
                Arguments.of(HASH_SLH_DSA_SHA2_256S_SHA512_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512, 150000),
                Arguments.of(HASH_SLH_DSA_SHA2_256F_SHA512_GOOD_USER, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512, 160000),
                Arguments.of(HASH_SLH_DSA_SHAKE_128S_SHAKE128_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256, 120000),
                Arguments.of(HASH_SLH_DSA_SHAKE_128F_SHAKE128_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256, 130000),
                Arguments.of(HASH_SLH_DSA_SHAKE_192S_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512, 130000),
                Arguments.of(HASH_SLH_DSA_SHAKE_192F_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512, 150000),
                Arguments.of(HASH_SLH_DSA_SHAKE_256S_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512, 150000),
                Arguments.of(HASH_SLH_DSA_SHAKE_256F_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512, 160000)
        );
    }

    @ParameterizedTest(name = "Sign with HashSLH-DSA certificate with alias {0}")
    @MethodSource("data")
    void init(String signingAlias, DigestAlgorithm digestAlgorithm, DigestAlgorithm referenceDigestAlgorithm, int contentSize) throws Exception {
        this.signingAlias = signingAlias;

        documentToSign = new InMemoryDocument(getClass().getResourceAsStream("/sample.pdf"));

        signatureParameters = new PAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_LTA);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(referenceDigestAlgorithm);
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
    protected void verifySimpleReport(SimpleReport simpleReport) {
        super.verifySimpleReport(simpleReport);

        List<XmlTimestamp> signatureTimestamps = simpleReport.getSignatureTimestamps(simpleReport.getFirstSignatureId());
        assertTrue(Utils.isCollectionNotEmpty(signatureTimestamps));
        for (XmlTimestamp timestamp : signatureTimestamps) {
            assertEquals(Indication.PASSED, simpleReport.getIndication(timestamp.getId()));
        }

        if (Objects.equals(this.signingAlias, HASH_SLH_DSA_SHA2_128S_SHA256_GOOD_USER)
                || Objects.equals(this.signingAlias, HASH_SLH_DSA_SHA2_128F_SHA256_GOOD_USER)
                || Objects.equals(this.signingAlias, HASH_SLH_DSA_SHAKE_128S_SHAKE128_GOOD_USER)
                || Objects.equals(this.signingAlias, HASH_SLH_DSA_SHAKE_128F_SHAKE128_GOOD_USER)) {
            // These algorithms are not supported by the crypto suite
            assertEquals(Indication.INDETERMINATE, simpleReport.getIndication(simpleReport.getFirstSignatureId()));
            assertEquals(SubIndication.CRYPTO_CONSTRAINTS_FAILURE_NO_POE, simpleReport.getSubIndication(simpleReport.getFirstSignatureId()));
        } else {
            assertEquals(Indication.TOTAL_PASSED, simpleReport.getIndication(simpleReport.getFirstSignatureId()));
        }
    }

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        super.checkBLevelValid(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertEquals(EncryptionAlgorithm.HASH_SLH_DSA, signature.getEncryptionAlgorithm());
    }
}
