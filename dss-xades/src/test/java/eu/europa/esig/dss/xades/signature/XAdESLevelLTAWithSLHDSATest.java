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
package eu.europa.esig.dss.xades.signature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.simplereport.jaxb.XmlTimestamp;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;

@Tag("enableDraftUsage")
@Tag("slow")
class XAdESLevelLTAWithSLHDSATest extends AbstractXAdESTestSignature {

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
        return Stream.of(
                Arguments.of(SLH_DSA_SHA2_128S_GOOD_USER, false, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256),
                Arguments.of(SLH_DSA_SHA2_128F_GOOD_USER, false, DigestAlgorithm.SHA256, DigestAlgorithm.SHA256),
                Arguments.of(SLH_DSA_SHA2_192S_GOOD_USER, false, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHA2_192F_GOOD_USER, false, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHA2_256S_GOOD_USER, false, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHA2_256F_GOOD_USER, false, DigestAlgorithm.SHA512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHAKE_128S_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256),
                Arguments.of(SLH_DSA_SHAKE_128F_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA256),
                Arguments.of(SLH_DSA_SHAKE_192S_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHAKE_192F_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHAKE_256S_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512),
                Arguments.of(SLH_DSA_SHAKE_256F_GOOD_USER, true, DigestAlgorithm.SHAKE256_512, DigestAlgorithm.SHA512)
        );
    }

    @ParameterizedTest(name = "Sign with SLH-DSA certificate with alias {0}")
    @MethodSource("data")
    void init(String alias, boolean isSLHDSASHAKE, DigestAlgorithm digestAlgorithm, DigestAlgorithm referenceDigestAlgorithm) {
        this.signingAlias = alias;

        documentToSign = new InMemoryDocument(HELLO_WORLD.getBytes());
        signatureParameters = new XAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_LTA);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(referenceDigestAlgorithm);

        service = new XAdESService(getCompleteCertificateVerifier());
        if (isSLHDSASHAKE) {
            service.setTspSource(getSLHDSASHAKEGoodTsa());
        } else {
            service.setTspSource(getSLHDSASHA2GoodTsa());
        }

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

            if (Objects.equals(this.signingAlias, SLH_DSA_SHA2_128S_GOOD_USER)
                || Objects.equals(this.signingAlias, SLH_DSA_SHA2_128F_GOOD_USER)
                || Objects.equals(this.signingAlias, SLH_DSA_SHAKE_128S_GOOD_USER)
                || Objects.equals(this.signingAlias, SLH_DSA_SHAKE_128F_GOOD_USER)) {
                // These algorithms are not supported by the crypto suite
                assertEquals(Indication.INDETERMINATE, simpleReport.getIndication(simpleReport.getFirstSignatureId()));
                assertEquals(SubIndication.CRYPTO_CONSTRAINTS_FAILURE_NO_POE, simpleReport.getSubIndication(simpleReport.getFirstSignatureId()));
            } else {
                assertEquals(Indication.TOTAL_PASSED, simpleReport.getIndication(simpleReport.getFirstSignatureId()));
            }
        }
}
