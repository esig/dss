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
package eu.europa.esig.dss.cbades.signature;

import eu.europa.ec.digit.cddl4j.cbor.CBORValue;
import eu.europa.esig.dss.cbades.COSEHeaderParameter;
import eu.europa.esig.dss.cbades.COSEProtectedHeader;
import eu.europa.esig.dss.cbades.validation.CBAdESSignature;
import eu.europa.esig.dss.cbades.validation.COSEDocumentAnalyzer;
import eu.europa.esig.dss.diagnostic.CertificateRefWrapper;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.COSEStructureType;
import eu.europa.esig.dss.enumerations.CertificateThumbprints;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.signature.AdvancedSignature;
import eu.europa.esig.dss.utils.Utils;
import org.junit.jupiter.api.BeforeEach;

import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CBAdESLevelBCoseSignDoubleSigIncludeNoCertThumbprintsTest extends AbstractCBAdESTestSignature {

    private static final DSSDocument ORIGINAL_DOCUMENT = new InMemoryDocument("Hello world!".getBytes());

    private CBAdESService service;
    private DSSDocument documentToSign;
    private CBAdESSignatureParameters signatureParameters;

    private String signingAlias;

    @BeforeEach
    void init() throws Exception {
        service = new CBAdESService(getOfflineCertificateVerifier());
        documentToSign = ORIGINAL_DOCUMENT;
    }

    @Override
    protected DSSDocument sign() {
        signingAlias = GOOD_USER;
        signatureParameters = initSignatureParameters();
        DSSDocument signedDocument = super.sign();

        documentToSign = signedDocument;

        signingAlias = ECDSA_USER;
        signatureParameters = initSignatureParameters();
        signedDocument = super.sign();

        documentToSign = ORIGINAL_DOCUMENT;
        return signedDocument;
    }

    private CBAdESSignatureParameters initSignatureParameters() {
        CBAdESSignatureParameters signatureParameters = new CBAdESSignatureParameters();
        signatureParameters.bLevel().setSigningDate(new Date());
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.CB_AdES_BASELINE_B);
        signatureParameters.setCoseStructureType(COSEStructureType.COSE_SIGN);
        signatureParameters.setTagged(false);
        signatureParameters.setCertificateThumbprints(CertificateThumbprints.NONE);
        signatureParameters.setIncludeKeyIdentifier(false);
        return signatureParameters;
    }

    @Override
    protected void onDocumentSigned(byte[] byteArray) {
        super.onDocumentSigned(byteArray);

        COSEDocumentAnalyzer analyzer = new COSEDocumentAnalyzer(new InMemoryDocument(byteArray));
        List<AdvancedSignature> signatures = analyzer.getSignatures();
        assertEquals(2, signatures.size());

        for (AdvancedSignature signature : signatures) {
            CBAdESSignature cbAdesSignature = (CBAdESSignature) signature;
            COSEProtectedHeader protectedHeader = cbAdesSignature.getCoseSignature().getSignerProtectedHeader();
            assertNotNull(protectedHeader);

            CBORValue x5t = protectedHeader.getHeader(COSEHeaderParameter.X5T.cbor());
            assertNull(x5t);

            CBORValue x5ts = protectedHeader.getHeader(COSEHeaderParameter.X5TS.cbor());
            assertNull(x5ts);

            CBORValue x5chain = protectedHeader.getHeader(COSEHeaderParameter.X5CHAIN.cbor());
            assertNotNull(x5chain);
            assertTrue(x5chain.isArray());
            assertEquals(2, x5chain.size());
        }
    }

    @Override
    protected void checkNumberOfSignatures(DiagnosticData diagnosticData) {
        assertEquals(2, Utils.collectionSize(diagnosticData.getSignatureIdList()));
    }

    @Override
    protected void checkSigningCertificateValue(DiagnosticData diagnosticData) {
        for (SignatureWrapper signature : diagnosticData.getSignatures()) {
            assertFalse(signature.isSigningCertificateIdentified());
            assertFalse(signature.isSigningCertificateReferencePresent());

            CertificateRefWrapper signingCertificateReference = signature.getSigningCertificateReference();
            assertNull(signingCertificateReference);

            CertificateWrapper signingCertificate = signature.getSigningCertificate();
            assertNotNull(signingCertificate);
        }
    }

    @Override
    protected void checkEncryptionAlgorithm(DiagnosticData diagnosticData) {
        // skip
    }

    @Override
    protected void checkSigningDate(DiagnosticData diagnosticData) {
        // skip
    }

    @Override
    protected void verifySimpleReport(SimpleReport simpleReport) {
        // skip
    }

    @Override
    protected DSSDocument getDocumentToSign() {
        return documentToSign;
    }

    @Override
    protected CBAdESService getService() {
        return service;
    }

    @Override
    protected CBAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected String getSigningAlias() {
        return signingAlias;
    }

}
