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

import eu.europa.esig.dss.diagnostic.CertificateRefWrapper;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.COSEStructureType;
import eu.europa.esig.dss.enumerations.CertificateThumbprints;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.CounterSignatureService;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.signature.AdvancedSignature;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CBAdESLevelBCoseSignCounterSignConsequentlyTest extends AbstractCBAdESCounterSignatureTest {

    private static final DSSDocument ORIGINAL_DOCUMENT = new InMemoryDocument("Hello world!".getBytes());

    private CBAdESService service;
    private DSSDocument documentToSign;

    private CBAdESSignatureParameters signatureParameters;
    private CBAdESCounterSignatureParameters counterSignatureParameters;

    private String signingAlias;

    @BeforeEach
    void init() throws Exception {
        service = new CBAdESService(getOfflineCertificateVerifier());
        documentToSign = ORIGINAL_DOCUMENT;
    }

    private CBAdESSignatureParameters initSignatureParameters() {
        CBAdESSignatureParameters signatureParameters = new CBAdESSignatureParameters();
        signatureParameters.bLevel().setSigningDate(new Date());
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.CB_AdES_BASELINE_B);
        signatureParameters.setCoseStructureType(COSEStructureType.COSE_SIGN);
        signatureParameters.setCertificateThumbprints(CertificateThumbprints.NONE);
        signatureParameters.setIncludeKeyIdentifier(false);
        return signatureParameters;
    }

    private CBAdESCounterSignatureParameters initCounterSignatureParameters() {
        counterSignatureParameters = new CBAdESCounterSignatureParameters();
        counterSignatureParameters.bLevel().setSigningDate(new Date());
        counterSignatureParameters.setSigningCertificate(getSigningCert());
        counterSignatureParameters.setCertificateChain(getCertificateChain());
        counterSignatureParameters.setSignatureLevel(SignatureLevel.CB_AdES_BASELINE_B);
        counterSignatureParameters.setCertificateThumbprints(CertificateThumbprints.NONE);
        counterSignatureParameters.setIncludeKeyIdentifier(false);
        return counterSignatureParameters;
    }

    @Override
    protected SignedDocumentValidator getValidator(DSSDocument signedDocument) {
        SignedDocumentValidator validator = super.getValidator(signedDocument);
        validator.setCertificateVerifier(getCompleteCertificateVerifier());
        return validator;
    }

    @Override
    protected CBAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected CBAdESCounterSignatureParameters getCounterSignatureParameters() {
        return counterSignatureParameters;
    }

    @Test
    @Override
    public void signAndVerify() {
        signingAlias = GOOD_USER;
        signatureParameters = initSignatureParameters();

        DSSDocument signedDocument = sign();

        signingAlias = EE_GOOD_USER;
        documentToSign = signedDocument;

        Calendar calendar = Calendar.getInstance();
        calendar.add(Calendar.SECOND, 1);
        signatureParameters = initSignatureParameters();
        signatureParameters.bLevel().setSigningDate(calendar.getTime());

        DSSDocument doubleSigned = sign();
        documentToSign = doubleSigned;

        List<String> signatureIds = getSignatureIds(documentToSign);
        assertEquals(2, signatureIds.size());

        calendar.add(Calendar.SECOND, 1);
        counterSignatureParameters = initCounterSignatureParameters();
        counterSignatureParameters.bLevel().setSigningDate(calendar.getTime());

        DSSDocument counterSigned = counterSign(documentToSign, signatureIds.get(0));

        signingAlias = GOOD_USER;
        documentToSign = counterSigned;

        calendar.add(Calendar.SECOND, 1);
        counterSignatureParameters = initCounterSignatureParameters();
        counterSignatureParameters.bLevel().setSigningDate(calendar.getTime());

        counterSigned = counterSign(documentToSign, signatureIds.get(1));

        documentToSign = ORIGINAL_DOCUMENT;
        verify(counterSigned);
    }

    private List<String> getSignatureIds(DSSDocument signedDocument) {
        SignedDocumentValidator validator = getValidator(signedDocument);
        List<AdvancedSignature> signatures = validator.getSignatures();
        assertTrue(Utils.isCollectionNotEmpty(signatures));
        return signatures.stream().map(AdvancedSignature::getId).collect(Collectors.toList());
    }

    @Override
    protected void checkAdvancedSignatures(List<AdvancedSignature> signatures) {
        assertEquals(2, Utils.collectionSize(signatures));

        int masterSignatureCounter = 0;
        int counterSignatureCounter = 0;
        for (AdvancedSignature advancedSignature : signatures) {
            assertFalse(advancedSignature.isCounterSignature());
            List<AdvancedSignature> counterSignatures = advancedSignature.getCounterSignatures();
            assertEquals(1, counterSignatures.size());
            for (AdvancedSignature counterSignature : counterSignatures) {
                assertTrue(Utils.isCollectionEmpty(counterSignature.getCounterSignatures()));
                ++counterSignatureCounter;
            }
            ++masterSignatureCounter;
        }
        assertEquals(2, masterSignatureCounter);
        assertEquals(2, counterSignatureCounter);
    }

    @Override
    protected void checkNumberOfSignatures(DiagnosticData diagnosticData) {
        assertEquals(4, Utils.collectionSize(diagnosticData.getSignatureIdList()));

        int masterSignatureCounter = 0;
        int counterSignatureCounter = 0;
        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            if (signatureWrapper.isCounterSignature()) {
                assertTrue(Utils.isCollectionEmpty(diagnosticData.getAllCounterSignaturesForMasterSignature(signatureWrapper)));
                ++counterSignatureCounter;
            } else {
                assertFalse(Utils.isCollectionEmpty(diagnosticData.getAllCounterSignaturesForMasterSignature(signatureWrapper)));
                ++masterSignatureCounter;
            }
        }
        assertEquals(2, masterSignatureCounter);
        assertEquals(2, counterSignatureCounter);
    }

    @Override
    protected void checkSigningCertificateValue(DiagnosticData diagnosticData) {
        for (SignatureWrapper signature : diagnosticData.getSignatures()) {
            assertNotNull(signature);

            assertFalse(signature.isSigningCertificateIdentified());
            assertFalse(signature.isSigningCertificateReferencePresent());

            CertificateRefWrapper signingCertificateReference = signature.getSigningCertificateReference();
            assertNull(signingCertificateReference);

            CertificateWrapper signingCertificate = signature.getSigningCertificate();
            assertNotNull(signingCertificate);
        }
    }

    @Override
    protected void verifySimpleReport(SimpleReport simpleReport) {
        List<String> signatureIdList = simpleReport.getSignatureIdList();
        assertEquals(4, signatureIdList.size());
        for (String sigId : signatureIdList) {
            assertEquals(Indication.TOTAL_PASSED, simpleReport.getIndication(sigId));
        }
    }

    @Override
    protected void checkSigningDate(DiagnosticData diagnosticData) {
        // skip
    }

    @Override
    protected DSSDocument getDocumentToSign() {
        return documentToSign;
    }

    @Override
    protected DocumentSignatureService<CBAdESSignatureParameters, CBAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected CounterSignatureService<CBAdESCounterSignatureParameters> getCounterSignatureService() {
        return service;
    }

    @Override
    protected String getSigningAlias() {
        return signingAlias;
    }

}
