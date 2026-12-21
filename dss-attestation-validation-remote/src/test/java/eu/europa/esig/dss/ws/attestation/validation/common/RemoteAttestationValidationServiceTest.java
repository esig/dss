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
package eu.europa.esig.dss.ws.attestation.validation.common;

import eu.europa.esig.dss.attestation.revocation.source.ExternalResourcesAttestationRevocationSource;
import eu.europa.esig.dss.diagnostic.AttestationWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.AttestationProfile;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.client.http.MemoryDataLoader;
import eu.europa.esig.dss.spi.policy.SignaturePolicyProvider;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.ws.attestation.validation.dto.AttestationToValidateDTO;
import eu.europa.esig.dss.ws.converter.RemoteDocumentConverter;
import eu.europa.esig.dss.ws.dto.RemoteDocument;
import eu.europa.esig.dss.ws.validation.dto.WSReportsDTO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RemoteAttestationValidationServiceTest {

    private RemoteAttestationValidationService validationService;

    @BeforeEach
    void init() {
        validationService = new RemoteAttestationValidationService();
        validationService.setVerifier(new CommonCertificateVerifier());
    }

    @Test
    void test(){
        RemoteDocument attestationPresentation = RemoteDocumentConverter.toRemoteDocument(new FileDocument("src/test/resources/sd-jwt-eaa.json"));
        AttestationToValidateDTO dto = new AttestationToValidateDTO(attestationPresentation);
        WSReportsDTO result = validationService.validateAttestation(dto);
        validateReports(result);
    }

    @Test
    void testWithRevocationSource(){
        RemoteDocument attestationPresentation = RemoteDocumentConverter.toRemoteDocument(new FileDocument("src/test/resources/sd-jwt-eaa.json"));
        AttestationToValidateDTO dto = new AttestationToValidateDTO(attestationPresentation);
        ExternalResourcesAttestationRevocationSource revocationSource = new ExternalResourcesAttestationRevocationSource(new FileDocument("src/test/resources/eaa-statuslist-jwt.json"));
        validationService.setAttestationRevocationSource(revocationSource);
        WSReportsDTO result = validationService.validateAttestation(dto);
        Reports reports = validateReports(result);

        DiagnosticData diagnosticData = reports.getDiagnosticData();
        assertEquals(1, diagnosticData.getAllAttestationRevocationTokens().size());
    }

    @Test
    void testWithSignaturePolicyDefaultFile() {
        RemoteDocument attestationPresentation = RemoteDocumentConverter.toRemoteDocument(new FileDocument("src/test/resources/sd-jwt-with-policy.json"));
        AttestationToValidateDTO dto = new AttestationToValidateDTO(attestationPresentation);

        WSReportsDTO result = validationService.validateAttestation(dto);
        assertNotNull(result.getDiagnosticData());
        assertNotNull(result.getDetailedReport());
        assertNotNull(result.getSimpleReport());
        assertNotNull(result.getValidationReport());

        Reports reports = new Reports(result.getDiagnosticData(), result.getDetailedReport(), result.getSimpleReport(), result.getValidationReport());
        DiagnosticData diagnosticData = reports.getDiagnosticData();

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertTrue(signature.isPolicyPresent());
        assertFalse(signature.isPolicyIdentified());
        assertFalse(signature.isPolicyDigestValid());
    }

    @Test
    void testWithSignaturePolicyLoaderFile(){
        RemoteDocument attestationPresentation = RemoteDocumentConverter.toRemoteDocument(new FileDocument("src/test/resources/sd-jwt-with-policy.json"));
        AttestationToValidateDTO dto = new AttestationToValidateDTO(attestationPresentation);

        SignaturePolicyProvider signaturePolicyProvider = new SignaturePolicyProvider();
        Map<String, byte[]> policyMap = new HashMap<>();
        policyMap.put("http://spuri.test", DSSUtils.toByteArray(new File("src/test/resources/signature-policy.der")));
        signaturePolicyProvider.setDataLoader(new MemoryDataLoader(policyMap));
        validationService.setSignaturePolicyProvider(signaturePolicyProvider);

        WSReportsDTO result = validationService.validateAttestation(dto);
        assertNotNull(result.getDiagnosticData());
        assertNotNull(result.getDetailedReport());
        assertNotNull(result.getSimpleReport());
        assertNotNull(result.getValidationReport());

        Reports reports = new Reports(result.getDiagnosticData(), result.getDetailedReport(), result.getSimpleReport(), result.getValidationReport());
        DiagnosticData diagnosticData = reports.getDiagnosticData();

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertTrue(signature.isPolicyPresent());
        assertTrue(signature.isPolicyIdentified());
        assertTrue(signature.isPolicyDigestValid());
    }

    private Reports validateReports(WSReportsDTO result) {
        assertNotNull(result.getDiagnosticData());
        assertNotNull(result.getDetailedReport());
        assertNotNull(result.getSimpleReport());
        assertNotNull(result.getValidationReport());

        assertEquals(1, result.getDiagnosticData().getAttestations().size());

        assertEquals(Indication.INDETERMINATE, result.getSimpleReport().getSignatureOrTimestampOrEvidenceRecord().get(0).getIndication());

        Reports reports = new Reports(result.getDiagnosticData(), result.getDetailedReport(), result.getSimpleReport(), result.getValidationReport());

        assertNotNull(reports);
        assertNotNull(reports.getDiagnosticData());
        assertNotNull(reports.getDetailedReport());
        assertNotNull(reports.getSimpleReport());

        DiagnosticData diagnosticData = reports.getDiagnosticData();
        AttestationWrapper attestation = diagnosticData.getAttestationById(diagnosticData.getFirstAttestationId());
        assertNotNull(attestation);
        assertEquals(AttestationProfile.SD_JWT_VC, attestation.getAttestationProfile());

        List<SignatureWrapper> attestationSignatures = attestation.getAttestationSignatures();
        assertEquals(1, attestationSignatures.size());
        SignatureWrapper signature = attestationSignatures.get(0);
        assertTrue(signature.isBLevelTechnicallyValid());

        return reports;
    }

}
