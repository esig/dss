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
package eu.europa.esig.dss.xades.validation;

import eu.europa.esig.dss.diagnostic.CertificateRevocationWrapper;
import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.RevocationWrapper;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.RevocationOrigin;
import eu.europa.esig.dss.enumerations.RevocationType;
import eu.europa.esig.dss.enumerations.TokenExtractionStrategy;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.x509.revocation.ocsp.OCSP;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import eu.europa.esig.dss.spi.x509.CertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.RevocationSource;
import eu.europa.esig.dss.spi.x509.revocation.ocsp.ExternalResourcesOCSPSource;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.SignedDocumentValidator;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class XAdESLTAWithValidOCSPCertValidityTest extends AbstractXAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new FileDocument("src/test/resources/validation/xades-lta-valid.xml");
    }

    @Override
    protected CertificateSource getTrustedCertificateSource() {
        CommonTrustedCertificateSource certificateSource = new CommonTrustedCertificateSource();
        certificateSource.addCertificate(DSSUtils.loadCertificateFromBase64EncodedString("MIIEITCCAwmgAwIBAgICBLAwDQYJKoZIhvcNAQENBQAwUDETMBEGA1UEAwwKZWUtcm9vdC1jYTEZMBcGA1UECgwQTm93aW5hIFNvbHV0aW9uczERMA8GA1UECwwIUEtJLVRFU1QxCzAJBgNVBAYTAkxVMB4XDTI2MDEwMjA4MTYxMFoXDTI3MTEwMjA4MTYxMFowUTEUMBIGA1UEAwwLZWUtZ29vZC10c2ExGTAXBgNVBAoMEE5vd2luYSBTb2x1dGlvbnMxETAPBgNVBAsMCFBLSS1URVNUMQswCQYDVQQGEwJMVTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANS1UDyayXKeKPIKg+UG9LB7P/2MW0o45NXxnuQWay4oaCm7ccWhJutQYVt2MNdXYfvXkjccxhSjLtV2mfrlfAahePHWg3iqUrl0EisVC8AMVVjRr8uchAKfE8Ak18RNHCwqBJgt/wg7kbcivcZGqalfcmbdXJtAk20jOv1XjFe93twcwpytN20qj2KLKgG/7d4fY5VO9u6hmHHMqfKsEEj+jtEndo/vMnjaKjNheKRMroDyurtjU2TkXFvDYDX3qGHcJ8VbB7VsgCiw3qOIfRFAbQ0gvM9f6iH13G7ItMrWAPFd6IyaXJlnYvzSUwkZQOHbKWlzmlGbMNZoTZqkpvECAwEAAaOCAQIwgf8wDgYDVR0PAQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMEQGA1UdHwQ9MDswOaA3oDWGM2h0dHA6Ly9kc3Mubm93aW5hLmx1L3BraS1mYWN0b3J5L2NybC9lZS1yb290LWNhLmNybDBPBggrBgEFBQcBAQRDMEEwPwYIKwYBBQUHMAKGM2h0dHA6Ly9kc3Mubm93aW5hLmx1L3BraS1mYWN0b3J5L2NydC9lZS1yb290LWNhLmNydDAfBgNVHSMEGDAWgBSPE/vk0xDhIGPcKRCy+utv67WXuTAdBgNVHQ4EFgQUcAbtllSyKPua2ug1JVp/uhnJYiQwDQYJKoZIhvcNAQENBQADggEBABokTpzYlM1bSyoBld2WZpBPXuG4aoY5gHj21AoUU1Jm1ZNtoxEhn1m6hO7lVF+pyvLuBUTCcc5dJQ1O2BgvG9stoNgPFFQLA2OsIbrtltjgmKRvfbkW+0c/eRiRBJTDKjDecVL0wEwk3Qp3Z/7nUF6VB0+Lc4LrRS44nEY254P26s7MECwJuTObToofxE1Z1Tflbw3zCqizpYa9Ml9NzrqTbzzXLJxQcZQOHkfpqXG2b/xbFAd/wPxjEWRGNyJXcw07MujaqqiCo7rkeDqDdp5Kv1pbsyszKwu9cIv0Od0wmPzuhJejF6mETEfe4NOs0HWUos+H5KcefjTXaQV3yA8="));
        certificateSource.addCertificate(DSSUtils.loadCertificateFromBase64EncodedString("MIIDeDCCAmCgAwIBAgIBATANBgkqhkiG9w0BAQ0FADBNMRAwDgYDVQQDDAdyb290LWNhMRkwFwYDVQQKDBBOb3dpbmEgU29sdXRpb25zMREwDwYDVQQLDAhQS0ktVEVTVDELMAkGA1UEBhMCTFUwHhcNMjUxMjAyMDgxNjA3WhcNMjcxMjAyMDgxNjA3WjBNMRAwDgYDVQQDDAdyb290LWNhMRkwFwYDVQQKDBBOb3dpbmEgU29sdXRpb25zMREwDwYDVQQLDAhQS0ktVEVTVDELMAkGA1UEBhMCTFUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCxsnF7DJbMNphpqUYNXQqenoP9PP8S2zoUz+Q+0TDq/8dJfp9nrWfNPxp+o5c6WqFx/NcVh+8UU63MWzhwVRH1gqZm42Sq5YgJb9kDBIsPCEnnL0uSeAg38m6tkzHwq4X+hVySY0R4SpVxr3D5rmNvRvAWESZFVWY9/3sM5dmgq8uAn8/e16MyHjZ750JWfe+fgNlL+gtr4iHJv7oRm557zjpz/1c84D3AMatOeb4KZ9aXt8xEuSY39VsPP+CU9Dd4K00SSOjurmqo2fHdr0JNqUVCYhGxBo9bmx5+VKCSpzs/icq6ohj+U1ZxY67pOYRdSgolGWaH00KAhwnD/fUpAgMBAAGjYzBhMA4GA1UdDwEB/wQEAwIBBjAfBgNVHSMEGDAWgBRfouGH+JghHbyIWo3Be1TS0r2Z5TAdBgNVHQ4EFgQUX6Lhh/iYIR28iFqNwXtU0tK9meUwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQ0FAAOCAQEAnJrQkCaIk9XhzUaP58o89ZLH0x0x0lQ5EHPbYc2cWGTmW6AUdVIfHDZ67lKuie/HiafmhDKz5Tj06CFyCmPRYpSGtb4z4QTxQcyl1OxAXWGY104KiRXQicnuxn836gOTLFv33pN9GH5p2Sv9gQCfGdBgvDdXCdO7DvbJRahk6z7OPkYx+btSWN/TXStyPtgOiIuoXc5cvfPvS01VGTYNreseqPHMk33a8pL9X6U7qXlrLmx/RlFRfvFs8l/j7QQ4iZ/qcYeNWQuI0EF4wMZkrPyHPIGcIO915TYWaZA5yErjVEvdzfBqlmM5pAu0BTfLQ7C1ri3Ti3RmELwFIAlxAQ=="));
        return certificateSource;
    }

    @Override
    protected SignedDocumentValidator getValidator(DSSDocument signedDocument) {
        SignedDocumentValidator validator = super.getValidator(signedDocument);
        CertificateVerifier certificateVerifier = getOfflineCertificateVerifier();
        certificateVerifier.setOcspSource(getOCSPSource());
        validator.setCertificateVerifier(certificateVerifier);
        validator.setTokenExtractionStrategy(TokenExtractionStrategy.EXTRACT_CERTIFICATES_AND_REVOCATION_DATA);

        return validator;
    }

    private RevocationSource<OCSP> getOCSPSource() {
        DSSDocument ocspResponse = new InMemoryDocument(Utils.fromBase64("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"));
        return new ExternalResourcesOCSPSource(ocspResponse);
    }

    @Override
    protected void checkRevocationData(DiagnosticData diagnosticData) {
        super.checkRevocationData(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        CertificateWrapper signingCertificate = signature.getSigningCertificate();
        assertNotNull(signingCertificate);

        List<CertificateRevocationWrapper> revocationData = signingCertificate.getCertificateRevocationData();
        assertEquals(1, revocationData.size());

        boolean embeddedOCSPFound = false;
        for (RevocationWrapper revocationWrapper : revocationData) {
            assertEquals(RevocationType.OCSP, revocationWrapper.getRevocationType());

            if (RevocationOrigin.INPUT_DOCUMENT.equals(revocationWrapper.getOrigin())) {
                embeddedOCSPFound = true;
            }
        }
        assertTrue(embeddedOCSPFound);
    }

}
