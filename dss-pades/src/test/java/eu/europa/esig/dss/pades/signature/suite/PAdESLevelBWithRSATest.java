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

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.PAdESTimestampParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.signature.DocumentSignatureService;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("slow")
class PAdESLevelBWithRSATest extends AbstractPAdESTestSignature {

    private DocumentSignatureService<PAdESSignatureParameters, PAdESTimestampParameters> service;
    private PAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private static Stream<Arguments> data() {

        List<Arguments> args = new ArrayList<>();

        DigestAlgorithm[] digestAlgos = DigestAlgorithm.values();
        for (DigestAlgorithm digest1 : digestAlgos) {
            if (!isShake(digest1)) {
                for (DigestAlgorithm digest2 : digestAlgos) {
                    if (SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSA, digest2) != null) {
                        args.add(Arguments.of(digest1, digest2, EncryptionAlgorithm.RSA));
                    }
                    if (isSha(digest1) && SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSASSA_PSS, digest2) != null) {
                        args.add(Arguments.of(digest1, digest2, EncryptionAlgorithm.RSASSA_PSS));
                    }
                }
            }
        }

        return args.stream();
    }

    private static boolean isShake(DigestAlgorithm digestAlgorithm) {
        // not supported for MessageDigest
        return DigestAlgorithm.SHAKE128 == digestAlgorithm || DigestAlgorithm.SHAKE256 == digestAlgorithm;
    }

    @ParameterizedTest(name = "Combination {index} of message-digest algorithm {0} + digest algorithm {1} + encryption algorithm {2}")
    @MethodSource("data")
    void init(DigestAlgorithm messageDigestAlgo, DigestAlgorithm digestAlgo, EncryptionAlgorithm encryptionAlgorithm) {
        documentToSign = new InMemoryDocument(getClass().getResourceAsStream("/sample.pdf"));

        signatureParameters = new PAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(digestAlgo);
        signatureParameters.setEncryptionAlgorithm(encryptionAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(messageDigestAlgo);

        service = new PAdESService(getOfflineCertificateVerifier());


        if (isSha(digestAlgo)) {
            super.signAndVerify();
        } else {
            if (digestAlgo == messageDigestAlgo) {
                super.signAndVerify();
            } else {
                Exception exception = assertThrows(IllegalArgumentException.class, super::signAndVerify);
                assertEquals(String.format("The message digest algorithm shall be the same as the one used within " +
                                "the signature algorithm %s. Found reference digest algorithm : %s",
                        SignatureAlgorithm.getAlgorithm(encryptionAlgorithm, digestAlgo).getName(), messageDigestAlgo.getName()), exception.getMessage());
            }
        }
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

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        super.checkBLevelValid(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertEquals(getSignatureParameters().getEncryptionAlgorithm(), signature.getEncryptionAlgorithm());
        assertEquals(getSignatureParameters().getDigestAlgorithm(), signature.getDigestAlgorithm());
        assertEquals(getSignatureParameters().getReferenceDigestAlgorithm(), signature.getMessageDigest().getDigestMethod());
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
        return GOOD_USER;
    }

}
