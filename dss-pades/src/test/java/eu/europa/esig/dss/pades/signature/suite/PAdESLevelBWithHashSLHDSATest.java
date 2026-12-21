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
import eu.europa.esig.dss.enumerations.SignaturePackaging;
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
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("slow")
class PAdESLevelBWithHashSLHDSATest extends AbstractPAdESTestSignature {

    private static final Map<SignatureAlgorithm, Collection<DigestAlgorithm>> allowedDigestAlgos = new HashMap<>();

    private DocumentSignatureService<PAdESSignatureParameters, PAdESTimestampParameters> service;
    private PAdESSignatureParameters signatureParameters;
    private DSSDocument documentToSign;

    private String signingAlias;

    static {
        List<DigestAlgorithm> digAlgo256b = Arrays.asList(DigestAlgorithm.SHA256, DigestAlgorithm.SHA384,
                DigestAlgorithm.SHA512, DigestAlgorithm.SHA3_256, DigestAlgorithm.SHA3_384, DigestAlgorithm.SHA3_512,
                DigestAlgorithm.SHAKE128_256, DigestAlgorithm.SHAKE256, DigestAlgorithm.SHAKE256_512);
        List<DigestAlgorithm> digAlgo384b = Arrays.asList(DigestAlgorithm.SHA384, DigestAlgorithm.SHA512,
                DigestAlgorithm.SHA3_384, DigestAlgorithm.SHA3_512, DigestAlgorithm.SHAKE256, DigestAlgorithm.SHAKE256_512);
        List<DigestAlgorithm> digAlgo512b = Arrays.asList(DigestAlgorithm.SHA512, DigestAlgorithm.SHA3_512,
                DigestAlgorithm.SHAKE256, DigestAlgorithm.SHAKE256_512);

        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_128F_SHA256, digAlgo256b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_128S_SHA256, digAlgo256b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_128F_SHAKE128, digAlgo256b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_128S_SHAKE128, digAlgo256b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_192F_SHA512, digAlgo384b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_192S_SHA512, digAlgo384b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_192F_SHAKE256, digAlgo384b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_192S_SHAKE256, digAlgo384b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_256F_SHA512, digAlgo512b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHA2_256S_SHA512, digAlgo512b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_256F_SHAKE256, digAlgo512b);
        allowedDigestAlgos.put(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_256S_SHAKE256, digAlgo512b);
    }

    private static Stream<Arguments> data() {
        List<Arguments> args = new ArrayList<>();
        for (DigestAlgorithm messageDigestAlgorithm : DigestAlgorithm.values()) {
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_128S_SHA256_GOOD_USER, DigestAlgorithm.SHA256, messageDigestAlgorithm, 110000));
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_128F_SHA256_GOOD_USER, DigestAlgorithm.SHA256, messageDigestAlgorithm, 120000));
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_192S_SHA512_GOOD_USER, DigestAlgorithm.SHA512, messageDigestAlgorithm, 120000));
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_192F_SHA512_GOOD_USER, DigestAlgorithm.SHA512, messageDigestAlgorithm, 140000));
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_256S_SHA512_GOOD_USER, DigestAlgorithm.SHA512, messageDigestAlgorithm, 140000));
            args.add(Arguments.of(HASH_SLH_DSA_SHA2_256F_SHA512_GOOD_USER, DigestAlgorithm.SHA512, messageDigestAlgorithm, 152000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_128S_SHAKE128_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 110000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_128F_SHAKE128_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 120000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_192S_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 120000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_192F_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 140000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_256S_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 140000));
            args.add(Arguments.of(HASH_SLH_DSA_SHAKE_256F_SHAKE256_GOOD_USER, DigestAlgorithm.SHAKE256_512, messageDigestAlgorithm, 152000));
        }
        return args.stream();
    }

    @ParameterizedTest(name = "Sign with HashSLH-DSA certificate with alias {0}. Digest : {1} - {2}")
    @MethodSource("data")
    void init(String signingAlias, DigestAlgorithm digestAlgorithm, DigestAlgorithm messageDigestAlgorithm, int contentSize) throws Exception {
        if (DigestAlgorithm.SHAKE128 == messageDigestAlgorithm || DigestAlgorithm.SHAKE256 == messageDigestAlgorithm) {
            // TODO : restrict use of these algorithms in PAdES
            return;
        }
        this.signingAlias = signingAlias;

        documentToSign = new InMemoryDocument(getClass().getResourceAsStream("/sample.pdf"));

        signatureParameters = new PAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
        signatureParameters.setDigestAlgorithm(digestAlgorithm);
        signatureParameters.setReferenceDigestAlgorithm(messageDigestAlgorithm);
        signatureParameters.setContentSize(contentSize);

        service = new PAdESService(getOfflineCertificateVerifier());

        SignatureAlgorithm signatureAlgorithm = signatureParameters.getSignatureAlgorithm();
        if (allowedDigestAlgos.get(signatureAlgorithm).contains(messageDigestAlgorithm)) {
            super.signAndVerify();

        } else {
            Exception exception = assertThrows(IllegalArgumentException.class, super::signAndVerify);
            assertEquals(String.format("%s requires a hash value that is at least twice the size of " +
                            "the hash function (RFC 9882). Found message digest algorithm : %s",
                    signatureAlgorithm.getName(), messageDigestAlgorithm.getName()), exception.getMessage());
        }
    }

    @Override
    protected void checkMessageDigestAlgorithm(DiagnosticData diagnosticData) {
        // SHAKE256 produces 512 bits of output when used as a message digest algorithm in the CMS.
        SignatureAlgorithm signatureAlgorithm = signatureParameters.getSignatureAlgorithm();
        DigestAlgorithm messageDigestAlgorithm = signatureParameters.getReferenceDigestAlgorithm();
        if (DigestAlgorithm.SHAKE256_512 == signatureAlgorithm.getDigestAlgorithm() && DigestAlgorithm.SHAKE256 == messageDigestAlgorithm) {
            messageDigestAlgorithm = DigestAlgorithm.SHAKE256_512;
        }

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertEquals(signatureParameters.getSignatureAlgorithm(), signature.getSignatureAlgorithm());
        assertEquals(EncryptionAlgorithm.HASH_SLH_DSA, signature.getEncryptionAlgorithm());
        assertEquals(signatureParameters.getSignatureAlgorithm().getDigestAlgorithm(), signature.getDigestAlgorithm());
        assertEquals(messageDigestAlgorithm, signature.getMessageDigest().getDigestMethod());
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
    protected void checkSignatureAlgorithm(final DiagnosticData diagnosticData) {
        super.checkSignatureAlgorithm(diagnosticData);

        for (SignatureWrapper signatureWrapper : diagnosticData.getSignatures()) {
            assertEquals(getSignatureParameters().getSignatureAlgorithm(), signatureWrapper.getSignatureAlgorithm());
        }
    }

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        super.checkBLevelValid(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertEquals(EncryptionAlgorithm.HASH_SLH_DSA, signature.getEncryptionAlgorithm());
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

}
