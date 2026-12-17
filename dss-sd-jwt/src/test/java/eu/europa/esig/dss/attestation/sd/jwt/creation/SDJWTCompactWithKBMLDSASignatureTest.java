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
package eu.europa.esig.dss.attestation.sd.jwt.creation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.junit.jupiter.api.BeforeEach;

import eu.europa.esig.dss.diagnostic.AttestationWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.JWSSerializationType;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.validation.JAdESSignature;
import eu.europa.esig.dss.spi.signature.AdvancedSignature;

class SDJWTCompactWithKBMLDSASignatureTest extends AbstractSDJWTWithKBTestCreation {

    private SDJWTPayloadParameters payloadParameters;
    private JAdESSignatureParameters signatureParameters;

    private SDJWTKeyBindingParameters keyBindingParameters;
    private JAdESSignatureParameters keyBindingSignatureParameters;

    @BeforeEach
    void init() {
        payloadParameters = new SDJWTPayloadParameters();
        payloadParameters.setIssuer("https://issuer.example.com");
        payloadParameters.selectivelyDisclosable().setGivenName("John");
        payloadParameters.selectivelyDisclosable().setFamilyName("Doe");
        payloadParameters.setDeviceKey(getSigningCert().getPublicKey());

        signatureParameters = new JAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        signatureParameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        signatureParameters.setJwsSerializationType(JWSSerializationType.COMPACT_SERIALIZATION);
        signatureParameters.setX509Url("http://nowina.lu/pki-factory/good-cert");

        keyBindingSignatureParameters = new JAdESSignatureParameters();
        keyBindingSignatureParameters.setSigningCertificate(getSigningCert());
        keyBindingSignatureParameters.setCertificateChain(getCertificateChain());
        keyBindingSignatureParameters.setJwsSerializationType(JWSSerializationType.COMPACT_SERIALIZATION);
        keyBindingSignatureParameters.setIncludeKeyIdentifier(false);
        keyBindingSignatureParameters.setIncludeCertificateChain(false);

        keyBindingParameters = new SDJWTKeyBindingParameters();
        keyBindingParameters.setIssuanceTime(Date.from(new Date().toInstant().truncatedTo(ChronoUnit.SECONDS)));
        keyBindingParameters.setAudience("https://verifier.example.org");
        keyBindingParameters.setNonce("1234567890");
    }

    @Override
    protected SDJWTPayloadParameters getPayloadParameters() {
        return payloadParameters;
    }

    @Override
    protected JAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected JAdESSignatureParameters getKeyBindingSignatureParameters() {
        return keyBindingSignatureParameters;
    }

    @Override
    protected SDJWTKeyBindingParameters getKeyBindingParameters() {
        return keyBindingParameters;
    }

    @Override
    protected void checkAdvancedSignatures(List<AdvancedSignature> signatures) {
        super.checkAdvancedSignatures(signatures);

        List<AdvancedSignature> attestationSignatures = signatures.stream()
                .filter(signature -> !signature.isKeyBindingSignature())
                .collect(Collectors.toList());
        assertEquals(1, attestationSignatures.size());

        JAdESSignature signature = assertInstanceOf(JAdESSignature.class, attestationSignatures.get(0));
        Map<?, ?> cnf = assertInstanceOf(Map.class, signature.getJws().getDecodedPayload().get("cnf"));
        assertEquals(Collections.singleton("jwk"), cnf.keySet());
        Map<?, ?> jwk = assertInstanceOf(Map.class, cnf.get("jwk"));
        assertEquals(new HashSet<>(Arrays.asList("kty", "alg", "pub")), jwk.keySet());
        assertEquals("AKP", jwk.get("kty"));
        assertEquals("ML-DSA-87", jwk.get("alg"));

        String encodedPublicKey = assertInstanceOf(String.class, jwk.get("pub"));
        byte[] publicKeyBytes = Base64.getUrlDecoder().decode(encodedPublicKey);
        assertEquals(2592, publicKeyBytes.length);
        MLDSAPublicKey publicKey = assertInstanceOf(MLDSAPublicKey.class, payloadParameters.getDeviceKey());
        assertArrayEquals(publicKey.getPublicData(), publicKeyBytes);
        assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(publicKeyBytes), encodedPublicKey);
    }

    @Override
    protected void checkAttestationDigestMatchers(DiagnosticData diagnosticData) {
        super.checkAttestationDigestMatchers(diagnosticData);

        AttestationWrapper attestation = diagnosticData.getAttestations().get(0);
        List<XmlDigestMatcher> digestMatchers = attestation.getDigestMatchers();
        assertEquals(2, digestMatchers.size());

        boolean givenNameSDFound = false;
        boolean familyNameSDFound = false;
        for (XmlDigestMatcher xmlDigestMatcher : digestMatchers) {
            assertNotNull(xmlDigestMatcher.getDisclosableClaim());
            if ("given_name".equals(xmlDigestMatcher.getDisclosableClaim().getName())) {
                givenNameSDFound = true;
            } else if ("family_name".equals(xmlDigestMatcher.getDisclosableClaim().getName())) {
                familyNameSDFound = true;
            }
        }
        assertTrue(givenNameSDFound);
        assertTrue(familyNameSDFound);
    }

    @Override
    protected void checkClaims(final DiagnosticData diagnosticData) {
        super.checkClaims(diagnosticData);

        AttestationWrapper attestation = diagnosticData.getAttestations().get(0);
        assertEquals("https://issuer.example.com", attestation.getIssuer());
        assertEquals("John", attestation.getGivenName());
        assertEquals("Doe", attestation.getFamilyName());

        assertEquals(keyBindingParameters.getNonce(), attestation.getKeyBindingSignatureNonce());
        assertEquals(keyBindingParameters.getAudience(), attestation.getKeyBindingSignatureAudience());
        assertEquals(keyBindingParameters.getIssuanceTime().getTime(), attestation.getKeyBindingSignatureIssuanceTime().getTime());
        assertEquals(0, attestation.getOtherKeyBindingPayloadClaims().size());
    }

    @Override
    protected String getSigningAlias() {
        return ML_DSA_87_GOOD_USER;
    }

}
