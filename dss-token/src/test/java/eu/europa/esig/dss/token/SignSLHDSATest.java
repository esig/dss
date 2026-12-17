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
package eu.europa.esig.dss.token;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStore.PasswordProtection;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.stream.Stream;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSSecurityProvider;

class SignSLHDSATest {

    static {
        DSSSecurityProvider.initSystemProviders();
    }

    private static final Logger LOG = LoggerFactory.getLogger(SignSLHDSATest.class);

    static Stream<Arguments> getSLHDSAAlgorithms() {
        return Stream.of(
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_128S, 7856),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_128F, 17088),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_192S, 16224),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_192F, 35664),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_256S, 29792),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHA2_256F, 49856),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_128S, 7856),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_128F, 17088),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_192S, 16224),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_192F, 35664),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_256S, 29792),
                Arguments.of(SignatureAlgorithm.SLH_DSA_SHAKE_256F, 49856));
    }

    @ParameterizedTest(name = "test sign {0}")
    @MethodSource("getSLHDSAAlgorithms")
    void testSign(SignatureAlgorithm signatureAlgorithm, int expectedLength) throws Exception {
        PasswordProtection password = new PasswordProtection("test".toCharArray());
        try (Pkcs12SignatureToken signatureToken = createPkcs12Token(signatureAlgorithm, password)) {
            List<DSSPrivateKeyEntry> keys = signatureToken.getKeys();
            KSPrivateKeyEntry entry = (KSPrivateKeyEntry) keys.get(0);

            ToBeSigned toBeSigned = new ToBeSigned("Hello world".getBytes(StandardCharsets.UTF_8));

            SignatureValue signValue = signatureToken.sign(toBeSigned, signatureAlgorithm, entry);
            assertNotNull(signValue.getAlgorithm());
            assertEquals(expectedLength, signValue.getValue().length);
            LOG.info("Sig value : {}", Base64.getEncoder().encodeToString(signValue.getValue()));

            try {
                Signature sig = Signature.getInstance(
                        signValue.getAlgorithm().getJCEId());
                sig.initVerify(entry.getCertificate().getPublicKey());
                sig.update(toBeSigned.getBytes());
                assertTrue(sig.verify(signValue.getValue()));
            } catch (GeneralSecurityException e) {
                Assertions.fail(e.getMessage());
            }
        }
    }

    private Pkcs12SignatureToken createPkcs12Token(SignatureAlgorithm signatureAlgorithm, PasswordProtection password) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(signatureAlgorithm.getJCEId());
        KeyPair keyPair = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=Test");
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + 365L * 24 * 60 * 60 * 1000);
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(System.currentTimeMillis()),
                notBefore,
                notAfter,
                subject,
                keyPair.getPublic());
        ContentSigner contentSigner = new JcaContentSignerBuilder(signatureAlgorithm.getJCEId())
                .build(keyPair.getPrivate());
        X509Certificate certificate = new JcaX509CertificateConverter()
                .getCertificate(certBuilder.build(contentSigner));

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("test", keyPair.getPrivate(), password.getPassword(), new Certificate[]{certificate});
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ks.store(baos, password.getPassword());

        return new Pkcs12SignatureToken(baos.toByteArray(), password);
    }

}

