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
package eu.europa.esig.dss.pki.jaxb.builder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.security.KeyPair;
import java.util.stream.Stream;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey;
import org.bouncycastle.jcajce.provider.asymmetric.slhdsa.BCSLHDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.slhdsa.BCSLHDSAPublicKey;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.DSSException;

class PQCKeyPairBuilderTest {

    private static Stream<Arguments> mlDsaAlgorithms() {
        return Stream.of(arguments(SignatureAlgorithm.ML_DSA_44, 2560, 1312),
                arguments(SignatureAlgorithm.ML_DSA_65, 4032, 1952),
                arguments(SignatureAlgorithm.ML_DSA_87, 4896, 2592));
    }

    private static Stream<Arguments> slhDsaAlgorithms() {
        return Stream.of(arguments(SignatureAlgorithm.SLH_DSA_SHA2_128S, 64, 32),
                arguments(SignatureAlgorithm.SLH_DSA_SHA2_128F, 64, 32),
                arguments(SignatureAlgorithm.SLH_DSA_SHA2_192S, 96, 48),
                arguments(SignatureAlgorithm.SLH_DSA_SHA2_192F, 96, 48),
                arguments(SignatureAlgorithm.SLH_DSA_SHA2_256S, 128, 64),
                arguments(SignatureAlgorithm.SLH_DSA_SHA2_256F, 128, 64),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_128S, 64, 32),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_128F, 64, 32),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_192S, 96, 48),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_192F, 96, 48),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_256S, 128, 64),
                arguments(SignatureAlgorithm.SLH_DSA_SHAKE_256F, 128, 64));
    }

    private static Stream<Arguments> hashSlhDsaAlgorithms() {
        return Stream.of(arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_128S_SHA256, 64, 32),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_128F_SHA256, 64, 32),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_192S_SHA512, 96, 48),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_192F_SHA512, 96, 48),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_256S_SHA512, 128, 64),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHA2_256F_SHA512, 128, 64),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_128S_SHAKE128, 64, 32),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_128F_SHAKE128, 64, 32),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_192S_SHAKE256, 96, 48),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_192F_SHAKE256, 96, 48),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_256S_SHAKE256, 128, 64),
                arguments(SignatureAlgorithm.HASH_SLH_DSA_SHAKE_256F_SHAKE256, 128, 64));
    }

    @Test
    void constructorNullAlgorithm() {
        assertThrows(NullPointerException.class, () -> new PQCKeyPairBuilder(null));
    }

    @Test
    void constructorNonPqcAlgorithm() {
        assertThrows(DSSException.class, () -> new PQCKeyPairBuilder(SignatureAlgorithm.RSA_SHA256));
    }

    @ParameterizedTest(name = "Assert ML-DSA key pair : {0}")
    @MethodSource("mlDsaAlgorithms")
    void assertMlDsaKeyPair(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength,
                            int expectedPublicKeyLength) {
        PQCKeyPairBuilder builder = new PQCKeyPairBuilder(signatureAlgorithm);
        KeyPair kp = builder.build();
        assertNotNull(kp);
        assertNotNull(kp.getPrivate());
        assertNotNull(kp.getPublic());

        assertEquals(signatureAlgorithm.getJCEId(), kp.getPrivate().getAlgorithm());
        assertInstanceOf(BCMLDSAPrivateKey.class, kp.getPrivate());
        BCMLDSAPrivateKey privateKey = (BCMLDSAPrivateKey) kp.getPrivate();
        assertEquals(signatureAlgorithm.getJCEId(), privateKey.getParameterSpec().getName());
        assertEquals(expectedPrivateKeyLength, privateKey.getPrivateData().length);

        assertEquals(signatureAlgorithm.getJCEId(), kp.getPublic().getAlgorithm());
        assertInstanceOf(BCMLDSAPublicKey.class, kp.getPublic());
        BCMLDSAPublicKey publicKey = (BCMLDSAPublicKey) kp.getPublic();
        assertEquals(signatureAlgorithm.getJCEId(), publicKey.getParameterSpec().getName());
        assertEquals(expectedPublicKeyLength, publicKey.getPublicData().length);
    }

    @ParameterizedTest(name = "Assert SLH-DSA key pair : {0}")
    @MethodSource("slhDsaAlgorithms")
    void assertSlhDsaKeyPair(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength,
                             int expectedPublicKeyLength) throws Exception {
        this.checkSlhDsaOrHashSlhDsaKeyPair(signatureAlgorithm, expectedPrivateKeyLength, expectedPublicKeyLength);
    }

    @ParameterizedTest(name = "Assert HashSLH-DSA key pair : {0}")
    @MethodSource("hashSlhDsaAlgorithms")
    void assertHashSlhDsaKeyPair(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength,
                             int expectedPublicKeyLength) throws Exception {
        this.checkSlhDsaOrHashSlhDsaKeyPair(signatureAlgorithm, expectedPrivateKeyLength, expectedPublicKeyLength);
    }

    private void checkSlhDsaOrHashSlhDsaKeyPair(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength,
                                                int expectedPublicKeyLength) throws Exception {
        PQCKeyPairBuilder builder = new PQCKeyPairBuilder(signatureAlgorithm);
        KeyPair kp = builder.build();
        assertNotNull(kp);
        assertNotNull(kp.getPrivate());
        assertNotNull(kp.getPublic());

        assertEquals(signatureAlgorithm.getJCEId(), kp.getPrivate().getAlgorithm());
        assertInstanceOf(BCSLHDSAPrivateKey.class, kp.getPrivate());
        BCSLHDSAPrivateKey privateKey = (BCSLHDSAPrivateKey) kp.getPrivate();
        assertEquals(signatureAlgorithm.getJCEId(), privateKey.getParameterSpec().getName());

        // Retrieve the raw key to check its size
        PrivateKeyInfo privateKeyInfo = PrivateKeyInfo.getInstance(privateKey.getEncoded());
        SLHDSAPrivateKeyParameters keyParameters = (SLHDSAPrivateKeyParameters) PrivateKeyFactory.createKey(privateKeyInfo);
        assertEquals(expectedPrivateKeyLength, keyParameters.getEncoded().length);

        assertEquals(signatureAlgorithm.getJCEId(), kp.getPublic().getAlgorithm());
        assertInstanceOf(BCSLHDSAPublicKey.class, kp.getPublic());
        BCSLHDSAPublicKey publicKey = (BCSLHDSAPublicKey) kp.getPublic();
        assertEquals(signatureAlgorithm.getJCEId(), publicKey.getParameterSpec().getName());
        assertEquals(expectedPublicKeyLength, publicKey.getPublicData().length);
    }
}
