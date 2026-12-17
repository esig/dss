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
package eu.europa.esig.dss.jades.validation.pqc;

import java.security.PrivateKey;
import java.security.PublicKey;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jcajce.provider.asymmetric.slhdsa.BCSLHDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.slhdsa.BCSLHDSAPublicKey;
import org.jose4j.jws.BaseSignatureAlgorithm;
import org.jose4j.lang.InvalidKeyException;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;

/**
 * Base implementation of a jose4j {@link BaseSignatureAlgorithm} for the SLH-DSA family of post-quantum signature algorithms.
 */
public abstract class SLHDSAAlgorithm extends BaseSignatureAlgorithm {

    private final SignatureAlgorithm expectedAlgorithm;
    private final int expectedPrivateKeyLength;
    private final int expectedPublicKeyLength;

    protected SLHDSAAlgorithm(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength, int expectedPublicKeyLength) {
        super(signatureAlgorithm.getJWAId(), signatureAlgorithm.getJWAId(), signatureAlgorithm.getEncryptionAlgorithm().getName());
        this.expectedAlgorithm = signatureAlgorithm;
        this.expectedPrivateKeyLength = expectedPrivateKeyLength;
        this.expectedPublicKeyLength = expectedPublicKeyLength;
    }

    @Override
    public void validatePrivateKey(final PrivateKey privateKey) throws InvalidKeyException {
        if (privateKey == null) {
            throw new InvalidKeyException("The private key must not be null.");
        }
        if (!(privateKey instanceof BCSLHDSAPrivateKey)) {
            throw new InvalidKeyException("SLH-DSA private key must be a BCSLHDSAPrivateKey but was " + privateKey.getClass().getName() + ".");
        }

        BCSLHDSAPrivateKey slhDsaPrivateKey = (BCSLHDSAPrivateKey) privateKey;

        int actualPrivateKeyLength = getPrivateKeyLength(slhDsaPrivateKey);
        if (actualPrivateKeyLength != expectedPrivateKeyLength) {
            throw new InvalidKeyException("SLH-DSA private key has invalid length for " + expectedAlgorithm.getJCEId() + ", expected "
                    + expectedPrivateKeyLength + " but got " + actualPrivateKeyLength);
        }
    }

    private int getPrivateKeyLength(BCSLHDSAPrivateKey privateKey) throws InvalidKeyException {
        try {
            PrivateKeyInfo privateKeyInfo = PrivateKeyInfo.getInstance(privateKey.getEncoded());
            SLHDSAPrivateKeyParameters keyParameters = (SLHDSAPrivateKeyParameters) PrivateKeyFactory.createKey(privateKeyInfo);
            return keyParameters.getEncoded() == null ? 0 : keyParameters.getEncoded().length;
        } catch (Exception e) {
            throw new InvalidKeyException("Unable to parse the raw SLH-DSA private key", e);
        }
    }

    @Override
    public void validatePublicKey(final PublicKey publicKey) throws InvalidKeyException {
        if (publicKey == null) {
            throw new InvalidKeyException("The public key must not be null.");
        }
        if (!(publicKey instanceof BCSLHDSAPublicKey)) {
            throw new InvalidKeyException("SLH-DSA public key must be a BCSLHDSAPublicKey but was " + publicKey.getClass().getName() + ".");
        }

        BCSLHDSAPublicKey slhDsaPublicKey = (BCSLHDSAPublicKey) publicKey;

        int actualPublicKeyLength = slhDsaPublicKey.getPublicData() == null ? 0 : slhDsaPublicKey.getPublicData().length;
        if (actualPublicKeyLength != expectedPublicKeyLength) {
            throw new InvalidKeyException("SLH-DSA public key has invalid length for " + expectedAlgorithm.getJCEId() + ", expected "
                    + expectedPublicKeyLength + " but got " + actualPublicKeyLength);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-128s.
     */
    public static class SLHDSASha2128SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SLHDSASha2128SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_128S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-128f.
     */
    public static class SLHDSASha2128FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SLHDSASha2128FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_128F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-192s.
     */
    public static class SLHDSASha2192SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SLHDSASha2192SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_192S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-192f.
     */
    public static class SLHDSASha2192FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SLHDSASha2192FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_192F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-256s.
     */
    public static class SLHDSASha2256SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SLHDSASha2256SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_256S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHA2-256f.
     */
    public static class SLHDSASha2256FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SLHDSASha2256FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_256F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-128s.
     */
    public static class SLHDSAShake128SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SLHDSAShake128SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_128S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-128f.
     */
    public static class SLHDSAShake128FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SLHDSAShake128FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_128F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-192s.
     */
    public static class SLHDSAShake192SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SLHDSAShake192SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_192S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-192f.
     */
    public static class SLHDSAShake192FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SLHDSAShake192FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_192F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-256s.
     */
    public static class SLHDSAShake256SAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SLHDSAShake256SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_256S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for SLH-DSA-SHAKE-256f.
     */
    public static class SLHDSAShake256FAlgorithm extends SLHDSAAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SLHDSAShake256FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_256F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }
}

