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

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey;
import org.jose4j.jws.BaseSignatureAlgorithm;
import org.jose4j.lang.InvalidKeyException;

import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Base implementation of a jose4j {@link BaseSignatureAlgorithm} for the ML-DSA
 * family of post-quantum signature algorithms.
 */
public abstract class MLDSAAlgorithm extends BaseSignatureAlgorithm {

    /**
     * The signature algorithm associated with this ML-DSA implementation.
     */
    private final SignatureAlgorithm expectedAlgorithm;

    /**
     * The expected length, in bytes, of the private key.
     */
    private final int expectedPrivateKeyLength;

    /**
     * The expected length, in bytes, of the public key.
     */
    private final int expectedPublicKeyLength;

    /**
     * Creates an ML-DSA signature algorithm implementation.
     *
     * @param signatureAlgorithm the signature algorithm represented by this implementation
     * @param expectedPrivateKeyLength the expected private key length in bytes
     * @param expectedPublicKeyLength the expected public key length in bytes
     */
    protected MLDSAAlgorithm(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength,
                             int expectedPublicKeyLength) {
        super(signatureAlgorithm.getJWAId(), signatureAlgorithm.getJWAId(), signatureAlgorithm.getEncryptionAlgorithm().getName());
        this.expectedAlgorithm = signatureAlgorithm;
        this.expectedPrivateKeyLength = expectedPrivateKeyLength;
        this.expectedPublicKeyLength = expectedPublicKeyLength;
    }

    /**
     * Validates that the provided private key is a valid ML-DSA private key
     * matching the expected algorithm and key length.
     *
     * @param privateKey the private key to validate
     * @throws InvalidKeyException if the private key is null, has an unsupported
     *                              type, or has an invalid length
     */
    @Override
    public void validatePrivateKey(final PrivateKey privateKey) throws InvalidKeyException {
        if (privateKey == null) {
            throw new InvalidKeyException("The private key must not be null.");
        }
        if (!(privateKey instanceof BCMLDSAPrivateKey)) {
            throw new InvalidKeyException("ML-DSA private key must be a BCMLDSAPrivateKey but was "
                    + privateKey.getClass().getName() + ".");
        }

        BCMLDSAPrivateKey mlDsaPrivateKey = (BCMLDSAPrivateKey) privateKey;

        /**
         * The actual length of the private key data in bytes.
         */
        int actualPrivateKeyLength = mlDsaPrivateKey.getPrivateData() == null
                ? 0 : mlDsaPrivateKey.getPrivateData().length;

        if (actualPrivateKeyLength != expectedPrivateKeyLength) {
            throw new InvalidKeyException("ML-DSA private key has invalid length for "
                    + expectedAlgorithm.getJCEId() + ", expected "
                    + expectedPrivateKeyLength + " but got " + actualPrivateKeyLength);
        }
    }

    /**
     * Validates that the provided public key is a valid ML-DSA public key
     * matching the expected algorithm and key length.
     *
     * @param publicKey the public key to validate
     * @throws InvalidKeyException if the public key is null, has an unsupported
     *                              type, or has an invalid length
     */
    @Override
    public void validatePublicKey(final PublicKey publicKey) throws InvalidKeyException {
        if (publicKey == null) {
            throw new InvalidKeyException("The public key must not be null.");
        }
        if (!(publicKey instanceof BCMLDSAPublicKey)) {
            throw new InvalidKeyException("ML-DSA public key must be a BCMLDSAPublicKey but was "
                    + publicKey.getClass().getName() + ".");
        }

        BCMLDSAPublicKey mlDsaPublicKey = (BCMLDSAPublicKey) publicKey;

        /**
         * The actual length of the public key data in bytes.
         */
        int actualPublicKeyLength = mlDsaPublicKey.getPublicData() == null
                ? 0 : mlDsaPublicKey.getPublicData().length;

        if (actualPublicKeyLength != expectedPublicKeyLength) {
            throw new InvalidKeyException("ML-DSA public key has invalid length for "
                    + expectedAlgorithm + ", expected "
                    + expectedPublicKeyLength + " but got " + actualPublicKeyLength);
        }
    }

    /**
     * jose4j signature algorithm implementation for ML-DSA-44.
     */
    public static class MLDSA44Algorithm extends MLDSAAlgorithm {

        /**
         * Expected ML-DSA-44 private key length in bytes.
         */
        private static final int PRIVATE_KEY_LENGTH = 2560;

        /**
         * Expected ML-DSA-44 public key length in bytes.
         */
        private static final int PUBLIC_KEY_LENGTH = 1312;

        /**
         * Creates an ML-DSA-44 signature algorithm implementation.
         */
        public MLDSA44Algorithm() {
            super(SignatureAlgorithm.ML_DSA_44, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for ML-DSA-65.
     */
    public static class MLDSA65Algorithm extends MLDSAAlgorithm {

        /**
         * Expected ML-DSA-65 private key length in bytes.
         */
        private static final int PRIVATE_KEY_LENGTH = 4032;

        /**
         * Expected ML-DSA-65 public key length in bytes.
         */
        private static final int PUBLIC_KEY_LENGTH = 1952;

        /**
         * Creates an ML-DSA-65 signature algorithm implementation.
         */
        public MLDSA65Algorithm() {
            super(SignatureAlgorithm.ML_DSA_65, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    /**
     * jose4j signature algorithm implementation for ML-DSA-87.
     */
    public static class MLDSA87Algorithm extends MLDSAAlgorithm {

        /**
         * Expected ML-DSA-87 private key length in bytes.
         */
        private static final int PRIVATE_KEY_LENGTH = 4896;

        /**
         * Expected ML-DSA-87 public key length in bytes.
         */
        private static final int PUBLIC_KEY_LENGTH = 2592;

        /**
         * Creates an ML-DSA-87 signature algorithm implementation.
         */
        public MLDSA87Algorithm() {
            super(SignatureAlgorithm.ML_DSA_87, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

}