package eu.europa.esig.dss.jades.validation.jose4j;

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
 * Abstract implementation of {@link BaseSignatureAlgorithm} to support SLH-DSA algorithms
 */
public abstract class SlhDsaAlgorithm extends BaseSignatureAlgorithm {

    private final SignatureAlgorithm expectedAlgorithm;
    private final int expectedPrivateKeyLength;
    private final int expectedPublicKeyLength;

    protected SlhDsaAlgorithm(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength, int expectedPublicKeyLength) {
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

    public static class SlhDsaSha2128SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SlhDsaSha2128SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_128S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaSha2128FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SlhDsaSha2128FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_128F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaSha2192SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SlhDsaSha2192SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_192S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaSha2192FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SlhDsaSha2192FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_192F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaSha2256SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SlhDsaSha2256SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_256S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaSha2256FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SlhDsaSha2256FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHA2_256F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake128SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SlhDsaShake128SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_128S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake128FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 64;
        private static final int PUBLIC_KEY_LENGTH = 32;

        public SlhDsaShake128FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_128F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake192SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SlhDsaShake192SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_192S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake192FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 96;
        private static final int PUBLIC_KEY_LENGTH = 48;

        public SlhDsaShake192FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_192F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake256SAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SlhDsaShake256SAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_256S, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class SlhDsaShake256FAlgorithm extends SlhDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 128;
        private static final int PUBLIC_KEY_LENGTH = 64;

        public SlhDsaShake256FAlgorithm() {
            super(SignatureAlgorithm.SLH_DSA_SHAKE_256F, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }
}

