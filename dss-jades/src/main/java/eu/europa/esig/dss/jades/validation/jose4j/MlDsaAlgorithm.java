package eu.europa.esig.dss.jades.validation.jose4j;

import java.security.PrivateKey;
import java.security.PublicKey;

import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey;
import org.jose4j.jws.BaseSignatureAlgorithm;
import org.jose4j.lang.InvalidKeyException;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;

/**
 * Abstract implementation of {@link BaseSignatureAlgorithm} to support ML-DSA algorithms
 */
public abstract class MlDsaAlgorithm extends BaseSignatureAlgorithm {

    private final SignatureAlgorithm expectedAlgorithm;
    private final int expectedPrivateKeyLength;
    private final int expectedPublicKeyLength;

    protected MlDsaAlgorithm(SignatureAlgorithm signatureAlgorithm, int expectedPrivateKeyLength, int expectedPublicKeyLength) {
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
        if (!(privateKey instanceof BCMLDSAPrivateKey)) {
            throw new InvalidKeyException("ML-DSA private key must be a BCMLDSAPrivateKey but was " + privateKey.getClass().getName() + ".");
        }

        BCMLDSAPrivateKey mlDsaPrivateKey = (BCMLDSAPrivateKey) privateKey;

        int actualPrivateKeyLength = mlDsaPrivateKey.getPrivateData() == null ? 0 : mlDsaPrivateKey.getPrivateData().length;
        if (actualPrivateKeyLength != expectedPrivateKeyLength) {
            throw new InvalidKeyException("ML-DSA private key has invalid length for " + expectedAlgorithm.getJCEId() + ", expected "
                    + expectedPrivateKeyLength + " but got " + actualPrivateKeyLength);
        }

    }

    @Override
    public void validatePublicKey(final PublicKey publicKey) throws InvalidKeyException {
        if (publicKey == null) {
            throw new InvalidKeyException("The public key must not be null.");
        }
        if (!(publicKey instanceof BCMLDSAPublicKey)) {
            throw new InvalidKeyException("ML-DSA public key must be a BCMLDSAPublicKey but was " + publicKey.getClass().getName() + ".");
        }

        BCMLDSAPublicKey mlDsaPublicKey = (BCMLDSAPublicKey) publicKey;

        int actualPublicKeyLength = mlDsaPublicKey.getPublicData() == null ? 0 : mlDsaPublicKey.getPublicData().length;
        if (actualPublicKeyLength != expectedPublicKeyLength) {
            throw new InvalidKeyException("ML-DSA public key has invalid length for " + expectedAlgorithm + ", expected "
                    + expectedPublicKeyLength + " but got " + actualPublicKeyLength);
        }
    }

    public static class MlDsa44Algorithm extends MlDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 2560;
        private static final int PUBLIC_KEY_LENGTH = 1312;

        public MlDsa44Algorithm() {
            super(SignatureAlgorithm.ML_DSA_44, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class MlDsa65Algorithm extends MlDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 4032;
        private static final int PUBLIC_KEY_LENGTH = 1952;

        public MlDsa65Algorithm() {
            super(SignatureAlgorithm.ML_DSA_65, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }

    public static class MlDsa87Algorithm extends MlDsaAlgorithm {

        private static final int PRIVATE_KEY_LENGTH = 4896;
        private static final int PUBLIC_KEY_LENGTH = 2592;

        public MlDsa87Algorithm() {
            super(SignatureAlgorithm.ML_DSA_87, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH);
        }
    }
}
