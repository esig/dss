package eu.europa.esig.dss.pki.jaxb.builder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Objects;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.pki.jaxb.security.DSSKeyPairGeneratorSecurityFactory;

/**
 * Builds a key pair given the provided PQC {@code SignatureAlgorithm}
 *
 */
public class PQCKeyPairBuilder {

    /** Signature algorithm to generate a key pair for */
    private final SignatureAlgorithm signatureAlgorithm;

    /**
     * Default constructor
     *
     * @param signatureAlgorithm {@link SignatureAlgorithm} the encryption algorithm to generate a key pair for
     */
    public PQCKeyPairBuilder(final SignatureAlgorithm signatureAlgorithm) {
        Objects.requireNonNull(signatureAlgorithm, "SignatureAlgorithm cannot be null!");
        if (!signatureAlgorithm.isPQCAlgorithm()) {
            throw new DSSException("The provided signature algorithm is not PQCAlgorithm!");
        }
        this.signatureAlgorithm = signatureAlgorithm;
    }

    /**
     * Builds a KeyPair
     *
     * @return {@link KeyPair}
     */
    public KeyPair build() {
        KeyPairGenerator keyGenerator = getKeyPairGenerator(signatureAlgorithm.getJCEId());
        return keyGenerator.generateKeyPair();
    }

    private KeyPairGenerator getKeyPairGenerator(String algorithmName) {
        return DSSKeyPairGeneratorSecurityFactory.INSTANCE.build(algorithmName);
    }
}
