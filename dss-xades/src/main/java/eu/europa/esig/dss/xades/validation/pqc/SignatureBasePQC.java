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
package eu.europa.esig.dss.xades.validation.pqc;

import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.algorithms.SignatureAlgorithmSpi;
import org.apache.xml.security.signature.XMLSignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import eu.europa.esig.dss.enumerations.SignatureAlgorithm;

/**
 * Base class for PQC XML signature algorithms implementation (ML-DSA and SLH-DSA).
 * Inspired by {@code org.apache.xml.security.algorithms.implementations.SignatureBaseRSA}.
 */
public abstract class SignatureBasePQC extends SignatureAlgorithmSpi {

    private static final Logger LOG = LoggerFactory.getLogger(SignatureBasePQC.class);

    private final Signature signatureAlgorithm;

    /**
     * Default constructor
     *
     * @throws XMLSignatureException if the algorithm is not supported
     */
    protected SignatureBasePQC() throws XMLSignatureException {
        this(null);
    }

    /**
     * Constructor with a specific provider
     *
     * @param provider {@link Provider} to be used
     * @throws XMLSignatureException if the algorithm is not supported
     */
    protected SignatureBasePQC(Provider provider) throws XMLSignatureException {
        String algorithmID = JCEMapper.translateURItoJCEID(engineGetURI());
        if (algorithmID == null) {
            algorithmID = getSignatureAlgorithm().getJCEId();
        }
        this.signatureAlgorithm = getSignature(provider, algorithmID);
        LOG.debug("Created SignaturePQC using {}", algorithmID);
    }

    /**
     * Returns the DSS {@link SignatureAlgorithm} implemented by this class
     *
     * @return {@link SignatureAlgorithm}
     */
    protected abstract SignatureAlgorithm getSignatureAlgorithm();

    @Override
    public String engineGetURI() {
        return getSignatureAlgorithm().getUri();
    }

    private Signature getSignature(Provider provider, String algorithmID) throws XMLSignatureException {
        try {
            if (provider == null) {
                String providerId = JCEMapper.getProviderId();
                if (providerId == null) {
                    return Signature.getInstance(algorithmID);
                } else {
                    return Signature.getInstance(algorithmID, providerId);
                }
            } else {
                return Signature.getInstance(algorithmID, provider);
            }
        } catch (NoSuchAlgorithmException | NoSuchProviderException ex) {
            Object[] exArgs = { algorithmID, ex.getLocalizedMessage() };
            throw new XMLSignatureException("algorithms.NoSuchAlgorithm", exArgs);
        }
    }

    @Override
    protected String engineGetJCEAlgorithmString() {
        return signatureAlgorithm.getAlgorithm();
    }

    @Override
    protected String engineGetJCEProviderName() {
        return signatureAlgorithm.getProvider().getName();
    }

    @Override
    protected void engineUpdate(final byte[] input) throws XMLSignatureException {
        try {
            signatureAlgorithm.update(input);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineUpdate(final byte input) throws XMLSignatureException {
        try {
            signatureAlgorithm.update(input);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineUpdate(final byte[] buf, final int offset, final int len) throws XMLSignatureException {
        try {
            signatureAlgorithm.update(buf, offset, len);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineInitSign(final Key signingKey) throws XMLSignatureException {
        engineInitSign(signingKey, (SecureRandom) null);
    }

    @Override
    protected void engineInitSign(final Key signingKey, final SecureRandom secureRandom) throws XMLSignatureException {
        engineInitSign(signingKey, secureRandom, signatureAlgorithm);
    }

    @Override
    protected void engineInitSign(final Key signingKey, final AlgorithmParameterSpec algorithmParameterSpec) throws XMLSignatureException {
        throw new XMLSignatureException("empty", new Object[] {
                String.format("Cannot use AlgorithmParameterSpec on %s", getSignatureAlgorithm().getName()) });
    }

    @Override
    protected byte[] engineSign() throws XMLSignatureException {
        try {
            return signatureAlgorithm.sign();
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineInitVerify(final Key verificationKey) throws XMLSignatureException {
        engineInitVerify(verificationKey, signatureAlgorithm);
    }

    @Override
    protected boolean engineVerify(final byte[] signature) throws XMLSignatureException {
        try {
            return signatureAlgorithm.verify(signature);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineSetParameter(final AlgorithmParameterSpec params) throws XMLSignatureException {
        try {
            signatureAlgorithm.setParameter(params);
        } catch (InvalidAlgorithmParameterException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineSetHMACOutputLength(final int HMACOutputLength) throws XMLSignatureException {
        throw new XMLSignatureException("algorithms.HMACOutputLengthOnlyForHMAC");
    }

    /**
     * ML-DSA-44 implementation
     */
    public static class SignatureMLDSA44 extends SignatureBasePQC {

        public SignatureMLDSA44() throws XMLSignatureException {
            super();
        }

        public SignatureMLDSA44(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.ML_DSA_44;
        }
    }

    /**
     * ML-DSA-65 implementation
     */
    public static class SignatureMLDSA65 extends SignatureBasePQC {

        public SignatureMLDSA65() throws XMLSignatureException {
            super();
        }

        public SignatureMLDSA65(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.ML_DSA_65;
        }
    }

    /**
     * ML-DSA-87 implementation
     */
    public static class SignatureMLDSA87 extends SignatureBasePQC {

        public SignatureMLDSA87() throws XMLSignatureException {
            super();
        }

        public SignatureMLDSA87(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.ML_DSA_87;
        }
    }


    /**
     * SLH-DSA-SHA2-128s implementation
     */
    public static class SignatureSLHDSASha2128S extends SignatureBasePQC {

        public SignatureSLHDSASha2128S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2128S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_128S;
        }
    }

    /**
     * SLH-DSA-SHA2-128f implementation
     */
    public static class SignatureSLHDSASha2128F extends SignatureBasePQC {

        public SignatureSLHDSASha2128F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2128F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_128F;
        }
    }

    /**
     * SLH-DSA-SHA2-192s implementation
     */
    public static class SignatureSLHDSASha2192S extends SignatureBasePQC {

        public SignatureSLHDSASha2192S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2192S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_192S;
        }
    }

    /**
     * SLH-DSA-SHA2-192f implementation
     */
    public static class SignatureSLHDSASha2192F extends SignatureBasePQC {

        public SignatureSLHDSASha2192F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2192F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_192F;
        }
    }

    /**
     * SLH-DSA-SHA2-256s implementation
     */
    public static class SignatureSLHDSASha2256S extends SignatureBasePQC {

        public SignatureSLHDSASha2256S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2256S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_256S;
        }
    }

    /**
     * SLH-DSA-SHA2-256f implementation
     */
    public static class SignatureSLHDSASha2256F extends SignatureBasePQC {

        public SignatureSLHDSASha2256F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSASha2256F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHA2_256F;
        }
    }

    /**
     * SLH-DSA-SHAKE-128s implementation
     */
    public static class SignatureSLHDSAShake128S extends SignatureBasePQC {

        public SignatureSLHDSAShake128S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake128S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_128S;
        }
    }

    /**
     * SLH-DSA-SHAKE-128f implementation
     */
    public static class SignatureSLHDSAShake128F extends SignatureBasePQC {

        public SignatureSLHDSAShake128F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake128F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_128F;
        }
    }

    /**
     * SLH-DSA-SHAKE-192s implementation
     */
    public static class SignatureSLHDSAShake192S extends SignatureBasePQC {

        public SignatureSLHDSAShake192S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake192S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_192S;
        }
    }

    /**
     * SLH-DSA-SHAKE-192f implementation
     */
    public static class SignatureSLHDSAShake192F extends SignatureBasePQC {

        public SignatureSLHDSAShake192F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake192F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_192F;
        }
    }

    /**
     * SLH-DSA-SHAKE-256s implementation
     */
    public static class SignatureSLHDSAShake256S extends SignatureBasePQC {

        public SignatureSLHDSAShake256S() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake256S(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_256S;
        }
    }

    /**
     * SLH-DSA-SHAKE-256f implementation
     */
    public static class SignatureSLHDSAShake256F extends SignatureBasePQC {

        public SignatureSLHDSAShake256F() throws XMLSignatureException {
            super();
        }

        public SignatureSLHDSAShake256F(Provider provider) throws XMLSignatureException {
            super(provider);
        }

        @Override
        protected SignatureAlgorithm getSignatureAlgorithm() {
            return SignatureAlgorithm.SLH_DSA_SHAKE_256F;
        }
    }
}

