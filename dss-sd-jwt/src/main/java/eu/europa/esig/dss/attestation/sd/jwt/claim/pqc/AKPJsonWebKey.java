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
package eu.europa.esig.dss.attestation.sd.jwt.claim.pqc;

import eu.europa.esig.dss.attestation.sd.jwt.SDJWTConstants;
import eu.europa.esig.dss.spi.DSSSecurityProvider;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.lang.JoseException;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.Map;

/**
 * Implementation of jose4j {@link PublicJsonWebKey} for AKP JWK supporting the ML-DSA algorithms defined in RFC 9964.
 */
public class AKPJsonWebKey extends PublicJsonWebKey {

    private static final long serialVersionUID = 1L;

    /** The AKP JWK key type. */
    public static final String KEY_TYPE = "AKP";

    /** Base64-encoded public key */
    private final String encodedPublicKey;

    /** Key algortihm */
    private final String keyAlgorithm;

    /**
     * Parses a public ML-DSA JWK.
     *
     * @param params the JWK parameters
     * @throws JoseException if the JWK is invalid or cannot be parsed
     */
    public AKPJsonWebKey(Map<String, Object> params) throws JoseException {
        super(params, null);
        if (!KEY_TYPE.equals(getStringRequired(params, KEY_TYPE_PARAMETER))) {
            throw new JoseException("The JWK key type must be 'AKP'.");
        }
        if (params.containsKey("priv")) {
            throw new JoseException("Private AKP keys are not supported.");
        }

        keyAlgorithm = getStringRequired(params, SDJWTConstants.AKP_ALG);
        int expectedLength;
        switch (keyAlgorithm) {
            case "ML-DSA-44":
                expectedLength = 1312;
                break;
            case "ML-DSA-65":
                expectedLength = 1952;
                break;
            case "ML-DSA-87":
                expectedLength = 2592;
                break;
            default:
                throw new JoseException("Unsupported AKP algorithm: '" + keyAlgorithm + "'.");
        }

        encodedPublicKey = getStringRequired(params, SDJWTConstants.AKP_PUB);
        final byte[] publicKeyBytes;
        try {
            publicKeyBytes = Base64.getUrlDecoder().decode(encodedPublicKey);
        } catch (IllegalArgumentException e) {
            throw new JoseException("Invalid base64url-encoded AKP public key.", e);
        }
        if (publicKeyBytes.length != expectedLength) {
            throw new JoseException("Invalid public key length for " + keyAlgorithm + ": " + publicKeyBytes.length);
        }

        try {
            MLDSAParameterSpec parameterSpec = MLDSAParameterSpec.fromName(keyAlgorithm);
            key = KeyFactory.getInstance(keyAlgorithm, DSSSecurityProvider.getSecurityProvider())
                    .generatePublic(new MLDSAPublicKeySpec(parameterSpec, publicKeyBytes));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new JoseException("Unable to parse the AKP public key.", e);
        }
        removeFromOtherParams(SDJWTConstants.AKP_PUB);
    }

    @Override
    protected void fillPublicTypeSpecificParams(final Map<String, Object> params) {
        params.put(SDJWTConstants.AKP_ALG, keyAlgorithm);
        params.put(SDJWTConstants.AKP_PUB, encodedPublicKey);
    }

    @Override
    protected void fillPrivateTypeSpecificParams(final Map<String, Object> params) {
        // This class represents public keys only.
    }

    @Override
    public void setPrivateKey(PrivateKey privateKey) {
        if (privateKey != null) {
            throw new UnsupportedOperationException("Private AKP keys are not supported.");
        }
        super.setPrivateKey(null);
    }

    @Override
    public String getKeyType() {
        return KEY_TYPE;
    }

    @Override
    protected String produceThumbprintHashInput() {
        return "{\"alg\":\"" + keyAlgorithm + "\",\"kty\":\"AKP\",\"pub\":\"" + encodedPublicKey + "\"}";
    }
}
