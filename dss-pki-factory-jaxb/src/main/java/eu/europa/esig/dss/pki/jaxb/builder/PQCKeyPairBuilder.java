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
