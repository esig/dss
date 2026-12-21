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
package eu.europa.esig.dss.jades;

/**
 * Defines the convention used to represent digest algorithm identifiers
 * in JAdES signatures.
 *
 */
public enum JAdESDigestAlgorithmIdentifierType {

    /**
     * (Legacy) Uses digest algorithm identifiers defined in Annex E of
     * ETSI TS 119 182-1 V1.1.1.
     * Uses this option for restoring the DSS 6.5 or prior behaviour.
     */
    ETSI_TS_119_182_1_v111,

    /**
     * Uses digest algorithm identifiers defined in the IANA Hash
     * Algorithm Registry, without applying any fallback.
     */
    IANA,

    /**
     * Uses digest algorithm identifiers defined in the IANA Hash
     * Algorithm Registry whenever available. For digest algorithms
     * not present in the IANA registry, falls back to the identifiers
     * defined in Annex E of ETSI TS 119 182-1 V1.1.1.
     */
    IANA_WITH_FALLBACK

}
