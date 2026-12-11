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
