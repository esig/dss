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
package eu.europa.esig.dss.enumerations;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.HashMap;
import java.util.Map;

/**
 * Supported Algorithms
 *
 */
public enum DigestAlgorithm implements OidAndUriBasedEnum {

	// TODO : refactor to the same architecture as SignatureAlgorithm

	// see DEPRECATED http://www.w3.org/TR/2012/WD-xmlsec-algorithms-20120105/
	// see http://www.w3.org/TR/2013/NOTE-xmlsec-algorithms-20130411/
	// @formatter:off
	/** SHA-1 */
	SHA1("SHA1", "SHA-1", "1.3.14.3.2.26", "http://www.w3.org/2000/09/xmldsig#sha1", null, "SHA", null, null, -14L, null, 20),

	/** SHA-224 */
	SHA224("SHA224", "SHA-224", "2.16.840.1.101.3.4.2.4", "http://www.w3.org/2001/04/xmldsig-more#sha224", "S224", 28),

	/** SHA-256 */
	SHA256("SHA256", "SHA-256", "2.16.840.1.101.3.4.2.1", "http://www.w3.org/2001/04/xmlenc#sha256", "S256", "SHA-256", "sha-256", "sha256", -16L, "SHA-256", 32),

	/** SHA-384 */
	SHA384("SHA384", "SHA-384", "2.16.840.1.101.3.4.2.2", "http://www.w3.org/2001/04/xmldsig-more#sha384", "S384", null, "sha-384", "sha384", -43L, "SHA-384", 48),

	/** SHA-512 */
	SHA512("SHA512", "SHA-512", "2.16.840.1.101.3.4.2.3", "http://www.w3.org/2001/04/xmlenc#sha512", "S512", "SHA-512", "sha-512", "sha512", -44L, "SHA-512", 64),

	// see https://tools.ietf.org/html/rfc6931
	/** SHA3-224 */
	SHA3_224("SHA3-224", "SHA3-224", "2.16.840.1.101.3.4.2.7", "http://www.w3.org/2007/05/xmldsig-more#sha3-224", null, null, "sha3-224", 28),

	/** SHA3-256 */
	SHA3_256("SHA3-256", "SHA3-256", "2.16.840.1.101.3.4.2.8", "http://www.w3.org/2007/05/xmldsig-more#sha3-256", "S3-256", null, "sha3-256", 32),

	/** SHA3-384 */
	SHA3_384("SHA3-384", "SHA3-384", "2.16.840.1.101.3.4.2.9", "http://www.w3.org/2007/05/xmldsig-more#sha3-384", "S3-384", null, "sha3-384", 48),

	/** SHA3-512 */
	SHA3_512("SHA3-512", "SHA3-512", "2.16.840.1.101.3.4.2.10", "http://www.w3.org/2007/05/xmldsig-more#sha3-512", "S3-512", null, "sha3-512", 64),

	/** SHAKE-128 */
	SHAKE128("SHAKE-128", "SHAKE-128", "2.16.840.1.101.3.4.2.11", null, -18L),

    /** SHAKE-128 + output 256bits */
    SHAKE128_256("SHAKE128-256", "SHAKE128-256", "2.16.840.1.101.3.4.2.17", null, -44L),

    /** SHAKE-256 */
	SHAKE256("SHAKE-256", "SHAKE-256", "2.16.840.1.101.3.4.2.12", null),

	/** SHAKE-256 + output 512bits */
	SHAKE256_512("SHAKE256-512", "SHAKE256-512", "2.16.840.1.101.3.4.2.18", null, -45L),

	/** RIPEMD160 */
	RIPEMD160("RIPEMD160", "RIPEMD160", "1.3.36.3.2.1", "http://www.w3.org/2001/04/xmlenc#ripemd160"),

	/** MD2 */
	MD2("MD2", "MD2", "1.2.840.113549.2.2", "http://www.w3.org/2001/04/xmldsig-more#md2"),

	/** MD5 */
	MD5("MD5", "MD5", "1.2.840.113549.2.5", "http://www.w3.org/2001/04/xmldsig-more#md5", null, "MD5"),

	/** WHIRLPOOL */
	WHIRLPOOL("WHIRLPOOL", "WHIRLPOOL", "1.0.10118.3.0.55", "http://www.w3.org/2007/05/xmldsig-more#whirlpool");

	/*
	 * RFC 2313
	 * "MD2", "1.2.840.113549.2.2"
	 * "MD4", "1.2.840.113549.2.4"
	 * "MD5", "1.2.840.113549.2.5"
	 */
	// @formatter:on

	/** Default message error to be thrown in case of an unsupported algorithm exception */
	private static final String UNSUPPORTED_ALGORITHM_MESSAGE = "Unsupported algorithm: %s";

	/** Name of the algorithm */
	private final String name;

	/** Java name of the algorithm */
	private final String javaName;

	/** OID of the algorithm */
	private final String oid;

	/** URI of the algorithm for XMLDSIG */
	private final String xmlId;

	/** URI of the algorithm for a JAdES (JWS) signatures */
	private final String jadesId;

	/** URI of the algorithm for JAdES HTTPHeaders (see RFC 5843, sigD HTTP_HEADER)  */
	private final String httpHeaderId;

	/** Identifier of the algorithm present within an SD-JWT token */
	private final String sdJwtId;

	/** Identifier of the algorithm present within the subresource integrity claim */
	private final String srIntegrityId;

	/** Identifier of the algorithm for a CB-AdES (COSE) signatures */
	private final Long coseId;

	/** Identifier of the algorithm for a MobileSecurityObject (MSO) used for mdoc signed items integrity preservation */
	private final String msoId;

	/** Salt length for MGF usage */
	private final int saltLength;

	private static class Registry {

		/** A map between algorithm names */
		private static final Map<String, DigestAlgorithm> ALGORITHMS = registerAlgorithms();
		/** A map between JAVA algorithm names */
		private static final Map<String, DigestAlgorithm> JAVA_ALGORITHMS = registerJavaAlgorithms();
		/** A map between OIDs and algorithms */
		private static final Map<String, DigestAlgorithm> OID_ALGORITHMS = registerOIDAlgorithms();
		/** A map between XML URLs and algorithms */
		private static final Map<String, DigestAlgorithm> XML_ALGORITHMS = registerXMLAlgorithms();
		/** A map between JAdES URLs and algorithms */
		private static final Map<String, DigestAlgorithm> JADES_ALGORITHMS = registerJAdESAlgorithms();
		/** A map between JAdES HTTPHeader URLs and algorithms */
		private static final Map<String, DigestAlgorithm> HTTP_HEADER_ALGORITHMS = registerJwsHttpHeaderAlgorithms();
		/** A map between SD-JWT token ids and algorithms */
		private static final Map<String, DigestAlgorithm> SD_JWT_ALGORITHMS = registerSDJWTAlgorithms();
		/** A map between SubResource integrity ids and algorithms */
		private static final Map<String, DigestAlgorithm> SR_INTEGRITY_ALGORITHMS = registerSubResourceIntegrityAlgorithms();
		/** A map between COSE IDs and algorithms */
		private static final Map<Long, DigestAlgorithm> COSE_ALGORITHMS = registerCOSEAlgorithms();
		/** A map between MSO IDs and algorithms */
		private static final Map<String, DigestAlgorithm> MSO_ALGORITHMS = registerMSOAlgorithms();

		private static Map<String, DigestAlgorithm> registerOIDAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.oid, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerXMLAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.xmlId, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.name, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerJavaAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.javaName, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerJAdESAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.jadesId, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerJwsHttpHeaderAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.httpHeaderId, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerSDJWTAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.sdJwtId, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerSubResourceIntegrityAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.srIntegrityId, digestAlgorithm);
			}
			return map;
		}

		private static Map<Long, DigestAlgorithm> registerCOSEAlgorithms() {
			final Map<Long, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.coseId, digestAlgorithm);
			}
			return map;
		}

		private static Map<String, DigestAlgorithm> registerMSOAlgorithms() {
			final Map<String, DigestAlgorithm> map = new HashMap<>();
			for (final DigestAlgorithm digestAlgorithm : values()) {
				map.put(digestAlgorithm.msoId, digestAlgorithm);
			}
			return map;
		}

	}

	/**
	 * Returns the digest algorithm associated to the given name.
	 *
	 * @param name
	 *             the algorithm name
	 * @return the digest algorithm linked to the given name
	 * @throws IllegalArgumentException
	 *                                  if the given name doesn't match any
	 *                                  algorithm
	 */
	public static DigestAlgorithm forName(final String name) {
		final DigestAlgorithm algorithm = Registry.ALGORITHMS.get(name);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, name));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to the given name.
	 *
	 * @param name
	 *                     the algorithm name
	 * @param defaultValue
	 *                     The default value for the {@code DigestAlgorithm}
	 * @return the corresponding {@code DigestAlgorithm} or the default value
	 */
	public static DigestAlgorithm forName(final String name, final DigestAlgorithm defaultValue) {
		final DigestAlgorithm algorithm = Registry.ALGORITHMS.get(name);
		if (algorithm == null) {
			return defaultValue;
		}
		return algorithm;
	}

	/**
	 * Returns indication if the algorithm with given {@code name} is supported
	 * 
	 * @param name
	 *             {@link String} target algorithm's name
	 * @return TRUE if the algorithm is supported, FALSE otherwise
	 */
	public static boolean isSupportedAlgorithm(final String name) {
		return Registry.ALGORITHMS.get(name) != null;
	}

	/**
	 * Returns the digest algorithm associated to the given JCE name.
	 *
	 * @param javaName
	 *                 the JCE algorithm name
	 * @return the digest algorithm linked to the given name
	 * @throws IllegalArgumentException
	 *                                  if the given name doesn't match any
	 *                                  algorithm
	 */
	public static DigestAlgorithm forJavaName(final String javaName) {
		final DigestAlgorithm algorithm = Registry.JAVA_ALGORITHMS.get(javaName);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, javaName));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to the given OID.
	 *
	 * @param oid
	 *            the algorithm oid
	 * @return the digest algorithm linked to the oid
	 * @throws IllegalArgumentException
	 *                                  if the oid doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forOID(final String oid) {
		final DigestAlgorithm algorithm = Registry.OID_ALGORITHMS.get(oid);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, oid));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to the given XML url.
	 *
	 * @param xmlName
	 *                the algorithm uri
	 * @return the digest algorithm linked to the given uri
	 * @throws IllegalArgumentException
	 *                                  if the uri doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forXML(final String xmlName) {
		final DigestAlgorithm algorithm = Registry.XML_ALGORITHMS.get(xmlName);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, xmlName));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated with the given identifier, according
	 * to TS 119 182-1, Annex E (Digest algorithms identifiers for JAdES signatures)
	 * 
	 * @param algoId {@link String} JAdES algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forJAdES(final String algoId) {
		final DigestAlgorithm algorithm = Registry.JADES_ALGORITHMS.get(algoId);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, algoId));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to the given JWS Http Header Hash
	 * Algorithm. See RFC 5843.
	 *
	 * @param hashName the algorithm name by RFC 5843
	 * @return the digest algorithm linked to the given name
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forHttpHeader(final String hashName) {
		final DigestAlgorithm algorithm = Registry.HTTP_HEADER_ALGORITHMS.get(hashName);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, hashName));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to the algorithm identifiers used within SD-JWT tokens.
	 * See <a href="https://www.iana.org/assignments/named-information/named-information.xhtml">IANA "Named Information Hash Algorithm" registry</a>.
	 *
	 * @param sdJwtId the algorithm name according to IANA "Named Information Hash Algorithm" registry
	 * @return the digest algorithm linked to the given name
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forSdJwtId(final String sdJwtId) {
		final DigestAlgorithm algorithm = Registry.SD_JWT_ALGORITHMS.get(sdJwtId);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, sdJwtId));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated to a subresource integrity definition as defined in
	 * <a href="https://www.w3.org/TR/2016/REC-SRI-20160623/#integrity-metadata">W3C Subresource Integrity</a>.
	 * The algorithm identifiers are defined in
	 * <a href="https://www.w3.org/TR/CSP2/#source-list-valid-hashes">W3C Content Security Policy Level 2</a>.
	 *
	 * @param srIntegrityId the algorithm name according to W3C "Subresource Integrity"
	 * @return the digest algorithm linked to the given name
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forSrIntegrityId(final String srIntegrityId) {
		final DigestAlgorithm algorithm = Registry.SR_INTEGRITY_ALGORITHMS.get(srIntegrityId);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, srIntegrityId));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated with the given identifier, according to
	 * <a href="https://www.iana.org/assignments/cose/cose.xhtml">IANA CBOR Object Signing and Encryption (COSE)</a>.
	 *
	 * @param algoId {@link Long} COSE algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest  algorithm
	 */
	public static DigestAlgorithm forCOSE(final Long algoId) {
		final DigestAlgorithm algorithm = Registry.COSE_ALGORITHMS.get(algoId);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, algoId));
		}
		return algorithm;
	}

	/**
	 * Returns the digest algorithm associated with the given identifier, according to
	 * ISO 18013-5 "9.1.2.5 Message digest function"
	 *
	 * @param algoId {@link Long} MSO digest algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest  algorithm
	 */
	public static DigestAlgorithm forMSO(final String algoId) {
		final DigestAlgorithm algorithm = Registry.MSO_ALGORITHMS.get(algoId);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, algoId));
		}
		return algorithm;
	}

	/**
	 * Constructor with OID and XML URI
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId) {
		this(name, javaName, oid, xmlId, 0);
	}

	/**
	 * Constructor with OID and XML URI
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param coseId {@link Long} algorithm COSE Id
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId, final Long coseId) {
		this(name, javaName, oid, xmlId, null, null, null, null, coseId, null, 0);
	}

	/**
	 * Constructor with OID, XML URI and JAdES ids
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param jadesId {@link String} algorithm JAdES URI
	 * @param httpHeaderId {@link String} algorithm JAdES HTTPHeader URI
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId,
			final String jadesId, final String httpHeaderId) {
		this(name, javaName, oid, xmlId, jadesId, httpHeaderId, null, 0);
	}

	/**
	 * Constructor with OID and XML URI with MGF support
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param saltLength {@link String} salt length for MGF
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId, final int saltLength) {
		this(name, javaName, oid, xmlId, null, saltLength);
	}

	/**
	 * Constructor with OID, XML URI and JAdES URI with MGF support
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param jadesId {@link String} algorithm JAdES URI
	 * @param saltLength {@link String} salt length for MGF
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId,
			final String jadesId, final int saltLength) {
		this(name, javaName, oid, xmlId, jadesId, null, null, saltLength);
	}

	/**
	 * Constructor with OID, XML URI and JAdES URIs with MGF support
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param jadesId {@link String} algorithm JAdES URI
	 * @param httpHeaderId {@link String} algorithm JAdES HTTPHeader URI
	 * @param sdJwtId {@link String} algorithm name for SD-JWT token
	 * @param saltLength {@link String} salt length for MGF
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId,
					final String jadesId, final String httpHeaderId, final String sdJwtId, final int saltLength) {
		this(name, javaName, oid, xmlId, jadesId, httpHeaderId, sdJwtId, null, null, null, saltLength);
	}

	/**
	 * Constructor with OID, XML URI and JAdES URIs with MGF support
	 *
	 * @param name {@link String} algorithm name
	 * @param javaName {@link String} algorithm Java name
	 * @param oid {@link String} algorithm OID
	 * @param xmlId {@link String} algorithm XML URI
	 * @param jadesId {@link String} algorithm JAdES URI
	 * @param httpHeaderId {@link String} algorithm JAdES HTTPHeader URI
	 * @param sdJwtId {@link String} algorithm name for SD-JWT token
	 * @param srIntegrityId {@link String} subresource integrity Id
	 * @param coseId {@link Long} algorithm COSE Id
	 * @param msoId {@link String} MobileSecurityObject algorithm identifier
	 * @param saltLength {@link String} salt length for MGF
	 */
	DigestAlgorithm(final String name, final String javaName, final String oid, final String xmlId,
					final String jadesId, final String httpHeaderId, final String sdJwtId, final String srIntegrityId,
					final Long coseId, final String msoId, final int saltLength) {
		this.name = name;
		this.javaName = javaName;
		this.oid = oid;
		this.xmlId = xmlId;
		this.jadesId = jadesId;
		this.httpHeaderId = httpHeaderId;
		this.sdJwtId = sdJwtId;
		this.srIntegrityId = srIntegrityId;
		this.coseId = coseId;
		this.msoId = msoId;
		this.saltLength = saltLength;
	}

	/**
	 * Get the algorithm name
	 * 
	 * @return the algorithm name
	 */
	public String getName() {
		return name;
	}

	/**
	 * Get the JCE algorithm name
	 * 
	 * @return the java algorithm name
	 */
	public String getJavaName() {
		return javaName;
	}

	/**
	 * Get the algorithm OID
	 * 
	 * @return the ASN1 algorithm OID
	 */
	@Override
	public String getOid() {
		return oid;
	}

	/**
	 * Get the algorithm uri
	 * 
	 * @return the algorithm uri
	 */
	@Override
	public String getUri() {
		return xmlId;
	}

	/**
	 * Get the algorithm id used in JAdES Signatures.
	 * <p>
	 * TS 119-182 Annex E (normative): Digest algorithms identifiers for JAdES
	 * signatures
	 * 
	 * @return the algorithm JAdES identifier
	 */
	public String getJAdESId() {
		return jadesId;
	}

	/**
	 * Get the algorithm name according to RFC 5843
	 * 
	 * @return the algorithm name
	 */
	public String getHttpHeaderAlgo() {
		return httpHeaderId;
	}

	/**
	 * Get the algorithm id used for claims integrity definition within SD-JWT.
	 * <p>
	 * The allowed values are available at
	 * <a href="https://www.iana.org/assignments/named-information/named-information.xhtml">IANA Named Information</a>.
	 *
	 * @return the algorithm SD-JWT claim hash identifier
	 */
	public String getSDJWTId() {
		return sdJwtId;
	}

	/**
	 * Get the algorithm id used for subresource integrity calculation.
	 * <p>
	 * The allowed values are available at
	 * <a href="https://www.w3.org/TR/2016/REC-SRI-20160623/#integrity-metadata">W3C Subresource Integrity</a>.
	 *
	 * @return the algorithm subresource integrity claim id
	 */
	public String getSubresourceIntegrityId() {
		return srIntegrityId;
	}

	/**
	 * Get the algorithm Id used in COSE Signatures.
	 * IANA COSE Algorithms registry: COSE Algorithms
	 *
	 * @return the algorithm COSE identifier
	 */
	public Long getCoseId() {
		return coseId;
	}

	/**
	 * Get the algorithm Id used in MobileSecurityObject structure of mdoc.
	 * Values are defined in ISO/IEC 18013-5 "9.1.2.5 Message digest function".
	 *
	 * @return {@link String} the algorithm MSO identifier
	 */
	public String getMSOId() {
		return msoId;
	}

	/**
	 * Get the salt length (PSS)
	 * 
	 * @return the salt length
	 */
	public int getSaltLength() {
		return saltLength;
	}

	/**
	 * Get a new instance of MessageDigest for the current digestAlgorithm
	 * 
	 * @return an instance of MessageDigest
	 * @throws NoSuchAlgorithmException
	 *                                  if the algorithm is not supported
	 */
	public MessageDigest getMessageDigest() throws NoSuchAlgorithmException {
		return MessageDigest.getInstance(javaName);
	}

	/**
	 * Get a new instance of MessageDigest for the current digestAlgorithm
	 * 
	 * @param provider
	 *                 the security provider to be used
	 * 
	 * @return an instance of MessageDigest
	 * @throws NoSuchAlgorithmException
	 *                                  if the algorithm is not supported
	 */
	public MessageDigest getMessageDigest(Provider provider) throws NoSuchAlgorithmException {
		return MessageDigest.getInstance(javaName, provider);
	}

}
