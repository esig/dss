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
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Map.Entry;

/**
 * Supported digest algorithms.
 */
public enum DigestAlgorithm implements OidAndUriBasedEnum {

	// see DEPRECATED http://www.w3.org/TR/2012/WD-xmlsec-algorithms-20120105/
	// see http://www.w3.org/TR/2013/NOTE-xmlsec-algorithms-20130411/
	/** SHA-1 */
	SHA1(20),

	/** SHA-224 */
	SHA224(28),

	/** SHA-256 */
	SHA256(32),

	/** SHA-384 */
	SHA384(48),

	/** SHA-512 */
	SHA512(64),

	// see https://tools.ietf.org/html/rfc6931
	/** SHA3-224 */
	SHA3_224(28),

	/** SHA3-256 */
	SHA3_256(32),

	/** SHA3-384 */
	SHA3_384(48),

	/** SHA3-512 */
	SHA3_512(64),

	/** SHAKE-128 */
	SHAKE128,

	/** SHAKE-128 + output 256bits */
	SHAKE128_256,

	/** SHAKE-256 */
	SHAKE256,

	/** SHAKE-256 + output 512bits */
	SHAKE256_512,

	/** RIPEMD160 */
	RIPEMD160,

	/** MD2 */
	MD2,

	/** MD5 */
	MD5,

	/** WHIRLPOOL */
	WHIRLPOOL;

	/** Default message error to be thrown in case of an unsupported algorithm exception */
	private static final String UNSUPPORTED_ALGORITHM_MESSAGE = "Unsupported algorithm: %s";

	/** Salt length for MGF usage */
	private final int saltLength;

	/** Map of digest algorithm names */
	private static final Map<String, DigestAlgorithm> NAME_ALGORITHMS = registerNameAlgorithms();

	/** Map of digest algorithm names by algorithms */
	private static final Map<DigestAlgorithm, String> NAME_ALGORITHMS_FOR_KEY = registerReverseMap(NAME_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerNameAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("SHA1", SHA1);
		map.put("SHA224", SHA224);
		map.put("SHA256", SHA256);
		map.put("SHA384", SHA384);
		map.put("SHA512", SHA512);
		map.put("SHA3-224", SHA3_224);
		map.put("SHA3-256", SHA3_256);
		map.put("SHA3-384", SHA3_384);
		map.put("SHA3-512", SHA3_512);
		map.put("SHAKE-128", SHAKE128);
		map.put("SHAKE128-256", SHAKE128_256);
		map.put("SHAKE-256", SHAKE256);
		map.put("SHAKE256-512", SHAKE256_512);
		map.put("RIPEMD160", RIPEMD160);
		map.put("MD2", MD2);
		map.put("MD5", MD5);
		map.put("WHIRLPOOL", WHIRLPOOL);
		return map;
	}

	/** Map of JCE algorithm names */
	private static final Map<String, DigestAlgorithm> JAVA_ALGORITHMS = registerJavaAlgorithms();

	/** Map of JCE algorithm names by algorithms */
	private static final Map<DigestAlgorithm, String> JAVA_ALGORITHMS_FOR_KEY = registerReverseMap(JAVA_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerJavaAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("SHA-1", SHA1);
		map.put("SHA-224", SHA224);
		map.put("SHA-256", SHA256);
		map.put("SHA-384", SHA384);
		map.put("SHA-512", SHA512);
		map.put("SHA3-224", SHA3_224);
		map.put("SHA3-256", SHA3_256);
		map.put("SHA3-384", SHA3_384);
		map.put("SHA3-512", SHA3_512);
		map.put("SHAKE-128", SHAKE128);
		map.put("SHAKE128-256", SHAKE128_256);
		map.put("SHAKE-256", SHAKE256);
		map.put("SHAKE256-512", SHAKE256_512);
		map.put("RIPEMD160", RIPEMD160);
		map.put("MD2", MD2);
		map.put("MD5", MD5);
		map.put("WHIRLPOOL", WHIRLPOOL);
		return map;
	}

	/** Map of digest algorithm OIDs */
	private static final Map<String, DigestAlgorithm> OID_ALGORITHMS = registerOidAlgorithms();

	/** Map of digest algorithm OIDs by algorithms */
	private static final Map<DigestAlgorithm, String> OID_ALGORITHMS_FOR_KEY = registerReverseMap(OID_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerOidAlgorithms() {
		/*
		 * RFC 2313
		 * "MD2", "1.2.840.113549.2.2"
		 * "MD4", "1.2.840.113549.2.4"
		 * "MD5", "1.2.840.113549.2.5"
		 */
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("1.3.14.3.2.26", SHA1);
		map.put("2.16.840.1.101.3.4.2.4", SHA224);
		map.put("2.16.840.1.101.3.4.2.1", SHA256);
		map.put("2.16.840.1.101.3.4.2.2", SHA384);
		map.put("2.16.840.1.101.3.4.2.3", SHA512);
		map.put("2.16.840.1.101.3.4.2.7", SHA3_224);
		map.put("2.16.840.1.101.3.4.2.8", SHA3_256);
		map.put("2.16.840.1.101.3.4.2.9", SHA3_384);
		map.put("2.16.840.1.101.3.4.2.10", SHA3_512);
		map.put("2.16.840.1.101.3.4.2.11", SHAKE128);
		map.put("2.16.840.1.101.3.4.2.17", SHAKE128_256);
		map.put("2.16.840.1.101.3.4.2.12", SHAKE256);
		map.put("2.16.840.1.101.3.4.2.18", SHAKE256_512);
		map.put("1.3.36.3.2.1", RIPEMD160);
		map.put("1.2.840.113549.2.2", MD2);
		map.put("1.2.840.113549.2.5", MD5);
		map.put("1.0.10118.3.0.55", WHIRLPOOL);
		return map;
	}

	/** Map of XML digest algorithm URIs */
	private static final Map<String, DigestAlgorithm> XML_ALGORITHMS = registerXmlAlgorithms();

	/** Map of XML digest algorithm URIs by algorithms */
	private static final Map<DigestAlgorithm, String> XML_ALGORITHMS_FOR_KEY = registerReverseMap(XML_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerXmlAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("http://www.w3.org/2000/09/xmldsig#sha1", SHA1);
		map.put("http://www.w3.org/2001/04/xmldsig-more#sha224", SHA224);
		map.put("http://www.w3.org/2001/04/xmlenc#sha256", SHA256);
		map.put("http://www.w3.org/2001/04/xmldsig-more#sha384", SHA384);
		map.put("http://www.w3.org/2001/04/xmlenc#sha512", SHA512);
		map.put("http://www.w3.org/2007/05/xmldsig-more#sha3-224", SHA3_224);
		map.put("http://www.w3.org/2007/05/xmldsig-more#sha3-256", SHA3_256);
		map.put("http://www.w3.org/2007/05/xmldsig-more#sha3-384", SHA3_384);
		map.put("http://www.w3.org/2007/05/xmldsig-more#sha3-512", SHA3_512);
		map.put("http://www.w3.org/2001/04/xmlenc#ripemd160", RIPEMD160);
		map.put("http://www.w3.org/2001/04/xmldsig-more#md2", MD2);
		map.put("http://www.w3.org/2001/04/xmldsig-more#md5", MD5);
		map.put("http://www.w3.org/2007/05/xmldsig-more#whirlpool", WHIRLPOOL);
		return map;
	}

	/**
	 * Map of JAdES digest algorithm identifiers as defined in ETSI TS 119 182-1 v1.1.1,
	 * Annex E "Digest algorithms identifiers for JAdES signatures"
	 */
	private static final Map<String, DigestAlgorithm> JADES_V111_ALGORITHMS = registerJAdESAlgorithms();

	/**
	 * Map of JAdES digest algorithm identifiers by algorithms as defined in ETSI TS 119 182-1 v1.1.1
	 */
	private static final Map<DigestAlgorithm, String> JADES_v111_ALGORITHMS_FOR_KEY = registerReverseMap(JADES_V111_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerJAdESAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("S224", SHA224);
		map.put("S256", SHA256);
		map.put("S384", SHA384);
		map.put("S512", SHA512);
		map.put("S3-256", SHA3_256);
		map.put("S3-384", SHA3_384);
		map.put("S3-512", SHA3_512);
		return map;
	}

	/** Map of IANA Hash Algorithm Registry identifiers */
	private static final Map<String, DigestAlgorithm> IANA_HASH_REGISTRY_ALGORITHMS = registerIANAHashRegistryAlgorithms();

	/** Map of Hash Algorithm Registry identifiers by algorithms */
	private static final Map<DigestAlgorithm, String> IANA_HASH_REGISTRY_ALGORITHMS_FOR_KEY = registerReverseMap(IANA_HASH_REGISTRY_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerIANAHashRegistryAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("sha-256", SHA256);
		map.put("sha-384", SHA384);
		map.put("sha-512", SHA512);
		map.put("sha3-224", SHA3_224);
		map.put("sha3-256", SHA3_256);
		map.put("sha3-384", SHA3_384);
		map.put("sha3-512", SHA3_512);
		return map;
	}

	/** Map of JAdES HTTP Header digest algorithm identifiers */
	private static final Map<String, DigestAlgorithm> HTTP_HEADER_ALGORITHMS = registerHttpHeaderAlgorithms();

	/** Map of JAdES HTTP Header digest algorithm identifiers by algorithms */
	private static final Map<DigestAlgorithm, String> HTTP_HEADER_ALGORITHMS_FOR_KEY = registerReverseMap(HTTP_HEADER_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerHttpHeaderAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("SHA", SHA1);
		map.put("SHA-256", SHA256);
		map.put("SHA-512", SHA512);
		map.put("MD5", MD5);
		return map;
	}

	/** Map of Subresource Integrity digest algorithm identifiers */
	private static final Map<String, DigestAlgorithm> SR_INTEGRITY_ALGORITHMS = registerSubresourceIntegrityAlgorithms();

	/** Map of Subresource Integrity digest algorithm identifiers by algorithms */
	private static final Map<DigestAlgorithm, String> SR_INTEGRITY_ALGORITHMS_FOR_KEY = registerReverseMap(SR_INTEGRITY_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerSubresourceIntegrityAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("sha256", SHA256);
		map.put("sha384", SHA384);
		map.put("sha512", SHA512);
		return map;
	}

	/** Map of COSE digest algorithm identifiers */
	private static final Map<Long, DigestAlgorithm> COSE_ALGORITHMS = registerCoseAlgorithms();

	/** Map of COSE digest algorithm identifiers by algorithms */
	private static final Map<DigestAlgorithm, Long> COSE_ALGORITHMS_FOR_KEY = registerReverseMap(COSE_ALGORITHMS);

	private static Map<Long, DigestAlgorithm> registerCoseAlgorithms() {
		final Map<Long, DigestAlgorithm> map = new HashMap<>();
		map.put(-14L, SHA1);
		map.put(-16L, SHA256);
		map.put(-18L, SHAKE128_256);
		map.put(-43L, SHA384);
		map.put(-44L, SHA512);
		map.put(-45L, SHAKE256_512);
		return map;
	}

	/** Map of MobileSecurityObject digest algorithm identifiers */
	private static final Map<String, DigestAlgorithm> MSO_ALGORITHMS = registerMsoAlgorithms();

	/** Map of MobileSecurityObject digest algorithm identifiers by algorithms */
	private static final Map<DigestAlgorithm, String> MSO_ALGORITHMS_FOR_KEY = registerReverseMap(MSO_ALGORITHMS);

	private static Map<String, DigestAlgorithm> registerMsoAlgorithms() {
		final Map<String, DigestAlgorithm> map = new HashMap<>();
		map.put("SHA-256", SHA256);
		map.put("SHA-384", SHA384);
		map.put("SHA-512", SHA512);
		return map;
	}

	private static <T> Map<DigestAlgorithm, T> registerReverseMap(final Map<T, DigestAlgorithm> sourceMap) {
		final Map<DigestAlgorithm, T> map = new EnumMap<>(DigestAlgorithm.class);
		for (final Entry<T, DigestAlgorithm> entry : sourceMap.entrySet()) {
			map.put(entry.getValue(), entry.getKey());
		}
		return map;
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
		return getAlgorithm(NAME_ALGORITHMS, name);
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
		final DigestAlgorithm algorithm = NAME_ALGORITHMS.get(name);
		return algorithm != null ? algorithm : defaultValue;
	}

	/**
	 * Returns indication if the algorithm with given {@code name} is supported
	 *
	 * @param name
	 *             {@link String} target algorithm's name
	 * @return TRUE if the algorithm is supported, FALSE otherwise
	 */
	public static boolean isSupportedAlgorithm(final String name) {
		return NAME_ALGORITHMS.containsKey(name);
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
		return getAlgorithm(JAVA_ALGORITHMS, javaName);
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
		return getAlgorithm(OID_ALGORITHMS, oid);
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
		return getAlgorithm(XML_ALGORITHMS, xmlName);
	}

	/**
	 * Returns the digest algorithm associated with the given identifier for JAdES signatures.
	 * This method verifies correspondence of an algorithm definition against IANA Hash Registry
	 * and TS 119 182-1 v1.1.1, whatever matches first.
	 *
	 * @param algoId {@link String} JAdES algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forJAdES(final String algoId) {
		DigestAlgorithm algorithm = IANA_HASH_REGISTRY_ALGORITHMS.get(algoId);
		if (algorithm == null) {
			algorithm = JADES_V111_ALGORITHMS.get(algoId);
		}
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, algoId));
		}
		return algorithm;
	}

	/**
	 * (Legacy) Returns the digest algorithm associated with the given identifier, according
	 * to TS 119 182-1 v1.1.1 (historical), Annex E (Digest algorithms identifiers for JAdES signatures)
	 *
	 * @param algoId {@link String} JAdES algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forJAdESv111(final String algoId) {
		return getAlgorithm(JADES_V111_ALGORITHMS, algoId);
	}

	/**
	 * Returns the digest algorithm associated with the given identifier, according
	 * to IANA "Named Information Hash Algorithm Registry"
	 *
	 * @param algoId {@link String} IANA hash algorithm identifier
	 * @return the digest algorithm linked to the given identifier
	 * @throws IllegalArgumentException if the name doesn't match any digest
	 *                                  algorithm
	 */
	public static DigestAlgorithm forIANAHashRegistry(final String algoId) {
		return getAlgorithm(IANA_HASH_REGISTRY_ALGORITHMS, algoId);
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
		return getAlgorithm(HTTP_HEADER_ALGORITHMS, hashName);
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
		return getAlgorithm(IANA_HASH_REGISTRY_ALGORITHMS, sdJwtId);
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
		return getAlgorithm(SR_INTEGRITY_ALGORITHMS, srIntegrityId);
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
		return getAlgorithm(COSE_ALGORITHMS, algoId);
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
		return getAlgorithm(MSO_ALGORITHMS, algoId);
	}

	private static <T> DigestAlgorithm getAlgorithm(final Map<T, DigestAlgorithm> algorithms, final T identifier) {
		final DigestAlgorithm algorithm = algorithms.get(identifier);
		if (algorithm == null) {
			throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGORITHM_MESSAGE, identifier));
		}
		return algorithm;
	}

	/**
	 * The default constructor.
	 */
	DigestAlgorithm() {
		this(0);
	}

	/**
	 * Constructor with MGF salt length.
	 *
	 * @param saltLength salt length for MGF
	 */
	DigestAlgorithm(final int saltLength) {
		this.saltLength = saltLength;
	}

	/**
	 * Get the algorithm name
	 *
	 * @return the algorithm name
	 */
	public String getName() {
		return NAME_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the JCE algorithm name
	 *
	 * @return the java algorithm name
	 */
	public String getJavaName() {
		return JAVA_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm OID
	 *
	 * @return the ASN1 algorithm OID
	 */
	@Override
	public String getOid() {
		return OID_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm uri
	 *
	 * @return the algorithm uri
	 */
	@Override
	public String getUri() {
		return XML_ALGORITHMS_FOR_KEY.get(this);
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
		return JADES_v111_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm id as defined in IANA Hash egistry, used in JAdES Signatures.
	 * <p>
	 * IANA "Named Information Hash Algorithm Registry"
	 *
	 * @return the algorithm JAdES identifier
	 */
	public String getIANAHashRegistryId() {
		return IANA_HASH_REGISTRY_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm name according to RFC 5843
	 *
	 * @return the algorithm name
	 */
	public String getHttpHeaderAlgo() {
		return HTTP_HEADER_ALGORITHMS_FOR_KEY.get(this);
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
		return IANA_HASH_REGISTRY_ALGORITHMS_FOR_KEY.get(this);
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
		return SR_INTEGRITY_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm Id used in COSE Signatures.
	 * IANA COSE Algorithms registry: COSE Algorithms
	 *
	 * @return the algorithm COSE identifier
	 */
	public Long getCoseId() {
		return COSE_ALGORITHMS_FOR_KEY.get(this);
	}

	/**
	 * Get the algorithm Id used in MobileSecurityObject structure of mdoc.
	 * Values are defined in ISO/IEC 18013-5 "9.1.2.5 Message digest function".
	 *
	 * @return {@link String} the algorithm MSO identifier
	 */
	public String getMSOId() {
		return MSO_ALGORITHMS_FOR_KEY.get(this);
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
		return MessageDigest.getInstance(getJavaName());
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
		return MessageDigest.getInstance(getJavaName(), provider);
	}

}