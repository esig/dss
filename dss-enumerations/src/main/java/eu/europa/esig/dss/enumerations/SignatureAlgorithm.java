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

import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;

/**
 * Supported signature algorithms.
 */
public enum SignatureAlgorithm implements OidAndUriBasedEnum {

    /**
     * RSA without digest algorithm
     */
    RSA_RAW(EncryptionAlgorithm.RSA, null),

    /**
     * RSA with SHA-1
     */
    RSA_SHA1(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA1),

    /**
     * RSA with SHA-224
     */
    RSA_SHA224(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA224),

    /**
     * RSA with SHA-256
     */
    RSA_SHA256(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA256),

    /**
     * RSA with SHA-384
     */
    RSA_SHA384(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA384),

    /**
     * RSA with SHA-512
     */
    RSA_SHA512(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA512),

    /**
     * RSA with SHA3-224
     */
    RSA_SHA3_224(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA3_224),

    /**
     * RSA with SHA3-256
     */
    RSA_SHA3_256(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA3_256),

    /**
     * RSA with SHA3-384
     */
    RSA_SHA3_384(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA3_384),

    /**
     * RSA with SHA3-512
     */
    RSA_SHA3_512(EncryptionAlgorithm.RSA, DigestAlgorithm.SHA3_512),

    /**
     * RSA with MGF1 without digest algorithm
     */
    RSA_SSA_PSS_RAW_MGF1(EncryptionAlgorithm.RSASSA_PSS, null),

    /**
     * RSA with MGF1 with SHA-1
     */
    RSA_SSA_PSS_SHA1_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA1),

    /**
     * RSA with MGF1 with SHA-224
     */
    RSA_SSA_PSS_SHA224_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA224),

    /**
     * RSA with MGF1 with SHA-256
     */
    RSA_SSA_PSS_SHA256_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA256),

    /**
     * RSA with MGF1 with SHA-384
     */
    RSA_SSA_PSS_SHA384_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA384),

    /**
     * RSA with MGF1 with SHA-512
     */
    RSA_SSA_PSS_SHA512_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA512),

    /**
     * RSA with MGF1 with SHA3-224
     */
    RSA_SSA_PSS_SHA3_224_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA3_224),

    /**
     * RSA with MGF1 with SHA3-256
     */
    RSA_SSA_PSS_SHA3_256_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA3_256),

    /**
     * RSA with MGF1 with SHA3-384
     */
    RSA_SSA_PSS_SHA3_384_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA3_384),

    /**
     * RSA with MGF1 with SHA3-512
     */
    RSA_SSA_PSS_SHA3_512_MGF1(EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA3_512),

    /**
     * RSA with RIPEMD160
     */
    RSA_RIPEMD160(EncryptionAlgorithm.RSA, DigestAlgorithm.RIPEMD160),

    /**
     * RSA with MD2
     */
    RSA_MD2(EncryptionAlgorithm.RSA, DigestAlgorithm.MD2),

    /**
     * RSA with MD5
     */
    RSA_MD5(EncryptionAlgorithm.RSA, DigestAlgorithm.MD5),

    /**
     * ECDSA without digest algorithm
     */
    ECDSA_RAW(EncryptionAlgorithm.ECDSA, null),

    /**
     * ECDSA with SHA-1
     */
    ECDSA_SHA1(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA1),

    /**
     * ECDSA with SHA-224
     */
    ECDSA_SHA224(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA224),

    /**
     * ECDSA with SHA-256
     */
    ECDSA_SHA256(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256),

    /**
     * ECDSA with SHA-384
     */
    ECDSA_SHA384(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA384),

    /**
     * ECDSA with SHA-512
     */
    ECDSA_SHA512(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA512),

    /**
     * ECDSA with SHA3-224
     */
    ECDSA_SHA3_224(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA3_224),

    /**
     * ECDSA with SHA3-256
     */
    ECDSA_SHA3_256(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA3_256),

    /**
     * ECDSA with SHA3-384
     */
    ECDSA_SHA3_384(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA3_384),

    /**
     * ECDSA with SHA3-512
     */
    ECDSA_SHA3_512(EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA3_512),

    /**
     * ECDSA with RIPEMD160
     */
    ECDSA_RIPEMD160(EncryptionAlgorithm.ECDSA, DigestAlgorithm.RIPEMD160),

    /**
     * PLAIN-ECDSA with SHA-1
     */
    PLAIN_ECDSA_SHA1(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA1),

    /**
     * PLAIN-ECDSA with SHA-224
     */
    PLAIN_ECDSA_SHA224(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA224),

    /**
     * PLAIN-ECDSA with SHA-256
     */
    PLAIN_ECDSA_SHA256(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA256),

    /**
     * PLAIN-ECDSA with SHA-384
     */
    PLAIN_ECDSA_SHA384(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA384),

    /**
     * PLAIN-ECDSA with SHA-512
     */
    PLAIN_ECDSA_SHA512(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA512),

    /**
     * PLAIN-ECDSA with SHA3-224
     */
    PLAIN_ECDSA_SHA3_224(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA3_224),

    /**
     * PLAIN-ECDSA with SHA3-256
     */
    PLAIN_ECDSA_SHA3_256(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA3_256),

    /**
     * PLAIN-ECDSA with SHA3-384
     */
    PLAIN_ECDSA_SHA3_384(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA3_384),

    /**
     * PLAIN-ECDSA with SHA3-512
     */
    PLAIN_ECDSA_SHA3_512(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.SHA3_512),

    /**
     * PLAIN-ECDSA with RIPEMD160
     */
    PLAIN_ECDSA_RIPEMD160(EncryptionAlgorithm.PLAIN_ECDSA, DigestAlgorithm.RIPEMD160),

    /**
     * DSA without digest algorithm
     */
    DSA_RAW(EncryptionAlgorithm.DSA, null),

    /**
     * DSA with SHA-1
     */
    DSA_SHA1(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA1),

    /**
     * DSA with SHA-224
     */
    DSA_SHA224(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA224),

    /**
     * DSA with SHA-256
     */
    DSA_SHA256(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA256),

    /**
     * DSA with SHA-384
     */
    DSA_SHA384(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA384),

    /**
     * DSA with SHA-512
     */
    DSA_SHA512(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA512),

    /**
     * DSA with SHA3-224
     */
    DSA_SHA3_224(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA3_224),

    /**
     * DSA with SHA3-256
     */
    DSA_SHA3_256(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA3_256),

    /**
     * DSA with SHA3-384
     */
    DSA_SHA3_384(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA3_384),

    /**
     * DSA with SHA3-512
     */
    DSA_SHA3_512(EncryptionAlgorithm.DSA, DigestAlgorithm.SHA3_512),

    /**
     * HMAC with SHA-1
     */
    HMAC_SHA1(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA1),

    /**
     * HMAC with SHA-224
     */
    HMAC_SHA224(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA224),

    /**
     * HMAC with SHA-256
     */
    HMAC_SHA256(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA256),

    /**
     * HMAC with SHA-384
     */
    HMAC_SHA384(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA384),

    /**
     * HMAC with SHA-512
     */
    HMAC_SHA512(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA512),

    /**
     * HMAC with SHA3-224
     */
    HMAC_SHA3_224(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA3_224),

    /**
     * HMAC with SHA3-256
     */
    HMAC_SHA3_256(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA3_256),

    /**
     * HMAC with SHA3-384
     */
    HMAC_SHA3_384(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA3_384),

    /**
     * HMAC with SHA3-512
     */
    HMAC_SHA3_512(EncryptionAlgorithm.HMAC, DigestAlgorithm.SHA3_512),

    /**
     * HMAC with RIPEMD160
     */
    HMAC_RIPEMD160(EncryptionAlgorithm.HMAC, DigestAlgorithm.RIPEMD160),

    // https://tools.ietf.org/html/rfc8419#section-3.1
    /**
     * EDDSA with SHA512
     */
    ED25519(EncryptionAlgorithm.EDDSA, DigestAlgorithm.SHA512),

    /**
     * EDDSA with SHAKE256-512
     */
    ED448(EncryptionAlgorithm.EDDSA, DigestAlgorithm.SHAKE256_512),

    /**
     * ML-DSA with parameter set 44
     */
    ML_DSA_44(EncryptionAlgorithm.ML_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * ML-DSA with parameter set 65
     */
    ML_DSA_65(EncryptionAlgorithm.ML_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * ML-DSA with parameter set 87
     */
    ML_DSA_87(EncryptionAlgorithm.ML_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * SLH-DSA with SHA2-128s
     */
    SLH_DSA_SHA2_128S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA256),

    /**
     * SLH-DSA with SHA2-128f
     */
    SLH_DSA_SHA2_128F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA256),

    /**
     * SLH-DSA with SHA2-192s
     */
    SLH_DSA_SHA2_192S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * SLH-DSA with SHA2-192f
     */
    SLH_DSA_SHA2_192F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * SLH-DSA with SHA2-256s
     */
    SLH_DSA_SHA2_256S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * SLH-DSA with SHA2-256f
     */
    SLH_DSA_SHA2_256F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * SLH-DSA with SHAKE-128s
     */
    SLH_DSA_SHAKE_128S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * SLH-DSA with SHAKE-128f
     */
    SLH_DSA_SHAKE_128F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * SLH-DSA with SHAKE-192s
     */
    SLH_DSA_SHAKE_192S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * SLH-DSA with SHAKE-192f
     */
    SLH_DSA_SHAKE_192F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * SLH-DSA with SHAKE-256s
     */
    SLH_DSA_SHAKE_256S(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * SLH-DSA with SHAKE-256f
     */
    SLH_DSA_SHAKE_256F(EncryptionAlgorithm.SLH_DSA, DigestAlgorithm.SHAKE256),

    /**
     * HashSLH-DSA with SHA2-128s and SHA-256
     */
    HASH_SLH_DSA_SHA2_128S_SHA256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA256),

    /**
     * HashSLH-DSA with SHA2-128f and SHA-256
     */
    HASH_SLH_DSA_SHA2_128F_SHA256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA256),

    /**
     * HashSLH-DSA with SHA2-192s and SHA-512
     */
    HASH_SLH_DSA_SHA2_192S_SHA512(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * HashSLH-DSA with SHA2-192f and SHA-512
     */
    HASH_SLH_DSA_SHA2_192F_SHA512(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * HashSLH-DSA with SHA2-256s and SHA-512
     */
    HASH_SLH_DSA_SHA2_256S_SHA512(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * HashSLH-DSA with SHA2-256f and SHA-512
     */
    HASH_SLH_DSA_SHA2_256F_SHA512(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHA512),

    /**
     * HashSLH-DSA with SHAKE-128s and SHAKE-128
     */
    HASH_SLH_DSA_SHAKE_128S_SHAKE128(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE128_256),

    /**
     * HashSLH-DSA with SHAKE-128f and SHAKE-128
     */
    HASH_SLH_DSA_SHAKE_128F_SHAKE128(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE128_256),

    /**
     * HashSLH-DSA with SHAKE-192s and SHAKE-256
     */
    HASH_SLH_DSA_SHAKE_192S_SHAKE256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * HashSLH-DSA with SHAKE-192f and SHAKE-256
     */
    HASH_SLH_DSA_SHAKE_192F_SHAKE256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * HashSLH-DSA with SHAKE-256s and SHAKE-256
     */
    HASH_SLH_DSA_SHAKE_256S_SHAKE256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE256_512),

    /**
     * HashSLH-DSA with SHAKE-256f and SHAKE-256
     */
    HASH_SLH_DSA_SHAKE_256F_SHAKE256(EncryptionAlgorithm.HASH_SLH_DSA, DigestAlgorithm.SHAKE256_512);

    /**
     * The encryption algorithm
     */
    private final EncryptionAlgorithm encryptionAlgo;

    /**
     * The digest algorithm
     */
    private final DigestAlgorithm digestAlgo;

    /**
     * OID URI (RFC 3061)
     */
    private static final String OID_NAMESPACE_PREFIX = "urn:oid:";

    /**
     * Unsupported algorithm error string
     */
    private static final String UNSUPPORTED_ALGO_MSG = "Unsupported algorithm: %s";

    /**
     * Map of XML algorithm URI with the signature algorithms (http://www.w3.org/TR/2013/NOTE-xmlsec-algorithms-20130411/)
     */
    private static final Map<String, SignatureAlgorithm> XML_ALGORITHMS = registerXmlAlgorithms();

    /**
     * Map of signature algorithms with the XML URIs
     */
    private static final Map<SignatureAlgorithm, String> XML_ALGORITHMS_FOR_KEY = registerXmlAlgorithmsForKey();

    private static Map<String, SignatureAlgorithm> registerXmlAlgorithms() {

        Map<String, SignatureAlgorithm> xmlAlgorithms = new HashMap<>();
        xmlAlgorithms.put("http://www.w3.org/2000/09/xmldsig#rsa-sha1", RSA_SHA1);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-sha224", RSA_SHA224);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", RSA_SHA256);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", RSA_SHA384);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", RSA_SHA512);

        // https://tools.ietf.org/html/rfc6931#section-2.3.10
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1", RSA_SSA_PSS_SHA1_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1", RSA_SSA_PSS_SHA224_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1", RSA_SSA_PSS_SHA256_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1", RSA_SSA_PSS_SHA384_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1", RSA_SSA_PSS_SHA512_MGF1);

        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1", RSA_SSA_PSS_SHA3_224_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1", RSA_SSA_PSS_SHA3_256_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1", RSA_SSA_PSS_SHA3_384_MGF1);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1", RSA_SSA_PSS_SHA3_512_MGF1);

        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160", RSA_RIPEMD160);
        // Support of not standard AT algorithm name
        // http://www.rfc-editor.org/rfc/rfc4051.txt --> http://www.rfc-editor.org/errata_search.php?rfc=4051
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more/rsa-ripemd160", RSA_RIPEMD160);

        // Following algorithms are not in ETSI TS 102 176-1 V2.0.0:
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-md5", RSA_MD5);
//		xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#rsa-md2", RSA_MD2);
        // Following end.
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1", ECDSA_SHA1);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224", ECDSA_SHA224);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", ECDSA_SHA256);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", ECDSA_SHA384);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", ECDSA_SHA512);
        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-224", ECDSA_SHA3_224);
        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256", ECDSA_SHA3_256);
        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384", ECDSA_SHA3_384);
        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512", ECDSA_SHA3_512);
        xmlAlgorithms.put("http://www.w3.org/2007/05/xmldsig-more#ecdsa-ripemd160", ECDSA_RIPEMD160);

        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519", ED25519);
        xmlAlgorithms.put("http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448", ED448);

        xmlAlgorithms.put("http://www.w3.org/2000/09/xmldsig#dsa-sha1", DSA_SHA1);
        xmlAlgorithms.put("http://www.w3.org/2009/xmldsig11#dsa-sha256", DSA_SHA256);
        // Following algorithms are not in ETSI TS 102 176-1 V2.0.0:
        xmlAlgorithms.put("http://www.w3.org/2000/09/xmldsig#hmac-sha1", HMAC_SHA1);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#hmac-sha224", HMAC_SHA224);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", HMAC_SHA256);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", HMAC_SHA384);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", HMAC_SHA512);
        xmlAlgorithms.put("http://www.w3.org/2001/04/xmldsig-more#hmac-ripemd160", HMAC_RIPEMD160);
        // Following end.

        if (Boolean.getBoolean("eu.europa.esig.dss.xades.pqc.enable_ietf_draft_eastlake_rfc9231bis_xmlsec_uris")) {
            // TODO From a draft but not present in the standard at the moment
            // https://www.ietf.org/archive/id/draft-eastlake-rfc9231bis-xmlsec-uris-09.html#name-ml-dsa
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44", ML_DSA_44);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65", ML_DSA_65);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87", ML_DSA_87);

            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s", SLH_DSA_SHA2_128S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f", SLH_DSA_SHA2_128F);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s", SLH_DSA_SHA2_192S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f", SLH_DSA_SHA2_192F);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s", SLH_DSA_SHA2_256S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f", SLH_DSA_SHA2_256F);

            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s", SLH_DSA_SHAKE_128S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f", SLH_DSA_SHAKE_128F);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s", SLH_DSA_SHAKE_192S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f", SLH_DSA_SHAKE_192F);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s", SLH_DSA_SHAKE_256S);
            xmlAlgorithms.put("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f", SLH_DSA_SHAKE_256F);
        }

        return xmlAlgorithms;
    }

    private static Map<SignatureAlgorithm, String> registerXmlAlgorithmsForKey() {
        Map<SignatureAlgorithm, String> xmlAlgorithms = new EnumMap<>(SignatureAlgorithm.class);
        for (Entry<String, SignatureAlgorithm> entry : XML_ALGORITHMS.entrySet()) {
            xmlAlgorithms.put(entry.getValue(), entry.getKey());
            ensurePlainECDSA(xmlAlgorithms, entry.getValue(), entry.getKey());
        }
        return xmlAlgorithms;
    }

    /**
     * Map of signature algorithm OIDs
     */
    private static final Map<String, SignatureAlgorithm> OID_ALGORITHMS = registerOIDAlgorithms();

    /**
     * Map of signature algorithm OIDs by algorithms
     */
    private static final Map<SignatureAlgorithm, String> OID_ALGORITHMS_FOR_KEY = registerOidAlgorithmsForKey();

    private static Map<String, SignatureAlgorithm> registerOIDAlgorithms() {

        Map<String, SignatureAlgorithm> oidAlgorithms = new HashMap<>();

        oidAlgorithms.put("1.2.840.113549.1.1.5", RSA_SHA1);
        oidAlgorithms.put("1.3.14.3.2.29", RSA_SHA1);
        oidAlgorithms.put("1.2.840.113549.1.1.14", RSA_SHA224);
        oidAlgorithms.put("1.2.840.113549.1.1.11", RSA_SHA256);
        oidAlgorithms.put("1.2.840.113549.1.1.12", RSA_SHA384);
        oidAlgorithms.put("1.2.840.113549.1.1.13", RSA_SHA512);
        oidAlgorithms.put("1.3.36.3.3.1.2", RSA_RIPEMD160);

        oidAlgorithms.put("2.16.840.1.101.3.4.3.13", RSA_SHA3_224);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.14", RSA_SHA3_256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.15", RSA_SHA3_384);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.16", RSA_SHA3_512);

        oidAlgorithms.put("1.2.840.113549.1.1.4", RSA_MD5);
        oidAlgorithms.put("1.2.840.113549.1.1.2", RSA_MD2);
        /**
         * RFC 2313:<br>
         * "md2WithRSAEncryption", 1.2.840.113549.1.1.2<br>
         * "md4WithRSAEncryption", 1.2.840.113549.1.1.3<br>
         * "md5WithRSAEncryption", 1.2.840.113549.1.1.4<br>
         */

        oidAlgorithms.put("1.2.840.10045.4.1", ECDSA_SHA1);
        oidAlgorithms.put("1.2.840.10045.4.3.1", ECDSA_SHA224);
        oidAlgorithms.put("1.2.840.10045.4.3.2", ECDSA_SHA256);
        oidAlgorithms.put("1.2.840.10045.4.3.3", ECDSA_SHA384);
        oidAlgorithms.put("1.2.840.10045.4.3.4", ECDSA_SHA512);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.6", ECDSA_RIPEMD160);

        /*
         * id-ecdsa-with-sha3-256 {joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
         * nistAlgorithm(4) sigAlgs(3) 10}
         * NIST CSOR [18]
         * id-ecdsa-with-sha3-384 {joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
         * nistAlgorithm(4) sigAlgs(3) 11}
         * NIST CSOR [18]
         * id-ecdsa-with-sha3-512 {joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
         * nistAlgorithm(4) sigAlgs(3) 12}
         */
        oidAlgorithms.put("2.16.840.1.101.3.4.3.9", ECDSA_SHA3_224);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.10", ECDSA_SHA3_256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.11", ECDSA_SHA3_384);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.12", ECDSA_SHA3_512);

        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.1", PLAIN_ECDSA_SHA1);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.2", PLAIN_ECDSA_SHA224);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.3", PLAIN_ECDSA_SHA256);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.4", PLAIN_ECDSA_SHA384);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.5", PLAIN_ECDSA_SHA512);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.6", PLAIN_ECDSA_RIPEMD160);

        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.8", PLAIN_ECDSA_SHA3_224);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.9", PLAIN_ECDSA_SHA3_256);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.10", PLAIN_ECDSA_SHA3_384);
        oidAlgorithms.put("0.4.0.127.0.7.1.1.4.1.11", PLAIN_ECDSA_SHA3_512);

        oidAlgorithms.put("1.3.101.112", ED25519);
        oidAlgorithms.put("1.3.101.113", ED448);

        oidAlgorithms.put("1.2.840.10040.4.3", DSA_SHA1);
        oidAlgorithms.put("1.2.14888.3.0.1", DSA_SHA1);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.1", DSA_SHA224);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.2", DSA_SHA256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.3", DSA_SHA384);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.4", DSA_SHA512);

        oidAlgorithms.put("2.16.840.1.101.3.4.3.5", DSA_SHA3_224);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.6", DSA_SHA3_256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.7", DSA_SHA3_384);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.8", DSA_SHA3_512);

        oidAlgorithms.put("1.2.840.113549.2.7", HMAC_SHA1);
        oidAlgorithms.put("1.2.840.113549.2.8", HMAC_SHA224);
        oidAlgorithms.put("1.2.840.113549.2.9", HMAC_SHA256);
        oidAlgorithms.put("1.2.840.113549.2.10", HMAC_SHA384);
        oidAlgorithms.put("1.2.840.113549.2.11", HMAC_SHA512);
        oidAlgorithms.put("1.3.6.1.5.5.8.1.4", HMAC_RIPEMD160);

        oidAlgorithms.put("2.16.840.1.101.3.4.2.13", HMAC_SHA3_224);
        oidAlgorithms.put("2.16.840.1.101.3.4.2.14", HMAC_SHA3_256);
        oidAlgorithms.put("2.16.840.1.101.3.4.2.15", HMAC_SHA3_384);
        oidAlgorithms.put("2.16.840.1.101.3.4.2.16", HMAC_SHA3_512);

        oidAlgorithms.put("1.2.840.113549.1.1.10", RSA_SSA_PSS_SHA1_MGF1);

        oidAlgorithms.put("2.16.840.1.101.3.4.3.17", ML_DSA_44);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.18", ML_DSA_65);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.19", ML_DSA_87);

        oidAlgorithms.put("2.16.840.1.101.3.4.3.20", SLH_DSA_SHA2_128S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.21", SLH_DSA_SHA2_128F);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.22", SLH_DSA_SHA2_192S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.23", SLH_DSA_SHA2_192F);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.24", SLH_DSA_SHA2_256S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.25", SLH_DSA_SHA2_256F);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.26", SLH_DSA_SHAKE_128S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.27", SLH_DSA_SHAKE_128F);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.28", SLH_DSA_SHAKE_192S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.29", SLH_DSA_SHAKE_192F);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.30", SLH_DSA_SHAKE_256S);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.31", SLH_DSA_SHAKE_256F);

        oidAlgorithms.put("2.16.840.1.101.3.4.3.35", HASH_SLH_DSA_SHA2_128S_SHA256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.36", HASH_SLH_DSA_SHA2_128F_SHA256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.37", HASH_SLH_DSA_SHA2_192S_SHA512);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.38", HASH_SLH_DSA_SHA2_192F_SHA512);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.39", HASH_SLH_DSA_SHA2_256S_SHA512);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.40", HASH_SLH_DSA_SHA2_256F_SHA512);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.41", HASH_SLH_DSA_SHAKE_128S_SHAKE128);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.42", HASH_SLH_DSA_SHAKE_128F_SHAKE128);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.43", HASH_SLH_DSA_SHAKE_192S_SHAKE256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.44", HASH_SLH_DSA_SHAKE_192F_SHAKE256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.45", HASH_SLH_DSA_SHAKE_256S_SHAKE256);
        oidAlgorithms.put("2.16.840.1.101.3.4.3.46", HASH_SLH_DSA_SHAKE_256F_SHAKE256);

        return oidAlgorithms;
    }

    private static Map<SignatureAlgorithm, String> registerOidAlgorithmsForKey() {
        Map<SignatureAlgorithm, String> oidAlgorithms = new EnumMap<>(SignatureAlgorithm.class);
        for (Entry<String, SignatureAlgorithm> entry : OID_ALGORITHMS.entrySet()) {
            oidAlgorithms.put(entry.getValue(), entry.getKey());
        }
        return oidAlgorithms;
    }

    /**
     * Map of JAVA signature algorithm names
     */
    private static final Map<String, SignatureAlgorithm> JAVA_ALGORITHMS = registerJavaAlgorithms();

    /**
     * Map of JAVA signature algorithm names by algorithm
     */
    private static final Map<SignatureAlgorithm, String> JAVA_ALGORITHMS_FOR_KEY = registerJavaAlgorithmsForKey();

    private static Map<String, SignatureAlgorithm> registerJavaAlgorithms() {

        Map<String, SignatureAlgorithm> javaAlgorithms = new HashMap<>();

        javaAlgorithms.put("NONEwithRSA", RSA_RAW);

        javaAlgorithms.put("SHA1withRSA", RSA_SHA1);
        javaAlgorithms.put("SHA224withRSA", RSA_SHA224);
        javaAlgorithms.put("SHA256withRSA", RSA_SHA256);
        javaAlgorithms.put("SHA384withRSA", RSA_SHA384);
        javaAlgorithms.put("SHA512withRSA", RSA_SHA512);

        javaAlgorithms.put("SHA3-224withRSA", RSA_SHA3_224);
        javaAlgorithms.put("SHA3-256withRSA", RSA_SHA3_256);
        javaAlgorithms.put("SHA3-384withRSA", RSA_SHA3_384);
        javaAlgorithms.put("SHA3-512withRSA", RSA_SHA3_512);

        javaAlgorithms.put("NONEwithRSAandMGF1", RSA_SSA_PSS_RAW_MGF1);

        javaAlgorithms.put("SHA1withRSAandMGF1", RSA_SSA_PSS_SHA1_MGF1);
        javaAlgorithms.put("SHA224withRSAandMGF1", RSA_SSA_PSS_SHA224_MGF1);
        javaAlgorithms.put("SHA256withRSAandMGF1", RSA_SSA_PSS_SHA256_MGF1);
        javaAlgorithms.put("SHA384withRSAandMGF1", RSA_SSA_PSS_SHA384_MGF1);
        javaAlgorithms.put("SHA512withRSAandMGF1", RSA_SSA_PSS_SHA512_MGF1);

        javaAlgorithms.put("SHA3-224withRSAandMGF1", RSA_SSA_PSS_SHA3_224_MGF1);
        javaAlgorithms.put("SHA3-256withRSAandMGF1", RSA_SSA_PSS_SHA3_256_MGF1);
        javaAlgorithms.put("SHA3-384withRSAandMGF1", RSA_SSA_PSS_SHA3_384_MGF1);
        javaAlgorithms.put("SHA3-512withRSAandMGF1", RSA_SSA_PSS_SHA3_512_MGF1);

        javaAlgorithms.put("RIPEMD160withRSA", RSA_RIPEMD160);

        javaAlgorithms.put("MD5withRSA", RSA_MD5);
        javaAlgorithms.put("MD2withRSA", RSA_MD2);

        javaAlgorithms.put("NONEwithECDSA", ECDSA_RAW);

        javaAlgorithms.put("SHA1withECDSA", ECDSA_SHA1);
        javaAlgorithms.put("SHA224withECDSA", ECDSA_SHA224);
        javaAlgorithms.put("SHA256withECDSA", ECDSA_SHA256);
        javaAlgorithms.put("SHA384withECDSA", ECDSA_SHA384);
        javaAlgorithms.put("SHA512withECDSA", ECDSA_SHA512);
        javaAlgorithms.put("RIPEMD160withECDSA", ECDSA_RIPEMD160);

        javaAlgorithms.put("SHA3-224withECDSA", ECDSA_SHA3_224);
        javaAlgorithms.put("SHA3-256withECDSA", ECDSA_SHA3_256);
        javaAlgorithms.put("SHA3-384withECDSA", ECDSA_SHA3_384);
        javaAlgorithms.put("SHA3-512withECDSA", ECDSA_SHA3_512);

        javaAlgorithms.put("SHA1withPLAIN-ECDSA", PLAIN_ECDSA_SHA1);
        javaAlgorithms.put("SHA224withPLAIN-ECDSA", PLAIN_ECDSA_SHA224);
        javaAlgorithms.put("SHA256withPLAIN-ECDSA", PLAIN_ECDSA_SHA256);
        javaAlgorithms.put("SHA384withPLAIN-ECDSA", PLAIN_ECDSA_SHA384);
        javaAlgorithms.put("SHA512withPLAIN-ECDSA", PLAIN_ECDSA_SHA512);
        javaAlgorithms.put("RIPEMD160withPLAIN-ECDSA", PLAIN_ECDSA_RIPEMD160);

        javaAlgorithms.put("SHA3-224withPLAIN-ECDSA", PLAIN_ECDSA_SHA3_224);
        javaAlgorithms.put("SHA3-256withPLAIN-ECDSA", PLAIN_ECDSA_SHA3_256);
        javaAlgorithms.put("SHA3-384withPLAIN-ECDSA", PLAIN_ECDSA_SHA3_384);
        javaAlgorithms.put("SHA3-512withPLAIN-ECDSA", PLAIN_ECDSA_SHA3_512);

        javaAlgorithms.put("Ed25519", ED25519);
        javaAlgorithms.put("Ed448", ED448);

        javaAlgorithms.put("NONEwithDSA", DSA_RAW);

        javaAlgorithms.put("SHA1withDSA", DSA_SHA1);
        javaAlgorithms.put("SHA224withDSA", DSA_SHA224);
        javaAlgorithms.put("SHA256withDSA", DSA_SHA256);
        javaAlgorithms.put("SHA384withDSA", DSA_SHA384);
        javaAlgorithms.put("SHA512withDSA", DSA_SHA512);

        javaAlgorithms.put("SHA3-224withDSA", DSA_SHA3_224);
        javaAlgorithms.put("SHA3-256withDSA", DSA_SHA3_256);
        javaAlgorithms.put("SHA3-384withDSA", DSA_SHA3_384);
        javaAlgorithms.put("SHA3-512withDSA", DSA_SHA3_512);

        javaAlgorithms.put("SHA1withHMAC", HMAC_SHA1);
        javaAlgorithms.put("SHA224withHMAC", HMAC_SHA224);
        javaAlgorithms.put("SHA256withHMAC", HMAC_SHA256);
        javaAlgorithms.put("SHA384withHMAC", HMAC_SHA384);
        javaAlgorithms.put("SHA512withHMAC", HMAC_SHA512);

        javaAlgorithms.put("SHA3-224withHMAC", HMAC_SHA3_224);
        javaAlgorithms.put("SHA3-256withHMAC", HMAC_SHA3_256);
        javaAlgorithms.put("SHA3-384withHMAC", HMAC_SHA3_384);
        javaAlgorithms.put("SHA3-512withHMAC", HMAC_SHA3_512);

        javaAlgorithms.put("RIPEMD160withHMAC", HMAC_RIPEMD160);

        javaAlgorithms.put("ML-DSA-44", ML_DSA_44);
        javaAlgorithms.put("ML-DSA-65", ML_DSA_65);
        javaAlgorithms.put("ML-DSA-87", ML_DSA_87);

        javaAlgorithms.put("SLH-DSA-SHA2-128S", SLH_DSA_SHA2_128S);
        javaAlgorithms.put("SLH-DSA-SHA2-128F", SLH_DSA_SHA2_128F);
        javaAlgorithms.put("SLH-DSA-SHA2-192S", SLH_DSA_SHA2_192S);
        javaAlgorithms.put("SLH-DSA-SHA2-192F", SLH_DSA_SHA2_192F);
        javaAlgorithms.put("SLH-DSA-SHA2-256S", SLH_DSA_SHA2_256S);
        javaAlgorithms.put("SLH-DSA-SHA2-256F", SLH_DSA_SHA2_256F);
        javaAlgorithms.put("SLH-DSA-SHAKE-128S", SLH_DSA_SHAKE_128S);
        javaAlgorithms.put("SLH-DSA-SHAKE-128F", SLH_DSA_SHAKE_128F);
        javaAlgorithms.put("SLH-DSA-SHAKE-192S", SLH_DSA_SHAKE_192S);
        javaAlgorithms.put("SLH-DSA-SHAKE-192F", SLH_DSA_SHAKE_192F);
        javaAlgorithms.put("SLH-DSA-SHAKE-256S", SLH_DSA_SHAKE_256S);
        javaAlgorithms.put("SLH-DSA-SHAKE-256F", SLH_DSA_SHAKE_256F);

        javaAlgorithms.put("SLH-DSA-SHA2-128S-WITH-SHA256", HASH_SLH_DSA_SHA2_128S_SHA256);
        javaAlgorithms.put("SLH-DSA-SHA2-128F-WITH-SHA256", HASH_SLH_DSA_SHA2_128F_SHA256);
        javaAlgorithms.put("SLH-DSA-SHA2-192S-WITH-SHA512", HASH_SLH_DSA_SHA2_192S_SHA512);
        javaAlgorithms.put("SLH-DSA-SHA2-192F-WITH-SHA512", HASH_SLH_DSA_SHA2_192F_SHA512);
        javaAlgorithms.put("SLH-DSA-SHA2-256S-WITH-SHA512", HASH_SLH_DSA_SHA2_256S_SHA512);
        javaAlgorithms.put("SLH-DSA-SHA2-256F-WITH-SHA512", HASH_SLH_DSA_SHA2_256F_SHA512);
        javaAlgorithms.put("SLH-DSA-SHAKE-128S-WITH-SHAKE128", HASH_SLH_DSA_SHAKE_128S_SHAKE128);
        javaAlgorithms.put("SLH-DSA-SHAKE-128F-WITH-SHAKE128", HASH_SLH_DSA_SHAKE_128F_SHAKE128);
        javaAlgorithms.put("SLH-DSA-SHAKE-192S-WITH-SHAKE256", HASH_SLH_DSA_SHAKE_192S_SHAKE256);
        javaAlgorithms.put("SLH-DSA-SHAKE-192F-WITH-SHAKE256", HASH_SLH_DSA_SHAKE_192F_SHAKE256);
        javaAlgorithms.put("SLH-DSA-SHAKE-256S-WITH-SHAKE256", HASH_SLH_DSA_SHAKE_256S_SHAKE256);
        javaAlgorithms.put("SLH-DSA-SHAKE-256F-WITH-SHAKE256", HASH_SLH_DSA_SHAKE_256F_SHAKE256);

        return javaAlgorithms;
    }

    private static Map<SignatureAlgorithm, String> registerJavaAlgorithmsForKey() {
        final Map<SignatureAlgorithm, String> javaAlgorithms = new EnumMap<>(SignatureAlgorithm.class);
        for (Entry<String, SignatureAlgorithm> entry : JAVA_ALGORITHMS.entrySet()) {
            javaAlgorithms.put(entry.getValue(), entry.getKey());
        }
        return javaAlgorithms;
    }

    /**
     * Map of JWA signature algorithm URIs
     */
    private static final Map<String, SignatureAlgorithm> JWA_ALGORITHMS = registerJsonWebAlgorithms();

    /**
     * Map of JWA signature algorithm URIs by algorithm
     */
    private static final Map<SignatureAlgorithm, String> JWA_ALGORITHMS_FOR_KEY = registerJsonWebAlgorithmsForKey();

    private static Map<String, SignatureAlgorithm> registerJsonWebAlgorithms() {

        // https://tools.ietf.org/html/rfc7518#section-3.1
        Map<String, SignatureAlgorithm> jsonWebAlgorithms = new HashMap<>();

        jsonWebAlgorithms.put("HS256", HMAC_SHA256);
        jsonWebAlgorithms.put("HS384", HMAC_SHA384);
        jsonWebAlgorithms.put("HS512", HMAC_SHA512);

        jsonWebAlgorithms.put("RS256", RSA_SHA256);
        jsonWebAlgorithms.put("RS384", RSA_SHA384);
        jsonWebAlgorithms.put("RS512", RSA_SHA512);

        jsonWebAlgorithms.put("ES256", ECDSA_SHA256);
        jsonWebAlgorithms.put("ES384", ECDSA_SHA384);
        jsonWebAlgorithms.put("ES512", ECDSA_SHA512);

        jsonWebAlgorithms.put("PS256", RSA_SSA_PSS_SHA256_MGF1);
        jsonWebAlgorithms.put("PS384", RSA_SSA_PSS_SHA384_MGF1);
        jsonWebAlgorithms.put("PS512", RSA_SSA_PSS_SHA512_MGF1);

        jsonWebAlgorithms.put("EdDSA", ED25519);

        jsonWebAlgorithms.put("ML-DSA-44", ML_DSA_44);
        jsonWebAlgorithms.put("ML-DSA-65", ML_DSA_65);
        jsonWebAlgorithms.put("ML-DSA-87", ML_DSA_87);


        if (Boolean.getBoolean("eu.europa.esig.dss.jades.pqc.enable_draft-ietf-cose-sphincs-plus")) {
            // TODO from this https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-10.html#name-the-slh-dsa-algorithm-famil
            // This is still a draft and only proposed values for these 2
            jsonWebAlgorithms.put("SLH-DSA-SHA2-128s", SLH_DSA_SHA2_128S);
            jsonWebAlgorithms.put("SLH-DSA-SHAKE-128s", SLH_DSA_SHAKE_128S);
        }

        return jsonWebAlgorithms;
    }

    private static Map<SignatureAlgorithm, String> registerJsonWebAlgorithmsForKey() {
        final Map<SignatureAlgorithm, String> jsonWebAlgorithms = new EnumMap<>(SignatureAlgorithm.class);
        for (Entry<String, SignatureAlgorithm> entry : JWA_ALGORITHMS.entrySet()) {
            jsonWebAlgorithms.put(entry.getValue(), entry.getKey());
            ensurePlainECDSA(jsonWebAlgorithms, entry.getValue(), entry.getKey());
        }
        jsonWebAlgorithms.put(SignatureAlgorithm.ED448, "EdDSA");
        return jsonWebAlgorithms;
    }

    /**
     * Map of COSE signature algorithm keys
     */
    private static final Map<Long, SignatureAlgorithm> COSE_ALGORITHMS = registerCoseAlgorithms();

    /**
     * Map of JWA signature algorithm URIs by algorithm
     */
    private static final Map<SignatureAlgorithm, Long> COSE_ALGORITHMS_FOR_KEY = registerCoseAlgorithmsForKey();

    private static Map<Long, SignatureAlgorithm> registerCoseAlgorithms() {
        // https://www.iana.org/assignments/cose/cose.xml
        final Map<Long, SignatureAlgorithm> coseAlgorithms = new LinkedHashMap<>();

        coseAlgorithms.put(-257L, RSA_SHA256);
        coseAlgorithms.put(-258L, RSA_SHA384);
        coseAlgorithms.put(-259L, RSA_SHA512);

        coseAlgorithms.put(-37L, RSA_SSA_PSS_SHA256_MGF1);
        coseAlgorithms.put(-38L, RSA_SSA_PSS_SHA384_MGF1);
        coseAlgorithms.put(-39L, RSA_SSA_PSS_SHA512_MGF1);

        // RFC 9864, ECDSA definitions with a specified curve
        coseAlgorithms.put(-9L, ECDSA_SHA256); // ECDSA using P-256 curve
        coseAlgorithms.put(-51L, ECDSA_SHA384); // ECDSA using P-384
        coseAlgorithms.put(-52L, ECDSA_SHA512); // ECDSA using P-521

        coseAlgorithms.put(-265L, ECDSA_SHA256); // ECDSA using BrainpoolP256r1
        coseAlgorithms.put(-266L, ECDSA_SHA384); // ECDSA using BrainpoolP320r1
        coseAlgorithms.put(-267L, ECDSA_SHA384); // ECDSA using BrainpoolP384r1
        coseAlgorithms.put(-268L, ECDSA_SHA512); // ECDSA using BrainpoolP512r1

        // RFC 9053, polymorphic ECDSA definitions
        coseAlgorithms.put(-7L, ECDSA_SHA256);
        coseAlgorithms.put(-35L, ECDSA_SHA384);
        coseAlgorithms.put(-36L, ECDSA_SHA512);

        // RFC 9864
        coseAlgorithms.put(-19L, ED25519);
        coseAlgorithms.put(-53L, ED448);

        // RFC 9053, deprecated
        coseAlgorithms.put(-8L, ED25519);

        // RFC 9964
        coseAlgorithms.put(-48L, ML_DSA_44);
        coseAlgorithms.put(-49L, ML_DSA_65);
        coseAlgorithms.put(-50L, ML_DSA_87);

        // TODO add SLH-DSA when defined, not yet specified in last draft https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-11.html

        return coseAlgorithms;
    }

    private static Map<SignatureAlgorithm, Long> registerCoseAlgorithmsForKey() {
        final Map<SignatureAlgorithm, Long> coseAlgorithms = new EnumMap<>(SignatureAlgorithm.class);
        for (Entry<Long, SignatureAlgorithm> entry : COSE_ALGORITHMS.entrySet()) {
            coseAlgorithms.put(entry.getValue(), entry.getKey());
            ensurePlainECDSA(coseAlgorithms, entry.getValue(), entry.getKey());
        }
        // TODO : ED448 -8 key left for legacy reasons, to be removed when upgrading to new default algorithm identifiers
        coseAlgorithms.put(SignatureAlgorithm.ED448, -8L);
        return coseAlgorithms;
    }

    /**
     * List of PQC-safe signature algorithms
     */
    private static final List<SignatureAlgorithm> PQC_ALGORITHMS = registerPQCAlgorithms();

    private static List<SignatureAlgorithm> registerPQCAlgorithms() {
        return Arrays.asList(ML_DSA_44,
                ML_DSA_65,
                ML_DSA_87,
                SLH_DSA_SHA2_128S,
                SLH_DSA_SHA2_128F,
                SLH_DSA_SHA2_192S,
                SLH_DSA_SHA2_192F,
                SLH_DSA_SHA2_256S,
                SLH_DSA_SHA2_256F,
                SLH_DSA_SHAKE_128S,
                SLH_DSA_SHAKE_128F,
                SLH_DSA_SHAKE_192S,
                SLH_DSA_SHAKE_192F,
                SLH_DSA_SHAKE_256S,
                SLH_DSA_SHAKE_256F,
                HASH_SLH_DSA_SHA2_128S_SHA256,
                HASH_SLH_DSA_SHA2_128F_SHA256,
                HASH_SLH_DSA_SHA2_192S_SHA512,
                HASH_SLH_DSA_SHA2_192F_SHA512,
                HASH_SLH_DSA_SHA2_256S_SHA512,
                HASH_SLH_DSA_SHA2_256F_SHA512,
                HASH_SLH_DSA_SHAKE_128S_SHAKE128,
                HASH_SLH_DSA_SHAKE_128F_SHAKE128,
                HASH_SLH_DSA_SHAKE_192S_SHAKE256,
                HASH_SLH_DSA_SHAKE_192F_SHAKE256,
                HASH_SLH_DSA_SHAKE_256S_SHAKE256,
                HASH_SLH_DSA_SHAKE_256F_SHAKE256);
    }

    /**
     * Returns a corresponding {@code SignatureAlgorithm} by the XML URI string
     *
     * @param xmlName {@link String} XML URI
     * @return {@link SignatureAlgorithm}
     */
    public static SignatureAlgorithm forXML(final String xmlName) {
        final SignatureAlgorithm algorithm = XML_ALGORITHMS.get(xmlName);
        if (algorithm == null) {
            throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGO_MSG, xmlName));
        }
        return algorithm;
    }

    /**
     * This method return the {@code SignatureAlgorithm} or the default value if the algorithm is unknown.
     *
     * @param xmlName      XML URI of the given algorithm
     * @param defaultValue the default value to be returned if not found
     * @return {@code SignatureAlgorithm} or default value
     */
    public static SignatureAlgorithm forXML(final String xmlName, final SignatureAlgorithm defaultValue) {
        final SignatureAlgorithm algorithm = XML_ALGORITHMS.get(xmlName);
        if (algorithm == null) {
            return defaultValue;
        }
        return algorithm;
    }

    /**
     * Returns a corresponding {@code SignatureAlgorithm} by the OID
     *
     * @param oid {@link String}
     * @return {@link SignatureAlgorithm}
     */
    public static SignatureAlgorithm forOID(final String oid) {
        return forOidAndParams(oid, null);
    }

    /**
     * Returns a corresponding {@code SignatureAlgorithm} by the OID and signature algorithm parameters
     *
     * @param oid          {@link String}
     * @param sigAlgParams a byte array of signature algorithm parameters
     * @return {@link SignatureAlgorithm}
     */
    public static SignatureAlgorithm forOidAndParams(String oid, byte[] sigAlgParams) {
        SignatureAlgorithm algorithm = OID_ALGORITHMS.get(oid);
        if (algorithm == null) {
            throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGO_MSG, oid));
        }

        if (EncryptionAlgorithm.RSASSA_PSS == algorithm.getEncryptionAlgorithm() && sigAlgParams != null) {
            try {
                AlgorithmParameters algoParams = AlgorithmParameters.getInstance("PSS");
                algoParams.init(sigAlgParams);
                PSSParameterSpec pssParam = algoParams.getParameterSpec(PSSParameterSpec.class);
                DigestAlgorithm digestAlgorithm = DigestAlgorithm.forJavaName(pssParam.getDigestAlgorithm());
                algorithm = getAlgorithm(algorithm.getEncryptionAlgorithm(), digestAlgorithm);
            } catch (GeneralSecurityException | IOException e) {
                throw new IllegalArgumentException("Unable to initialize PSS", e);
            }
        }

        return algorithm;
    }

    /**
     * Returns a corresponding {@code SignatureAlgorithm} by the JWA name
     *
     * @param jsonWebAlgorithm {@link String} JWA algorithm Id
     * @return {@link SignatureAlgorithm}
     */
    public static SignatureAlgorithm forJWA(String jsonWebAlgorithm) {
        final SignatureAlgorithm algorithm = JWA_ALGORITHMS.get(jsonWebAlgorithm);
        if (algorithm == null) {
            throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGO_MSG, jsonWebAlgorithm));
        }
        return algorithm;
    }

    /**
     * This method return the {@code SignatureAlgorithm} or the default value if the algorithm is unknown.
     *
     * @param jsonWebAlgorithm {@link String} JWA algorithm Id
     * @param defaultValue     the default value to be returned if not found
     * @return {@code SignatureAlgorithm} or default value
     */
    public static SignatureAlgorithm forJWA(String jsonWebAlgorithm, final SignatureAlgorithm defaultValue) {
        final SignatureAlgorithm algorithm = JWA_ALGORITHMS.get(jsonWebAlgorithm);
        if (algorithm == null) {
            return defaultValue;
        }
        return algorithm;
    }

    /**
     * This method return the {@code SignatureAlgorithm} by COSE key.
     *
     * @param algorithmKey {@link Long} COSE algorithm key
     * @return {@code SignatureAlgorithm} or default value
     */
    public static SignatureAlgorithm forCOSE(Long algorithmKey) {
        final SignatureAlgorithm algorithm = COSE_ALGORITHMS.get(algorithmKey);
        if (algorithm == null) {
            throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGO_MSG, algorithmKey));
        }
        return algorithm;
    }

    /**
     * This method return the {@code SignatureAlgorithm} by COSE key or the default value if the algorithm is unknown.
     *
     * @param algorithmKey {@link Long} COSE algorithm key
     * @param defaultValue the default value to be returned if not found
     * @return {@code SignatureAlgorithm} or default value
     */
    public static SignatureAlgorithm forCOSE(Long algorithmKey, final SignatureAlgorithm defaultValue) {
        final SignatureAlgorithm algorithm = COSE_ALGORITHMS.get(algorithmKey);
        if (algorithm == null) {
            return defaultValue;
        }
        return algorithm;
    }

    private static <T> void ensurePlainECDSA(Map<SignatureAlgorithm, T> algMap, SignatureAlgorithm signatureAlgorithm, T key) {
        if (signatureAlgorithm != null && EncryptionAlgorithm.ECDSA.equals(signatureAlgorithm.getEncryptionAlgorithm())) {
            algMap.put(SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.PLAIN_ECDSA, signatureAlgorithm.getDigestAlgorithm()), key);
        }
    }

    /**
     * For given signature algorithm and digest algorithm this function returns the Java form of the signature algorithm
     * Signature Algorithms
     * <p>
     * The algorithm names in this section can be specified when generating an instance of Signature.
     * <p>
     * NONEwithRSA - The RSA signature algorithm which does not use a digesting algorithm (e.g. MD5/SHA1) before
     * performing the RSA operation. For more information about the RSA
     * Signature algorithms, please see PKCS1.
     * <p>
     * MD2withRSA MD5withRSA - The MD2/MD5 with RSA Encryption signature algorithm which uses the MD2/MD5 digest
     * algorithm and RSA to create and verify RSA digital signatures as
     * defined in PKCS1.
     * <p>
     * SHA1withRSA SHA256withRSA SHA384withRSA SHA512withRSA - The signature algorithm with SHA-* and the RSA encryption
     * algorithm as defined in the OSI Interoperability Workshop,
     * using the padding conventions described in PKCS1.
     * <p>
     * NONEwithDSA - The Digital Signature Algorithm as defined in FIPS PUB 186-2. The data must be exactly 20 bytes in
     * length. This algorithms is also known under the alias name
     * of rawDSA.
     * <p>
     * SHA1withDSA - The DSA with SHA-1 signature algorithm which uses the SHA-1 digest algorithm and DSA to create and
     * verify DSA digital signatures as defined in FIPS PUB 186.
     * <p>
     * NONEwithECDSA SHA1withECDSA SHA256withECDSA SHA384withECDSA SHA512withECDSA (ECDSA) - The ECDSA signature
     * algorithms as defined in ANSI X9.62. Note:"ECDSA" is an ambiguous
     * name for the "SHA1withECDSA" algorithm and should not be used. The formal name "SHA1withECDSA" should be used
     * instead.
     * <p>
     * {@code <digest>with<encryption>} - Use this to form a name for a signature algorithm with a particular message
     * digest
     * (such as MD2 or MD5) and algorithm (such as RSA or DSA), just
     * as was done for the explicitly-defined standard names in this section (MD2withRSA, etc.). For the new signature
     * schemes defined in PKCS1 v 2.0, for which the
     * {@code <digest>with<encryption>} form is insufficient, {@code <digest>with<encryption>and<mgf>} can be used to
     * form a name. Here,
     * {@code <mgf>} should be replaced by a mask generation function
     * such as MGF1. Example: MD5withRSAandMGF1.
     *
     * @param javaName the java name
     * @return the corresponding SignatureAlgorithm
     */
    public static SignatureAlgorithm forJAVA(final String javaName) {
        final SignatureAlgorithm algorithm = JAVA_ALGORITHMS.get(javaName);
        if (algorithm == null) {
            throw new IllegalArgumentException(String.format(UNSUPPORTED_ALGO_MSG, javaName));
        }
        return algorithm;
    }

    /**
     * For given encryption algorithm and digest algorithm this function returns the signature algorithm.
     *
     * @param encryptionAlgorithm the encryption algorithm
     * @param digestAlgorithm     the digest algorithm
     * @return the corresponding combination of both algorithms
     */
    public static SignatureAlgorithm getAlgorithm(final EncryptionAlgorithm encryptionAlgorithm, final DigestAlgorithm digestAlgorithm) {
        if (EncryptionAlgorithm.EDDSA.isEquivalent(encryptionAlgorithm)) {
            for (SignatureAlgorithm currentAlgo : values()) {
                if (EncryptionAlgorithm.EDDSA.isEquivalent(currentAlgo.getEncryptionAlgorithm())
                        && Objects.equals(currentAlgo.getDigestAlgorithm(), digestAlgorithm)) {
                    return currentAlgo;
                }
            }
        } else {
            for (SignatureAlgorithm currentAlgo : values()) {
                if (Objects.equals(currentAlgo.getEncryptionAlgorithm(), encryptionAlgorithm)
                        && Objects.equals(currentAlgo.getDigestAlgorithm(), digestAlgorithm)) {
                    return currentAlgo;
                }
            }
        }
        return null;
    }

    /**
     * Returns the signature algorithm associated to the given key.
     *
     * @param key the key
     * @return the linked signature algorithm
     * @throws IllegalArgumentException if the key doesn't match any algorithm
     */
    public static SignatureAlgorithm forKey(Key key) {
        Objects.requireNonNull(key, "Key cannot be null!");
        if ("ML-DSA".equals(key.getAlgorithm())) {
            return forMLDSA(key);
        }
        return forJAVA(key.getAlgorithm());
    }

    private static SignatureAlgorithm forMLDSA(Key key) {
        // TODO : workaround to handle JDK ML-DSA keys. See https://github.com/bcgit/bc-java/issues/2467
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new IllegalArgumentException(String.format("Not supported implementation '%s'. " +
                    "Null encoded key was obtained!", key.getClass().getSimpleName()));
        }
        int keyLength = encoded.length;
        if (keyLength >= 2592) {
            return SignatureAlgorithm.ML_DSA_87;
        } else if (keyLength >= 1952) {
            return SignatureAlgorithm.ML_DSA_65;
        } else if (keyLength >= 1312) {
            return SignatureAlgorithm.ML_DSA_44;
        }
        throw new IllegalArgumentException(String.format("Key length '%s' is too small for ML-DSA key!", keyLength));
    }

    /**
     * The default constructor.
     *
     * @param encryptionAlgorithm the encryption algorithm
     * @param digestAlgorithm     the digest algorithm
     */
    SignatureAlgorithm(final EncryptionAlgorithm encryptionAlgorithm, final DigestAlgorithm digestAlgorithm) {
        this.encryptionAlgo = encryptionAlgorithm;
        this.digestAlgo = digestAlgorithm;
    }

    /**
     * This method returns the encryption algorithm.
     *
     * @return the encryption algorithm
     */
    public EncryptionAlgorithm getEncryptionAlgorithm() {
        return encryptionAlgo;
    }

    /**
     * This method returns the digest algorithm.
     *
     * @return the digest algorithm
     */
    public DigestAlgorithm getDigestAlgorithm() {
        return digestAlgo;
    }

    /**
     * Returns the XML ID of the signature algorithm.
     *
     * @return the XML URI for the current signature algorithm.
     */
    @Override
    public String getUri() {
        return XML_ALGORITHMS_FOR_KEY.get(this);
    }

    /**
     * Returns the OID of the signature algorithm.
     *
     * @return the OID for the current signature algorithm.
     */
    @Override
    public String getOid() {
        return OID_ALGORITHMS_FOR_KEY.get(this);
    }

    /**
     * Returns the URI of the signature algorithm generated from its OID:
     * <p>
     * Ex.: OID = 1.2.4.5.6.8 becomes URI = urn:oid:1.2.4.5.6.8
     * <p>
     * Note: see RFC 3061 "A URN Namespace of Object Identifiers"
     *
     * @return URI based on the algorithm's OID
     */
    public String getURIBasedOnOID() {
        return OID_NAMESPACE_PREFIX + getOid();
    }

    /**
     * Returns algorithm identifier corresponding to JAVA JCE class names.
     *
     * @return the java name for the current signature algorithm.
     */
    public String getJCEId() {
        return JAVA_ALGORITHMS_FOR_KEY.get(this);
    }

    /**
     * Returns algorithm identifier corresponding to JWA accepted algorithms (RFC 7518)
     *
     * @return the JWA algorithm identifier
     */
    public String getJWAId() {
        return JWA_ALGORITHMS_FOR_KEY.get(this);
    }

    /**
     * Returns algorithm identifier corresponding to COSE accepted algorithms (RFC 9053)
     *
     * @return the COSE algorithm identifier
     */
    public Long getCOSEId() {
        return COSE_ALGORITHMS_FOR_KEY.get(this);
    }

    /**
     * Check if the algorithm is a PQC algorithm
     *
     * @return true if the signature algorithm is a PQC algorithm, false otherwise
     */
    public boolean isPQCAlgorithm() {
        return PQC_ALGORITHMS.contains(this);
    }

    /**
     * Returns user-friendly name for the signature algorithm
     *
     * @return {@link String} name
     */
    public String getName() {
        if (isPQCAlgorithm()) {
            return getJCEId();
        }

        if (this == ED25519 || this == ED448) {
            return toString();
        }

        StringBuilder stringBuilder = new StringBuilder();
        stringBuilder.append(encryptionAlgo.getName());
        if (digestAlgo != null) {
            stringBuilder.append(" with ");
            stringBuilder.append(digestAlgo.getName());
        }
        return stringBuilder.toString();
    }

}
