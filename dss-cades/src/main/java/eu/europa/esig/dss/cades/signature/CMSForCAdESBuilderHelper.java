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
package eu.europa.esig.dss.cades.signature;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.CAdESUtils;
import eu.europa.esig.dss.cms.CMS;
import eu.europa.esig.dss.cms.CMSBuilder;
import eu.europa.esig.dss.cms.CMSSignerInfoGeneratorBuilder;
import eu.europa.esig.dss.cms.operator.CustomContentSigner;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.spi.x509.CertificateSource;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.operator.ContentSigner;

import java.util.Objects;

/**
 * This class is used to build an instance of {@code eu.europa.esig.dss.cms.CMS}
 * for a CAdES Baseline B creation
 *
 */
public class CMSForCAdESBuilderHelper {

    /** The document to be signed by the CAdES signature */
    protected final DSSDocument documentToSign;

    /** Signature parameters used on the signature creation */
    protected final CAdESSignatureParameters signatureParameters;

    /** Content signer used for the signature creation */
    protected final ContentSigner contentSigner;

    /** Original CMS, when available */
    private CMS originalCMS;

    /** Certificate source containing trust anchors */
    private CertificateSource trustedCertificateSource;

    /** Defines whether the unsigned attributes should be included to a generated SignerInfoGenerator */
    private boolean includeUnsignedAttributes;

    /** Cached instance of a CAdES profile */
    private CAdESLevelBaselineB cadesProfile;

    /**
     * Default constructor
     *
     * @param documentToSign {@link DSSDocument}
     * @param signatureParameters {@link CAdESSignatureParameters}
     * @param contentSigner {@link CustomContentSigner}
     */
    public CMSForCAdESBuilderHelper(final DSSDocument documentToSign, final CAdESSignatureParameters signatureParameters,
                                    final ContentSigner contentSigner) {
        Objects.requireNonNull(documentToSign, "documentToSign cannot be null!");
        Objects.requireNonNull(signatureParameters, "signatureParameters cannot be null!");
        Objects.requireNonNull(contentSigner, "contentSigner cannot be null!");
        this.documentToSign = documentToSign;
        this.signatureParameters = signatureParameters;
        this.contentSigner = contentSigner;
    }

    /**
     * Sets original CMS, when available
     *
     * @param originalCMS {@link CMS}
     * @return this {@link CMSForCAdESBuilderHelper}
     */
    public CMSForCAdESBuilderHelper setOriginalCMS(CMS originalCMS) {
        this.originalCMS = originalCMS;
        return this;
    }

    /**
     * Sets trusted certificate source
     *
     * @param trustedCertificateSource {@link CertificateSource}
     * @return this {@link CMSForCAdESBuilderHelper}
     */
    public CMSForCAdESBuilderHelper setTrustedCertificateSource(CertificateSource trustedCertificateSource) {
        this.trustedCertificateSource = trustedCertificateSource;
        return this;
    }

    /**
     * Sets whether the unsigned attributes should be included into the generated SignerInfoGenerator
     *
     * @param includeUnsignedAttributes whether the unsigned attributes should be included
     * @return this {@link CMSForCAdESBuilderHelper}
     */
    public CMSForCAdESBuilderHelper setIncludeUnsignedAttributes(boolean includeUnsignedAttributes) {
        this.includeUnsignedAttributes = includeUnsignedAttributes;
        return this;
    }

    /**
     * Creates a CMS using the {@code contentSigner}
     *
     * @return {@link CMS}
     */
    public CMS createCMS() {
        Objects.requireNonNull(contentSigner, "contentSigner cannot be null!");
        final CMSBuilder cmsBuilder = initCMSBuilder();
        final SignerInfoGenerator signerInfoGenerator = createSignerInfoGenerator();
        return cmsBuilder.createCMS(signerInfoGenerator, documentToSign);
    }

    /**
     * Creates a SignerInfoGenerator for a CAdES creation
     *
     * @return {@link SignerInfoGenerator}
     */
    public SignerInfoGenerator createSignerInfoGenerator() {
        assertSignatureParametersValid();

        AttributeTable signedAttributes = initSignedAttributesTable();
        AttributeTable unsignedAttributes = initUnsignedAttributesTable();

        CMSSignerInfoGeneratorBuilder signerInfoGeneratorBuilder = createCMSSignerInfoGeneratorBuilder(signedAttributes, unsignedAttributes);
        return signerInfoGeneratorBuilder.build(documentToSign, contentSigner);
    }

    /**
     * Creates a signed attributes table for the CAdES Baseline B creation
     *
     * @return {@link AttributeTable}
     */
    protected AttributeTable initSignedAttributesTable() {
        final CAdESLevelBaselineB profile = getCAdESProfile();
        return profile.getSignedAttributes(signatureParameters);
    }

    /**
     * Creates an unsigned attributes table for the CAdES Baseline B creation
     *
     * @return {@link AttributeTable}
     */
    protected AttributeTable initUnsignedAttributesTable() {
        if (includeUnsignedAttributes) {
            final CAdESLevelBaselineB profile = getCAdESProfile();
            return profile.getUnsignedAttributes();
        }
        return null;
    }

    /**
     * Gets an instance of {@code CAdESLevelBaselineB} used for the signed and unsigned attributes table creation
     *
     * @return {@link CAdESLevelBaselineB}
     */
    protected CAdESLevelBaselineB getCAdESProfile() {
        if (cadesProfile == null) {
            cadesProfile = initCAdESProfile();
        }
        return cadesProfile;
    }

    /**
     * Instantiates a new {@code CAdESLevelBaselineB}
     *
     * @return {@link CAdESLevelBaselineB}
     */
    protected CAdESLevelBaselineB initCAdESProfile() {
        return new CAdESLevelBaselineB(documentToSign);
    }

    /**
     * Creates and configures a {@code CMSSignerInfoGeneratorBuilder} to be used for a SignerInfo creation
     *
     * @param signedAttributes {@link AttributeTable} representing the signed attributes
     * @param unsignedAttributes {@link AttributeTable} representing the unsigned attributes
     * @return {@link CMSSignerInfoGeneratorBuilder}
     */
    protected CMSSignerInfoGeneratorBuilder createCMSSignerInfoGeneratorBuilder(AttributeTable signedAttributes,
                                                                                AttributeTable unsignedAttributes) {
        return initCMSSignerInfoGeneratorBuilder()
                .setSigningCertificate(signatureParameters.getSigningCertificate())
                .setDigestAlgorithm(CAdESUtils.getMessageDigestAlgorithmOrDefault(
                        signatureParameters.getDigestAlgorithm(), signatureParameters.getReferenceDigestAlgorithm()))
                .setSignedAttributes(signedAttributes)
                .setUnsignedAttributes(unsignedAttributes);
    }

    /**
     * Creates a new instance of {@code CMSSignerInfoGeneratorBuilder}
     *
     * @return {@link CMSSignerInfoGeneratorBuilder}
     */
    protected CMSSignerInfoGeneratorBuilder initCMSSignerInfoGeneratorBuilder() {
        return new CMSSignerInfoGeneratorBuilder();
    }

    /**
     * Verifies validity of the signature parameters configuration
     */
    protected void assertSignatureParametersValid() {
        if (signatureParameters.getSigningCertificate() == null && !signatureParameters.isGenerateTBSWithoutCertificate()) {
            throw new IllegalArgumentException("Signing-certificate is not provided! " +
                    "Use #setGenerateWithoutCertificates(true) method.");
        }
        EncryptionAlgorithm encryptionAlgorithm = signatureParameters.getEncryptionAlgorithm();
        DigestAlgorithm messageDigestAlgorithm = signatureParameters.getReferenceDigestAlgorithm();
        if (EncryptionAlgorithm.RSA.isEquivalent(encryptionAlgorithm)
                && messageDigestAlgorithm != null && messageDigestAlgorithm != signatureParameters.getDigestAlgorithm()) {
            switch (signatureParameters.getDigestAlgorithm()) {
                case SHA224:
                case SHA256:
                case SHA384:
                case SHA512:
                case SHA3_224:
                case SHA3_256:
                case SHA3_384:
                case SHA3_512:
                    // these algorithms are defined explicitly, thus allow different digest algorithm for message digest
                    break;
                default:
                    throw new IllegalArgumentException(String.format(
                            "The message digest algorithm shall be the same as the one used within " +
                                    "the signature algorithm %s. Found reference digest algorithm : %s",
                            signatureParameters.getSignatureAlgorithm().getName(), signatureParameters.getReferenceDigestAlgorithm().getName()));
            }
        }

        messageDigestAlgorithm = CAdESUtils.getMessageDigestAlgorithmOrDefault(
                signatureParameters.getDigestAlgorithm(), signatureParameters.getReferenceDigestAlgorithm());

        SignatureAlgorithm signatureAlgorithm = signatureParameters.getSignatureAlgorithm();
        switch (signatureAlgorithm) {
            case ED25519:
                if (DigestAlgorithm.SHA512 != messageDigestAlgorithm) {
                    throw new IllegalArgumentException(String.format("%s requires SHA512 as digest algorithm " +
                            "(RFC 8419). Found message digest algorithm : %s",
                            signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            case ED448:
                if (DigestAlgorithm.SHAKE256_512 != messageDigestAlgorithm) {
                    throw new IllegalArgumentException(String.format("%s requires SHAKE256-512 as digest algorithm " +
                            "(RFC 8419). Found message digest algorithm : %s",
                            signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            /*
             * RFC 9882. Table 1: Suitable Digest Algorithms for ML-DSA
             */
            case ML_DSA_44:
                switch (messageDigestAlgorithm) {
                    case SHA256:
                    case SHA384:
                    case SHA512:
                    case SHA3_256:
                    case SHA3_384:
                    case SHA3_512:
                    case SHAKE128_256:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires one of SHA256, SHA384, SHA512, " +
                                        "SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256 as digest algorithm " +
                                        "(RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            case ML_DSA_65:
                switch (messageDigestAlgorithm) {
                    case SHA384:
                    case SHA512:
                    case SHA3_384:
                    case SHA3_512:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires one of SHA384, SHA512, " +
                                        "SHA3-384, SHA3-512, SHAKE-256 as digest algorithm " +
                                        "(RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            case ML_DSA_87:
                switch (messageDigestAlgorithm) {
                    case SHA512:
                    case SHA3_512:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires one of SHA512, SHA3-512, " +
                                        "SHAKE-256 as digest algorithm (RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            /*
             * RFC 9814 "4. Signed-Data Conventions"
             * When signed attributes are present, to ensure collision resistance,
             * the identified hash function MUST produce a hash value that is at least
             * twice the size of the hash function used in the SLH-DSA tree
             */
            case SLH_DSA_SHA2_128F:
            case SLH_DSA_SHA2_128S:
            case SLH_DSA_SHAKE_128F:
            case SLH_DSA_SHAKE_128S:
            case HASH_SLH_DSA_SHA2_128F_SHA256:
            case HASH_SLH_DSA_SHA2_128S_SHA256:
            case HASH_SLH_DSA_SHAKE_128F_SHAKE128:
            case HASH_SLH_DSA_SHAKE_128S_SHAKE128:
                switch (messageDigestAlgorithm) {
                    case SHA256:
                    case SHA384:
                    case SHA512:
                    case SHA3_256:
                    case SHA3_384:
                    case SHA3_512:
                    case SHAKE128_256:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires a hash value that is at least " +
                                        "twice the size of the hash function (RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            case SLH_DSA_SHA2_192F:
            case SLH_DSA_SHA2_192S:
            case SLH_DSA_SHAKE_192F:
            case SLH_DSA_SHAKE_192S:
            case HASH_SLH_DSA_SHA2_192F_SHA512:
            case HASH_SLH_DSA_SHA2_192S_SHA512:
            case HASH_SLH_DSA_SHAKE_192F_SHAKE256:
            case HASH_SLH_DSA_SHAKE_192S_SHAKE256:
                switch (messageDigestAlgorithm) {
                    case SHA384:
                    case SHA512:
                    case SHA3_384:
                    case SHA3_512:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires a hash value that is at least " +
                                        "twice the size of the hash function (RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            case SLH_DSA_SHA2_256F:
            case SLH_DSA_SHA2_256S:
            case SLH_DSA_SHAKE_256F:
            case SLH_DSA_SHAKE_256S:
            case HASH_SLH_DSA_SHA2_256F_SHA512:
            case HASH_SLH_DSA_SHA2_256S_SHA512:
            case HASH_SLH_DSA_SHAKE_256F_SHAKE256:
            case HASH_SLH_DSA_SHAKE_256S_SHAKE256:
                switch (messageDigestAlgorithm) {
                    case SHA512:
                    case SHA3_512:
                    case SHAKE256:
                    case SHAKE256_512:
                        break;
                    default:
                        throw new IllegalArgumentException(String.format("%s requires a hash value that is at least " +
                                        "twice the size of the hash function (RFC 9882). Found message digest algorithm : %s",
                                signatureAlgorithm.getName(), messageDigestAlgorithm.getName()));
                }
                break;

            default:
                // no action
                break;
        }
    }

    /**
     * Instantiates a {@code CMSBuilder} for the CMS creation
     *
     * @return {@link CMSBuilder}
     */
    protected CMSBuilder initCMSBuilder() {
        return new CMSBuilder()
                .setSigningCertificate(signatureParameters.getSigningCertificate())
                .setCertificateChain(signatureParameters.getCertificateChain())
                .setGenerateWithoutCertificates(signatureParameters.isGenerateTBSWithoutCertificate())
                .setTrustAnchorBPPolicy(signatureParameters.bLevel().isTrustAnchorBPPolicy())
                .setTrustedCertificateSource(trustedCertificateSource)
                .setEncapsulate(isEncapsulateSignerData())
                .setOriginalCMS(originalCMS);
    }

    /**
     * Gets whether the signed data shall be encapsulated
     *
     * @return TRUE if the signed data shall be encapsulated, FALSE otherwise
     */
    protected boolean isEncapsulateSignerData() {
        return !SignaturePackaging.DETACHED.equals(signatureParameters.getSignaturePackaging());
    }

}
