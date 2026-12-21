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
package eu.europa.esig.dss.validation.process.bbb.fc.checks;

import eu.europa.esig.dss.detailedreport.jaxb.XmlFC;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureForm;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.i18n.I18nProvider;
import eu.europa.esig.dss.i18n.MessageTag;
import eu.europa.esig.dss.model.policy.LevelRule;
import eu.europa.esig.dss.validation.process.ChainItem;
import eu.europa.esig.dss.validation.process.ValidationProcessUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * This class verifies whether the elliptic curve key size used to create the signature corresponds to
 * the defined within 'alg' header of the JWA signature as per RFC 7518.
 *
 */
public class EllipticCurveKeySizeCheck extends ChainItem<XmlFC> {

    /** The PDF signature to be checked */
    private final SignatureWrapper signature;

    /**
     * Default constructor
     *
     * @param i18nProvider {@link I18nProvider}
     * @param result {@link XmlFC}
     * @param signature {@link SignatureWrapper}
     * @param constraint {@link LevelRule}
     */
    public EllipticCurveKeySizeCheck(I18nProvider i18nProvider, XmlFC result, SignatureWrapper signature, LevelRule constraint) {
        super(i18nProvider, result, constraint);
        this.signature = signature;
    }

    @Override
    protected boolean process() {
        if (!isEncryptionAlgorithmKnown() || !isDigestAlgorithmKnown() || !isKeySizeKnown()) {
            return false;
        }
        return !signature.getEncryptionAlgorithm().isEquivalent(EncryptionAlgorithm.ECDSA) ||
                isDigestAlgorithmAuthorized() && keySizeCorrespondsDigestAlgorithm();
    }

    private boolean isEncryptionAlgorithmKnown() {
        return signature.getEncryptionAlgorithm() != null;
    }

    private boolean isDigestAlgorithmKnown() {
        return signature.getDigestAlgorithm() != null;
    }

    private boolean isKeySizeKnown() {
        return signature.getKeyLengthUsedToSignThisToken() != null;
    }

    private boolean isDigestAlgorithmAuthorized() {
        /*
         * Only three DigestAlgorithms are authorized to be used with ECDSA/PLAIN-ECDSA in RFC 7518
         */
        switch (signature.getDigestAlgorithm()) {
            case SHA256:
            case SHA384:
            case SHA512:
                return true;
            default:
                return false;
        }
    }

    private boolean keySizeCorrespondsDigestAlgorithm() {
        if (signature.getDigestAlgorithm() == null || signature.getKeyLengthUsedToSignThisToken() == null) {
            return false;
        }
        List<String> allowedKeySizes = getAllowedKeySizes(signature.getDigestAlgorithm());
        return allowedKeySizes != null && allowedKeySizes.contains(signature.getKeyLengthUsedToSignThisToken());
    }

    private List<String> getAllowedKeySizes(DigestAlgorithm digestAlgorithm) {
        switch (digestAlgorithm) {
            case SHA256:
                return Collections.singletonList("256");
            case SHA384:
                // NOTE: CB-AdES supports also brainpool curves
                return SignatureForm.CBAdES == signature.getSignatureFormat().getSignatureForm() ?
                        Arrays.asList("320", "384") : Collections.singletonList("384");
            case SHA512:
                return SignatureForm.CBAdES == signature.getSignatureFormat().getSignatureForm() ?
                        Arrays.asList("512", "521") : Collections.singletonList("521");
            default:
                return Collections.emptyList();
        }
    }

    @Override
    protected MessageTag getMessageTag() {
        return MessageTag.BBB_FC_IECKSCDA;
    }

    @Override
    protected MessageTag getErrorMessageTag() {
        if (!isEncryptionAlgorithmKnown()) {
            return MessageTag.BBB_FC_IECKSCDA_ANS1;
        } else if (!isDigestAlgorithmKnown()) {
            return MessageTag.BBB_FC_IECKSCDA_ANS2;
        } else if (!isKeySizeKnown()) {
            return MessageTag.BBB_FC_IECKSCDA_ANS3;
        } else if (!isDigestAlgorithmAuthorized()) {
            return MessageTag.BBB_FC_IECKSCDA_ANS4;
        } else if (!keySizeCorrespondsDigestAlgorithm()) {
            return MessageTag.BBB_FC_IECKSCDA_ANS5;
        }
        return null;
    }

    @Override
    protected String buildAdditionalInfo() {
        if (isEncryptionAlgorithmKnown() && isDigestAlgorithmKnown() && isKeySizeKnown()) {
            String signatureAlgorithmName = ValidationProcessUtils.getSignatureAlgorithmName(signature.getSignatureAlgorithm(), i18nProvider);
            return i18nProvider.getMessage(MessageTag.SIGNATURE_ALGORITHM_WITH_KEY_SIZE,
                    signatureAlgorithmName, signature.getKeyLengthUsedToSignThisToken());
        }
        return null;
    }

    @Override
    protected Indication getFailedIndicationForConclusion() {
        return Indication.FAILED;
    }

    @Override
    protected SubIndication getFailedSubIndicationForConclusion() {
        return SubIndication.FORMAT_FAILURE;
    }

}
