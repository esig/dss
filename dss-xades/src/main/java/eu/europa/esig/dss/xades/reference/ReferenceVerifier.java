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
package eu.europa.esig.dss.xades.reference;

import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.xades.DSSXMLUtils;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xml.utils.DomUtils;
import eu.europa.esig.dss.xml.utils.xpath.XPathUtils;
import org.apache.xml.security.transforms.Transforms;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;

import java.util.List;

/**
 * This class is used to verify the validity of the {@code eu.europa.esig.dss.xades.reference.DSSReference}s setup
 *
 */
public class ReferenceVerifier {

    private static final Logger LOG = LoggerFactory.getLogger(ReferenceVerifier.class);

    /**
     * The used XAdESSignatureParameters
     */
    private XAdESSignatureParameters signatureParameters;

    /**
     * The default constructor for a signature references verification
     *
     * @param signatureParameters {@link XAdESSignatureParameters}
     */
    public ReferenceVerifier(XAdESSignatureParameters signatureParameters) {
        this.signatureParameters = signatureParameters;
    }

    /**
     * Verifies a compatibility of defined signature parameters and reference transformations
     */
    public void checkReferencesValidity() {
        if (signatureParameters != null) {
            final String referenceWrongMessage = "Reference setting is not correct! ";

            final ReferenceIdProvider referenceIdProvider = new ReferenceIdProvider();
            referenceIdProvider.setSignatureParameters(signatureParameters);
            for (DSSReference reference : signatureParameters.getReferences()) {
                if (Utils.isStringEmpty(reference.getId())) {
                    LOG.debug("No Id defined for a reference. Generate a deterministic identifier...");
                    reference.setId(referenceIdProvider.getReferenceId());
                }
                if (reference.getObject() != null) {
                    LOG.debug("ds:Object is defined for reference with Id '{}'. Use the provided value.", reference.getId());
                    continue;
                }
                String uri = DSSUtils.encodeURI(reference.getUri());
                if (DomUtils.isElementReference(uri) && !DSSXMLUtils.isObjectReferenceType(reference.getType()) &&
                        DomUtils.isDOM(reference.getContents())) {
                    Document document = DomUtils.buildDOM(reference.getContents());
                    String id = DomUtils.getId(uri);
                    if (XPathUtils.getElementById(document, id) == null) {
                        throw new IllegalArgumentException(String.format("An element with Id '%s' has not been found in the provided content!", id));
                    }
                }

                List<DSSTransform> transforms = reference.getTransforms();
                if (Utils.isCollectionNotEmpty(transforms)) {
                    for (DSSTransform transform : transforms) {
                        if (Transforms.TRANSFORM_BASE64_DECODE.equals(transform.getAlgorithm())) {
                            if (reference.getObject() == null || !DSSXMLUtils.isObjectReferenceType(reference.getType())) {
                                if (signatureParameters.isEmbedXML()) {
                                    throw new IllegalArgumentException(referenceWrongMessage + "The embedXML(true) parameter is not compatible with base64 transform.");
                                } else if (signatureParameters.isManifestSignature()) {
                                    throw new IllegalArgumentException(referenceWrongMessage + "Manifest signature is not compatible with base64 transform.");
                                } else if (!SignaturePackaging.ENVELOPING.equals(signatureParameters.getSignaturePackaging())) {
                                    throw new IllegalArgumentException(referenceWrongMessage +
                                            String.format("Base64 transform is not compatible with %s signature format.", signatureParameters.getSignaturePackaging()));
                                }
                            }
                            if (transforms.size() > 1) {
                                throw new IllegalArgumentException(referenceWrongMessage + "Base64 transform cannot be used with other transformations.");
                            }
                        }
                    }

                } else {
                    if (Utils.isStringBlank(uri) || DomUtils.isElementReference(uri)) {
                        LOG.warn("A reference with id='{}' and uri='{}' points to an XML Node, while no transforms are defined! "
                                + "The configuration can lead to an unexpected result!", reference.getId(), uri);
                    }
                    if (SignaturePackaging.ENVELOPED.equals(signatureParameters.getSignaturePackaging()) && Utils.isStringBlank(uri)) {
                        throw new IllegalArgumentException(referenceWrongMessage + "Enveloped signature must have an enveloped transformation!");
                    }

                }
            }
        }
    }

}
