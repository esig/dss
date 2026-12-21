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
package eu.europa.esig.dss.xades.signature;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlSignatureScope;
import eu.europa.esig.dss.diagnostic.jaxb.XmlSignerData;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.SignatureScopeType;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.signature.MultipleDocumentsSignatureService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;
import eu.europa.esig.dss.xml.common.definition.xmldsig.XMLDSigAttribute;
import eu.europa.esig.dss.xml.common.definition.xmldsig.XMLDSigPath;
import eu.europa.esig.dss.xml.utils.DomUtils;
import eu.europa.esig.dss.xml.utils.xpath.XPathUtils;
import org.junit.jupiter.api.BeforeEach;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class XAdESLevelBDetachedMultipleDocumentsFilenameURITest extends AbstractXAdESMultipleDocumentsSignatureService {

    private XAdESSignatureParameters signatureParameters;
    private List<DSSDocument> documentToSigns;

    @BeforeEach
    void init() throws Exception {
        // content of files matches the expected URI encoded value in XML
        documentToSigns = new ArrayList<>();
        documentToSigns.add(new InMemoryDocument("Hello%20world.txt".getBytes(), "Hello world.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("http://example.com/document.xml".getBytes(), "http://example.com/document.xml", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("file%20%23%20name.txt".getBytes(), "file # name.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("a%3Fb%3Fc.txt".getBytes(), "a?b?c.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("a%23b%23c.txt".getBytes(), "a#b#c.txt", MimeTypeEnum.TEXT));

        signatureParameters = new XAdESSignatureParameters();
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignaturePackaging(SignaturePackaging.DETACHED);
        signatureParameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
    }

    @Override
    protected void onDocumentSigned(byte[] byteArray) {
        super.onDocumentSigned(byteArray);

        Document signatureDom = DomUtils.buildDOM(byteArray);

        NodeList signedInfo = XPathUtils.getNodeList(signatureDom.getDocumentElement(), XMLDSigPath.SIGNED_INFO_PATH);
        assertEquals(1, signedInfo.getLength());

        NodeList referenceList = XPathUtils.getNodeList(signedInfo.item(0), XMLDSigPath.REFERENCE_PATH);
        assertEquals(6, referenceList.getLength());

        int refCounter = 0;
        int sigPropertiesCounter = 0;
        for (int i = 0; i < referenceList.getLength(); i++) {
            Element refElement = (Element) referenceList.item(i);
            if ("http://uri.etsi.org/01903#SignedProperties".equals(refElement.getAttribute(XMLDSigAttribute.TYPE.getAttributeName()))) {
                ++sigPropertiesCounter;
            } else {
                String uriAttribute = refElement.getAttribute(XMLDSigAttribute.URI.getAttributeName());
                assertEquals(XPathUtils.getValue(refElement, XMLDSigPath.DIGEST_VALUE_PATH),
                        Utils.toBase64(DSSUtils.digest(DigestAlgorithm.SHA512, uriAttribute.getBytes())));
                ++refCounter;
            }
        }
        assertEquals(5, refCounter);
        assertEquals(1, sigPropertiesCounter);
    }

    @Override
    protected List<DSSDocument> getDetachedContents() {
        return documentToSigns;
    }

    @Override
    protected void checkSignatureScopes(DiagnosticData diagnosticData) {
        super.checkSignatureScopes(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        List<XmlSignatureScope> signatureScopes = signature.getSignatureScopes();
        assertEquals(5, signatureScopes.size());

        Set<String> signerDataIds = new HashSet<>();
        for (XmlSignatureScope signatureScope : signatureScopes) {
            assertNotNull(signatureScope.getName());
            assertEquals(SignatureScopeType.FULL, signatureScope.getScope());

            XmlSignerData signerData = signatureScope.getSignerData();
            assertNotNull(signerData);
            assertNotNull(signerData.getId());
            assertFalse(signerDataIds.contains(signerData.getId()));
            signerDataIds.add(signerData.getId());
        }
    }

    @Override
    protected void verifyOriginalDocuments(SignedDocumentValidator validator, DiagnosticData diagnosticData) {
        List<DSSDocument> retrievedDocuments = validator.getOriginalDocuments(diagnosticData.getFirstSignatureId());
        for (DSSDocument document : documentToSigns) {
            boolean found = false;
            for (DSSDocument retrievedDoc : retrievedDocuments) {
                if (Arrays.equals(DSSUtils.toByteArray(document), DSSUtils.toByteArray(retrievedDoc))) {
                    found = true;
                }
            }
            assertTrue(found);
        }
    }

    @Override
    protected MultipleDocumentsSignatureService<XAdESSignatureParameters, XAdESTimestampParameters> getService() {
        return new XAdESService(getOfflineCertificateVerifier());
    }

    @Override
    protected XAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected List<DSSDocument> getDocumentsToSign() {
        return documentToSigns;
    }

}
