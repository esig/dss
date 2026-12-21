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
package eu.europa.esig.dss.asic.xades.signature.asice;

import eu.europa.esig.dss.asic.common.ASiCContent;
import eu.europa.esig.dss.asic.common.extract.DefaultASiCContainerExtractor;
import eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters;
import eu.europa.esig.dss.asic.xades.extract.ASiCWithXAdESContainerExtractor;
import eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService;
import eu.europa.esig.dss.asic.xades.validation.ASiCEWithXAdESManifestParser;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlSignatureScope;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.ManifestFile;
import eu.europa.esig.dss.signature.MultipleDocumentsSignatureService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.xades.DSSXMLUtils;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;
import eu.europa.esig.dss.xml.common.definition.xmldsig.XMLDSigAttribute;
import eu.europa.esig.dss.xml.common.definition.xmldsig.XMLDSigPath;
import eu.europa.esig.dss.xml.utils.DomUtils;
import eu.europa.esig.dss.xml.utils.xpath.XPathUtils;
import org.junit.jupiter.api.BeforeEach;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Tests samples from DSS-1475, DSS-3750, DSS-3993
class ASiCEXAdESMultiFilesLevelBFilenameURITest extends AbstractASiCEWithXAdESMultipleDocumentsTestSignature {

    private ASiCWithXAdESService service;
    private ASiCWithXAdESSignatureParameters signatureParameters;
    private List<DSSDocument> documentToSigns = new ArrayList<>();

    @BeforeEach
    void init() throws Exception {
        service = new ASiCWithXAdESService(getOfflineCertificateVerifier());

        // content of files matches the expected URI encoded value in XML
        documentToSigns.add(new InMemoryDocument("Hello%20world.txt".getBytes(), "Hello world.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("file%20%23%20name.txt".getBytes(), "file # name.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("a%3Fb%3Fc.txt".getBytes(), "a?b?c.txt", MimeTypeEnum.TEXT));
        documentToSigns.add(new InMemoryDocument("a%23b%23c.txt".getBytes(), "a#b#c.txt", MimeTypeEnum.TEXT));

        signatureParameters = new ASiCWithXAdESSignatureParameters();
        signatureParameters.bLevel().setSigningDate(new Date());
        signatureParameters.setSigningCertificate(getSigningCert());
        signatureParameters.setCertificateChain(getCertificateChain());
        signatureParameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        signatureParameters.aSiC().setContainerType(ASiCContainerType.ASiC_E);
    }

    @Override
    protected void onDocumentSigned(byte[] byteArray) {
        InMemoryDocument doc = new InMemoryDocument(byteArray);

        DefaultASiCContainerExtractor extractor = new ASiCWithXAdESContainerExtractor(doc);
        ASiCContent extract = extractor.extract();

        assertEquals(0, extract.getUnsupportedDocuments().size());

        List<DSSDocument> signatureDocuments = extract.getSignatureDocuments();
        assertEquals(1, signatureDocuments.size());
        DSSDocument signatureDocument = signatureDocuments.get(0);
        String signatureFilename = signatureDocument.getName();
        assertTrue(signatureFilename.startsWith("META-INF/signature"));
        assertTrue(signatureFilename.endsWith(".xml"));

        Document signatureDom = DomUtils.buildDOM(signatureDocument);
        NodeList signatures = DSSXMLUtils.getAllSignaturesExceptCounterSignatures(signatureDom.getDocumentElement());
        assertEquals(1, signatures.getLength());

        NodeList signedInfo = XPathUtils.getNodeList(signatures.item(0), XMLDSigPath.SIGNED_INFO_PATH);
        assertEquals(1, signedInfo.getLength());

        NodeList referenceList = XPathUtils.getNodeList(signedInfo.item(0), XMLDSigPath.REFERENCE_PATH);
        assertEquals(5, referenceList.getLength());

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
        assertEquals(4, refCounter);
        assertEquals(1, sigPropertiesCounter);

        List<DSSDocument> manifestDocuments = extract.getManifestDocuments();
        assertEquals(1, manifestDocuments.size());
        String manifestFilename = manifestDocuments.get(0).getName();
        assertEquals("META-INF/manifest.xml", manifestFilename);

        ASiCEWithXAdESManifestParser parse = new ASiCEWithXAdESManifestParser(signatureDocuments.get(0), manifestDocuments.get(0));
        ManifestFile description = parse.getManifest();
        assertNotNull(description);
        assertNotNull(description.getFilename());
        assertNotNull(description.getSignatureFilename());
        assertTrue(Utils.isCollectionNotEmpty(description.getEntries()));

        List<DSSDocument> signedDocuments = extract.getSignedDocuments();
        assertEquals(4, signedDocuments.size());

        DSSDocument mimeTypeDocument = extract.getMimeTypeDocument();

        byte[] mimeTypeContent = DSSUtils.toByteArray(mimeTypeDocument);
        assertEquals(MimeTypeEnum.ASICE.getMimeTypeString(), new String(mimeTypeContent, StandardCharsets.UTF_8));
    }

    @Override
    protected void checkSignatureScopes(DiagnosticData diagnosticData) {
        super.checkSignatureScopes(diagnosticData);

        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        List<XmlSignatureScope> signatureScopes = signature.getSignatureScopes();
        assertEquals(4, Utils.collectionSize(signatureScopes));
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
    protected ASiCWithXAdESSignatureParameters getSignatureParameters() {
        return signatureParameters;
    }

    @Override
    protected List<DSSDocument> getDocumentsToSign() {
        return documentToSigns;
    }

    @Override
    protected MultipleDocumentsSignatureService<ASiCWithXAdESSignatureParameters, XAdESTimestampParameters> getService() {
        return service;
    }

    @Override
    protected String getSigningAlias() {
        return GOOD_USER;
    }

}
