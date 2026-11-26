package eu.europa.esig.dss.asic.cades.validation;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.DigestMatcherType;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.i18n.MessageTag;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ASiCEWithCAdESDuplicateNamesTest extends AbstractASiCWithCAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new FileDocument("src/test/resources/validation/asic-cades-with-duplicate-file.sce");
    }

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertTrue(signature.isSignatureIntact());
        assertTrue(signature.isSignatureValid());
        assertTrue(diagnosticData.isBLevelTechnicallyValid(signature.getId()));

        List<XmlDigestMatcher> digestMatchers = signature.getDigestMatchers();
        assertEquals(2, digestMatchers.size());

        boolean manEntryFound = false;
        boolean messageDigestFound = false;
        for (XmlDigestMatcher xmlDigestMatcher : digestMatchers) {
            if (DigestMatcherType.MANIFEST_ENTRY == xmlDigestMatcher.getType()) {
                assertEquals("test.text", xmlDigestMatcher.getUri());
                assertFalse(xmlDigestMatcher.isDataFound());
                assertFalse(xmlDigestMatcher.isDataIntact());
                assertNull(xmlDigestMatcher.getDocumentName());
                manEntryFound = true;
            } else if (DigestMatcherType.MESSAGE_DIGEST == xmlDigestMatcher.getType()) {
                assertTrue(xmlDigestMatcher.isDataFound());
                assertTrue(xmlDigestMatcher.isDataIntact());
                messageDigestFound = true;
            }
        }
        assertTrue(manEntryFound);
        assertTrue(messageDigestFound);
    }

    @Override
    protected void verifySimpleReport(SimpleReport simpleReport) {
        super.verifySimpleReport(simpleReport);

        assertEquals(Indication.TOTAL_FAILED, simpleReport.getIndication(simpleReport.getFirstSignatureId()));
        assertEquals(SubIndication.FORMAT_FAILURE, simpleReport.getSubIndication(simpleReport.getFirstSignatureId()));
        assertTrue(simpleReport.getAdESValidationErrors(simpleReport.getFirstSignatureId()).stream()
                .anyMatch(m -> MessageTag.BBB_FC_ISDIA_ANS.getId().equals(m.getKey())));
        assertTrue(simpleReport.getAdESValidationErrors(simpleReport.getFirstSignatureId()).stream()
                .anyMatch(m -> MessageTag.BBB_CV_IMEOF_ANS.getId().equals(m.getKey())));
    }

}
