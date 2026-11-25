package eu.europa.esig.dss.pades.validation.suite;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.PDFRevisionWrapper;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class PAdESBrokenByteRangeAndRevisionTest extends AbstractPAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new InMemoryDocument(getClass().getResourceAsStream("/validation/pdf-broken-byte-range.pdf"));
    }

    @Override
    protected void checkBLevelValid(DiagnosticData diagnosticData) {
        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertFalse(signature.isSignatureIntact());
    }

    @Override
    protected void checkSigningCertificateValue(DiagnosticData diagnosticData) {
        SignatureWrapper signature = diagnosticData.getSignatureById(diagnosticData.getFirstSignatureId());
        assertFalse(signature.isSigningCertificateIdentified());
        assertNotNull(signature.getSigningCertificate());
    }

    @Override
    protected void checkByteRange(PDFRevisionWrapper pdfRevision) {
        assertNotNull(pdfRevision.getSignatureByteRange());
        assertEquals(4, pdfRevision.getSignatureByteRange().size());
        assertFalse(pdfRevision.isSignatureByteRangeValid());
    }

    @Override
    protected void checkPdfRevisionStructure(PDFRevisionWrapper pdfRevision) {
        assertFalse(pdfRevision.isPdfRevisionStructureValid());
        assertEquals(Collections.singletonList("The signature revision is not consistent!"),
                pdfRevision.getPdfRevisionStructureErrors());
    }

}
