package eu.europa.esig.dss.pades.validation;

import eu.europa.esig.dss.diagnostic.PDFRevisionWrapper;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.validation.suite.AbstractPAdESTestValidation;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class DSS4026Test extends AbstractPAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new InMemoryDocument(getClass().getResourceAsStream("/validation/qesig-shadowed-malformed.pdf"));
    }

    @Override
    protected void checkPdfRevisionStructure(PDFRevisionWrapper pdfRevision) {
        assertFalse(pdfRevision.isPdfRevisionStructureValid());
        assertEquals(Collections.singletonList("The document contains a broken or not consistent revision!"),
                pdfRevision.getPdfRevisionStructureErrors());
    }

}
