package eu.europa.esig.dss.asic.xades.validation;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.spi.exception.IllegalInputException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

// DSS-4048
class ASiCEWithXAdESManipulatedCentralDirectoryInMemoryTest extends AbstractASiCWithXAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new InMemoryDocument(getClass().getResourceAsStream("/validation/manipulated-central-directory.asice"));
    }

    @Test
    @Override
    public void validate() {
        Exception exception = assertThrows(IllegalInputException.class, super::validate);
        assertEquals("Inconsistent local header and Central Directory for ZIP entry: OriginalSignedTestDoc.pdf", exception.getMessage());
    }

}
