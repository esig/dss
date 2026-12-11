package eu.europa.esig.dss.xades.validation;

import static org.junit.jupiter.api.Assertions.assertThrows;

import javax.xml.crypto.dsig.XMLSignatureException;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.model.FileDocument;

@Tag("slow")
class XAdESWithPQCSignatureWithoutPropertyEnabledTest extends AbstractXAdESTestValidation {

    @Override
    protected DSSDocument getSignedDocument() {
        return new FileDocument("src/test/resources/validation/pqc/xades-mldsa87-baseline-b.xml");
    }

    @Test
    @Override
    public void validate() {
        assertThrows(DSSException.class, super::validate);
    }
}
