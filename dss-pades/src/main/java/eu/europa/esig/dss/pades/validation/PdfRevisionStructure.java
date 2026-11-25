package eu.europa.esig.dss.pades.validation;

import eu.europa.esig.dss.utils.Utils;

import java.util.List;

/**
 * Contains information about the PDF structure compliance.
 * NOTE: This class does not claim a complete conformance to the PDF specification.
 * Only the selected checks are applied, subject to change.
 *
 */
public class PdfRevisionStructure {

    /**
     * Contains a list of error messages, if applicable
     */
    private List<String> errorMessages;

    /**
     * Default constructor
     */
    public PdfRevisionStructure() {
        // empty
    }

    /**
     * Gets error messages on PDF revision structure validation, if any
     *
     * @return a list of {@link String} errors
     */
    public List<String> getErrorMessages() {
        return errorMessages;
    }

    /**
     * Sets errors on a PDF revision structure validation, if any
     *
     * @param errorMessages a list of {@link String} errors
     */
    public void setErrorMessages(List<String> errorMessages) {
        this.errorMessages = errorMessages;
    }

    /**
     * Gets whether the PDF revision structure is valid
     *
     * @return whether the PDF revision structure is valid
     */
    public boolean isValid() {
        return Utils.isCollectionEmpty(errorMessages);
    }

}
