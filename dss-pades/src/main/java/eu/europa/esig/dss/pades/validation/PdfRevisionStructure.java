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
