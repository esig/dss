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

import eu.europa.esig.dss.model.CommonDocument;
import eu.europa.esig.dss.model.DSSDocument;

import java.io.InputStream;
import java.util.Objects;

/**
 * Internal representation of a PDF document. Used to reduce memory overloading during the execution.
 *
 */
public class PdfByteRangeDocument extends CommonDocument {

    private static final long serialVersionUID = 7879399189697068569L;

    /** Input PDF document to read */
    private final DSSDocument pdfDocument;

    /** The ByteRange to be read */
    private final ByteRange byteRange;

    /** Whether the PDF revision is consistent */
    private final boolean consistent;

    /**
     * Default constructor to create a consistent PDF revision
     *
     * @param pdfDocument {@link DSSDocument} input PDF document to read
     * @param byteRange {@link ByteRange} of the revision to be read
     */
    public PdfByteRangeDocument(final DSSDocument pdfDocument, final ByteRange byteRange) {
        this(pdfDocument, byteRange, true);
    }

    /**
     * Constructor allowing to select whether the PDF revision is consistent
     *
     * @param pdfDocument {@link DSSDocument} input PDF document to read
     * @param byteRange {@link ByteRange} of the revision to be read
     * @param consistent boolean value identifying whether the PDF revision is consistent
     */
    public PdfByteRangeDocument(final DSSDocument pdfDocument, final ByteRange byteRange, final boolean consistent) {
        Objects.requireNonNull(pdfDocument, "PdfDocument cannot be null!");
        Objects.requireNonNull(byteRange, "ByteRange cannot be null!");

        this.pdfDocument = pdfDocument;
        this.byteRange = byteRange;
        this.consistent = consistent;
    }

    /**
     * Returns the input PDF document the {@code ByteRange} is read from
     *
     * @return {@link DSSDocument}
     */
    public DSSDocument getPdfDocument() {
        return pdfDocument;
    }

    /**
     * Returns the {@code ByteRange} of the document
     *
     * @return {@link ByteRange}
     */
    public ByteRange getByteRange() {
        return byteRange;
    }

    @Override
    public InputStream openStream() {
        return new ByteRangeInputStream(pdfDocument.openStream(), byteRange);
    }

    /**
     * Gets whether the PDF revision is consistent
     *
     * @return whether the PDF revision is consistent
     */
    public boolean isConsistent() {
        return consistent;
    }

    @Override
    public boolean equals(Object o) {
        if (o == null || getClass() != o.getClass()) return false;
        if (!super.equals(o)) return false;

        PdfByteRangeDocument that = (PdfByteRangeDocument) o;
        return consistent == that.consistent
                && Objects.equals(pdfDocument, that.pdfDocument)
                && Objects.equals(byteRange, that.byteRange);
    }

    @Override
    public int hashCode() {
        int result = super.hashCode();
        result = 31 * result + Objects.hashCode(pdfDocument);
        result = 31 * result + Objects.hashCode(byteRange);
        result = 31 * result + Boolean.hashCode(consistent);
        return result;
    }

}
