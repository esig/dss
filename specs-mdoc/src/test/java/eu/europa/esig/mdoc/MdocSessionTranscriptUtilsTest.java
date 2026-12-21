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
package eu.europa.esig.mdoc;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MdocSessionTranscriptUtilsTest {

    private static MdocSessionTranscriptUtils mdocSessionTranscriptUtils;

    @BeforeAll
    static void init() {
        mdocSessionTranscriptUtils = MdocSessionTranscriptUtils.getInstance();
    }

    @Test
    void validMdocSessionTranscriptTest() {
        InputStream is = MdocSessionTranscriptUtilsTest.class.getResourceAsStream("/session_transcript_valid.cbor");

        List<String> errors = mdocSessionTranscriptUtils.validateAgainstSchema(is);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void validMdocSessionTranscriptRootDefinedTest() {
        InputStream is = MdocSessionTranscriptUtilsTest.class.getResourceAsStream("/session_transcript_valid.cbor");

        List<String> errors = mdocSessionTranscriptUtils.validateAgainstSchema(is, MdocSessionTranscriptUtils.SESSION_TRANSCRIPT);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void validMdocSessionTranscriptWrongRootDefinedTest() {
        InputStream is = MdocSessionTranscriptUtilsTest.class.getResourceAsStream("/session_transcript_valid.cbor");

        List<String> errors = mdocSessionTranscriptUtils.validateAgainstSchema(is, MdocSessionTranscriptUtils.SESSION_TRANSCRIPT_BYTES);
        assertFalse(errors.isEmpty(), errors.toString());
    }

    @Test
    void invalidMdocSessionTranscriptTest() {
        InputStream is = MdocSessionTranscriptUtilsTest.class.getResourceAsStream("/session_transcript_invalid.cbor");

        List<String> errors = mdocSessionTranscriptUtils.validateAgainstSchema(is);
        assertFalse(errors.isEmpty());
        assertEquals(1, errors.size(), errors.toString());
        assertTrue(errors.get(0).contains("tagged"), errors.toString());
    }

    @Test
    void deviceResponseTest() {
        InputStream is = MdocSessionTranscriptUtilsTest.class.getResourceAsStream("/mdoc_valid.cbor");

        List<String> errors = mdocSessionTranscriptUtils.validateAgainstSchema(is);
        assertFalse(errors.isEmpty());
    }

}
