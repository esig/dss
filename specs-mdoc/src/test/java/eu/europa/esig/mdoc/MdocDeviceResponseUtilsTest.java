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

class MdocDeviceResponseUtilsTest {

    private static MdocDeviceResponseUtils mdocDeviceResponseUtils;

    @BeforeAll
    static void init() {
        mdocDeviceResponseUtils = MdocDeviceResponseUtils.getInstance();
    }

    @Test
    void validMdocDeviceResponseTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdoc_valid.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void validMdocDeviceResponseRootSpecifiedTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdoc_valid.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is, MdocDeviceResponseUtils.DEVICE_RESPONSE);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void invalidMdocDeviceResponseTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdoc_invalid.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is);
        assertFalse(errors.isEmpty());
        assertEquals(2, errors.size(), errors.toString());
        assertTrue(errors.stream().anyMatch(m -> m.contains("version")));
        assertTrue(errors.stream().anyMatch(m -> m.contains("/documents[0]/deviceSigned/deviceAuth/deviceSignature[0]")));
    }

    @Test
    void issuerSignedTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdocIssuerSigned.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is);
        assertFalse(errors.isEmpty());
    }

    @Test
    void validMdocIssuerSignedTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdocIssuerSigned.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is, MdocDeviceResponseUtils.ISSUER_SIGNED);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void invalidMdocIssuerSignedTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdocIssuerSigned_invalid.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is, MdocDeviceResponseUtils.ISSUER_SIGNED);
        assertFalse(errors.isEmpty());
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains("#6.24"));
        assertTrue(errors.get(0).contains("IssuerSigned: "));
    }

    @Test
    void deviceResponseTest() {
        InputStream is = MdocDeviceResponseUtilsTest.class.getResourceAsStream("/mdoc_valid.cbor");

        List<String> errors = mdocDeviceResponseUtils.validateAgainstSchema(is, MdocDeviceResponseUtils.ISSUER_SIGNED);
        assertFalse(errors.isEmpty());
    }
    
}
