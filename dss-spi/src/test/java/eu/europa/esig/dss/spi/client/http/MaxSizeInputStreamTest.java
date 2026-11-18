/**
 * DSS - Digital Signature Services
 * Copyright (C) 2015 European Commission, provided under the CEF programme
 * <p>
 * This file is part of the "DSS - Digital Signature Services" project.
 * <p>
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as pubmsished by the Free Software Foundation; either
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
package eu.europa.esig.dss.spi.client.http;

import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.utils.Utils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLConnection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MaxSizeInputStreamTest {

    private static final String HTTP_URL_TO_LOAD = "http://certs.eid.belgium.be/belgiumrs2.crt";

    private URLConnection urlConnection;

    @BeforeEach
    void init() throws Exception {
        urlConnection = URI.create(HTTP_URL_TO_LOAD).toURL().openConnection();
        urlConnection.setDoInput(true);
    }

    @Test
    void readByByteTest() throws IOException {
        byte[] result;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 1000000);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            int b;
            while ((b = maxSizeInputStream.read()) != -1) {
                baos.write((byte) b);
            }
            result = baos.toByteArray();
        }
        assertTrue(Utils.isArrayNotEmpty(result));
        CertificateToken certificate = DSSUtils.loadCertificate(result);
        assertNotNull(certificate);
    }

    @Test
    void readByByteWithLimitTest() {
        boolean exceptionThrown = false;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 10);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            int b;
            while ((b = maxSizeInputStream.read()) != -1) {
                baos.write((byte) b);
            }
        } catch (IOException e) {
            exceptionThrown = true;
            assertEquals("InputStream exceeded the maximum allowed size of '10' bytes!", e.getMessage());
        }
        assertTrue(exceptionThrown);
    }

    @Test
    void readByByteNoLimitTest() throws IOException {
        byte[] result;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, -1);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            int b;
            while ((b = maxSizeInputStream.read()) != -1) {
                baos.write((byte) b);
            }
            result = baos.toByteArray();
        }
        assertTrue(Utils.isArrayNotEmpty(result));
        CertificateToken certificate = DSSUtils.loadCertificate(result);
        assertNotNull(certificate);
    }

    @Test
    void readByByteWithZeroLimitTest() {
        boolean exceptionThrown = false;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 0);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            int b;
            while ((b = maxSizeInputStream.read()) != -1) {
                baos.write((byte) b);
            }
        } catch (IOException e) {
            exceptionThrown = true;
            assertEquals("InputStream exceeded the maximum allowed size of '0' bytes!", e.getMessage());
        }
        assertTrue(exceptionThrown);
    }

    @Test
    void readWithBufferArrayTest() throws IOException {
        byte[] result;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 1000000);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            final byte[] buffer = new byte[2048];
            while (maxSizeInputStream.read(buffer, 0, buffer.length) > 0) {
                baos.write(buffer);
            }
            result = baos.toByteArray();
        }
        assertTrue(Utils.isArrayNotEmpty(result));
        CertificateToken certificate = DSSUtils.loadCertificate(result);
        assertNotNull(certificate);
    }

    @Test
    void readWithBufferArrayWithLimitTest() {
        boolean exceptionThrown = false;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 10);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            final byte[] buffer = new byte[2048];
            while (maxSizeInputStream.read(buffer, 0, buffer.length) > 0) {
                baos.write(buffer);
            }
        } catch (IOException e) {
            exceptionThrown = true;
            assertEquals("InputStream exceeded the maximum allowed size of '10' bytes!", e.getMessage());
        }
        assertTrue(exceptionThrown);
    }

    @Test
    void readWithBufferNoLimitTest() throws IOException {
        byte[] result;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, -1);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            final byte[] buffer = new byte[2048];
            while (maxSizeInputStream.read(buffer, 0, buffer.length) > 0) {
                baos.write(buffer);
            }
            result = baos.toByteArray();
        }
        assertTrue(Utils.isArrayNotEmpty(result));
        CertificateToken certificate = DSSUtils.loadCertificate(result);
        assertNotNull(certificate);
    }

    @Test
    void readWithBufferZeroLimitTest() {
        boolean exceptionThrown = false;
        try (InputStream is = urlConnection.getInputStream();
             MaxSizeInputStream maxSizeInputStream = new MaxSizeInputStream(is, 0);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            final byte[] buffer = new byte[2048];
            while (maxSizeInputStream.read(buffer, 0, buffer.length) > 0) {
                baos.write(buffer);
            }
        } catch (IOException e) {
            exceptionThrown = true;
            assertEquals("InputStream exceeded the maximum allowed size of '0' bytes!", e.getMessage());
        }
        assertTrue(exceptionThrown);
    }

    @Test
    void maxInputStreamTest() throws IOException {
        String content = "Nowina";

        // big enough limit test
        try (InputStream is = new ByteArrayInputStream(content.getBytes()); InputStream msis = new MaxSizeInputStream(is, 10)) {
            int read = msis.read();
            assertEquals(content.getBytes()[0], read);
            read = msis.read();
            assertEquals(content.getBytes()[1], read);
            read = msis.read();
            assertEquals(content.getBytes()[2], read);
            read = msis.read();
            assertEquals(content.getBytes()[3], read);
            read = msis.read();
            assertEquals(content.getBytes()[4], read);
            read = msis.read();
            assertEquals(content.getBytes()[5], read);
            read = msis.read();
            assertEquals(-1, read);
        }

        // exact limit test
        try (InputStream is = new ByteArrayInputStream(content.getBytes()); InputStream msis = new MaxSizeInputStream(is, 6)) {
            int read = msis.read();
            assertEquals(content.getBytes()[0], read);
            read = msis.read();
            assertEquals(content.getBytes()[1], read);
            read = msis.read();
            assertEquals(content.getBytes()[2], read);
            read = msis.read();
            assertEquals(content.getBytes()[3], read);
            read = msis.read();
            assertEquals(content.getBytes()[4], read);
            read = msis.read();
            assertEquals(content.getBytes()[5], read);
            read = msis.read();
            assertEquals(-1, read);
        }

        // positive limit test
        try (InputStream is = new ByteArrayInputStream(content.getBytes()); InputStream msis = new MaxSizeInputStream(is, 5)) {;
            int read = msis.read();
            assertEquals(content.getBytes()[0], read);
            read = msis.read();
            assertEquals(content.getBytes()[1], read);
            read = msis.read();
            assertEquals(content.getBytes()[2], read);
            read = msis.read();
            assertEquals(content.getBytes()[3], read);
            read = msis.read();
            assertEquals(content.getBytes()[4], read);

            Exception exception = assertThrows(IOException.class, msis::read);
            assertEquals("InputStream exceeded the maximum allowed size of '5' bytes!", exception.getMessage());
        }

        // negative test
        try (InputStream is = new ByteArrayInputStream(content.getBytes()); InputStream msis = new MaxSizeInputStream(is, -1)) {
            int read = msis.read();
            assertEquals(content.getBytes()[0], read);
            read = msis.read();
            assertEquals(content.getBytes()[1], read);
            read = msis.read();
            assertEquals(content.getBytes()[2], read);
            read = msis.read();
            assertEquals(content.getBytes()[3], read);
            read = msis.read();
            assertEquals(content.getBytes()[4], read);
            read = msis.read();
            assertEquals(content.getBytes()[5], read);
            read = msis.read();
            assertEquals(-1, read);
        }

        // zero test
        try (InputStream is = new ByteArrayInputStream(content.getBytes()); InputStream msis = new MaxSizeInputStream(is, 0)) {
            Exception exception = assertThrows(IOException.class, msis::read);
            assertEquals("InputStream exceeded the maximum allowed size of '0' bytes!", exception.getMessage());
        }
    }

}
