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
package eu.europa.esig.dss.spi.client.http;

import eu.europa.esig.dss.spi.exception.DSSExternalResourceException;
import org.junit.jupiter.api.Test;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class NativeHTTPDataLoaderCallTest {

    private static final String HTTP_URL_TO_LOAD = "http://certs.eid.belgium.be/belgiumrs2.crt";

    // See DSS-4016
    @Test
    void endlessStreamTest() throws Exception {
        EndlessInputStream responseStream = new EndlessInputStream();
        MockHTTPURLConnection connection = new MockHTTPURLConnection(new URL(HTTP_URL_TO_LOAD));

        NativeHTTPDataLoaderCall call = new NativeHTTPDataLoaderCall(HTTP_URL_TO_LOAD) {
            @Override
            protected URLConnection createConnection() {
                return connection;
            }
        };
        call.setMaxInputSize(32);

        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "endless-http-response-test");
            thread.setDaemon(true);
            return thread;
        });
        Future<?> future = executor.submit(call);

        try {
            ExecutionException executionException = null;
            try {
                future.get(1, TimeUnit.SECONDS);
                fail("An endless response should have exceeded the configured size limit");
            } catch (ExecutionException e) {
                executionException = e;
            } catch (TimeoutException e) {
                fail("The response read did not terminate; the configured maxInputSize limit was not applied", e);
            }

            assertNotNull(executionException);
            DSSExternalResourceException cause = assertInstanceOf(DSSExternalResourceException.class, executionException.getCause());
            assertInstanceOf(IOException.class, cause.getCause());
            assertEquals("InputStream exceeded the maximum allowed size of '32' bytes!", cause.getCause().getMessage());
            assertTrue(connection.isDisconnected(), "HTTP connection should be disconnected when the response exceeds maxInputSize");

        } finally {
            // Release a broken/unbounded implementation after the timeout so
            // the test cannot leave a worker thread running indefinitely.
            future.cancel(true);
            responseStream.close();
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(1, TimeUnit.SECONDS));
        }
    }

    // See DSS-4017
    @Test
    void shouldNotConsumeAnEndlessErrorResponseBody() throws Exception {
        EndlessInputStream errorStream = new EndlessInputStream();
        UnsuccessfulHttpURLConnection connection = new UnsuccessfulHttpURLConnection(errorStream);

        NativeHTTPDataLoaderCall call = new NativeHTTPDataLoaderCall(HTTP_URL_TO_LOAD) {
            @Override
            protected URLConnection createConnection() {
                return connection;
            }
        };

        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "unsuccessful-http-response-test");
            thread.setDaemon(true);
            return thread;
        });
        Future<?> future = executor.submit(call);

        try {
            ExecutionException executionException = null;
            try {
                future.get(1, TimeUnit.SECONDS);
                fail("An unsuccessful HTTP response should be reported as an error");
            } catch (ExecutionException e) {
                executionException = e;
            } catch (TimeoutException e) {
                fail("The call remained blocked, presumably while consuming or closing the endless error body", e);
            }

            assertInstanceOf(DSSExternalResourceException.class, executionException.getCause());
            assertNotNull(executionException.getCause().getCause());
            assertInstanceOf(FileNotFoundException.class, executionException.getCause().getCause());

            assertEquals(1, connection.getInputStreamCalls());
            assertEquals(0, connection.getErrorStreamCalls());
            assertTrue(connection.isDisconnected(), "HTTP connection should be disconnected when the response exceeds maxInputSize");

        } finally {
            connection.disconnect();
            future.cancel(true);
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(1, TimeUnit.SECONDS),
                    "The test worker should terminate during cleanup");
        }
    }

    private static final class MockHTTPURLConnection extends HttpURLConnection {

        private boolean disconnected;

        MockHTTPURLConnection(URL u) {
            super(u);
        }

        @Override
        public void disconnect() {
            disconnected = true;
        }
        public boolean isDisconnected() {
            return disconnected;
        }
        @Override
        public boolean usingProxy() {
            return false;
        }
        @Override
        public void connect() {
        }
        @Override
        public InputStream getInputStream() {
            return new EndlessInputStream();
        }

    }

    private static final class EndlessInputStream extends InputStream {

        private final AtomicInteger bytesRead = new AtomicInteger();
        private final AtomicBoolean closed = new AtomicBoolean();

        @Override
        public int read() throws IOException {
            produceNextByte();
            return 0x00;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            if (length == 0) {
                return 0;
            }
            produceNextByte();
            buffer[offset] = 0x00;
            return 1;
        }

        private void produceNextByte() throws IOException {
            if (closed.get()) {
                throw new IOException("Stream is closed");
            }
            bytesRead.incrementAndGet();
        }

        @Override
        public void close() {
            closed.set(true);
        }

    }

    private static final class UnsuccessfulHttpURLConnection extends HttpURLConnection {

        private final InputStream is;
        private final AtomicInteger inputStreamCalls = new AtomicInteger();
        private final AtomicInteger errorStreamCalls = new AtomicInteger();

        private UnsuccessfulHttpURLConnection(InputStream is) throws Exception {
            super(new URL(HTTP_URL_TO_LOAD));
            this.is = is;
            this.responseCode = HTTP_NOT_FOUND;
        }

        @Override
        public void connect() {
            connected = true;
        }

        @Override
        public void disconnect() {
            connected = false;
        }

        public boolean isDisconnected() {
            return !connected;
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public int getResponseCode() {
            return HTTP_NOT_FOUND;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            inputStreamCalls.incrementAndGet();
            throw new FileNotFoundException("Server returned HTTP response code: 404");
        }

        @Override
        public InputStream getErrorStream() {
            errorStreamCalls.incrementAndGet();
            return is;
        }

        private int getInputStreamCalls() {
            return inputStreamCalls.get();
        }

        private int getErrorStreamCalls() {
            return errorStreamCalls.get();
        }
    }

}
