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
package eu.europa.esig.dss.service.http.commons;

import eu.europa.esig.dss.spi.client.http.NativeHTTPDataLoader;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequestTimeoutTest {

    private static final int INACTIVITY_PERIOD_MILLIS = 25;
    private static final int TIMEOUT_MILLIS = 250;
    private static final long OBSERVATION_PERIOD_MILLIS = 1500;

    @Test
    void nativeReadTimeoutDoesNotLimitTotalFetchDuration() throws Exception {
        NativeHTTPDataLoader loader = new NativeHTTPDataLoader();
        loader.setRequestTimeout(TIMEOUT_MILLIS);

        assertFetchContinuesPastInactivityTimeout(loader::get);
    }

    @Test
    void commonsResponseAndSocketTimeoutsDoNotLimitTotalFetchDuration() throws Exception {
        CommonsDataLoader loader = new CommonsDataLoader();
        loader.setTimeoutRequest(TIMEOUT_MILLIS);

        assertFetchContinuesPastInactivityTimeout(loader::get);
    }

    private void assertFetchContinuesPastInactivityTimeout(Fetch fetch) throws Exception {
        MockHttpServer server = new MockHttpServer();
        ExecutorService clientExecutor = Executors.newSingleThreadExecutor();
        Future<byte[]> fetchFuture = null;
        try {
            final Future<byte[]> submittedFetch = clientExecutor.submit(() -> fetch.get(server.getUrl()));
            fetchFuture = submittedFetch;
            assertThrows(ExecutionException.class, () -> submittedFetch.get(OBSERVATION_PERIOD_MILLIS, TimeUnit.MILLISECONDS));
            assertTrue(server.getBytesWritten() > 0);

        } finally {
            // End the intentionally endless response so the client worker can terminate.
            server.close();
            if (fetchFuture != null) {
                try {
                    fetchFuture.get(1, TimeUnit.SECONDS);
                } catch (ExecutionException | TimeoutException | CancellationException expected) {
                    fetchFuture.cancel(true);
                }
            }
            clientExecutor.shutdownNow();
            clientExecutor.awaitTermination(1, TimeUnit.SECONDS);
        }
    }

    private interface Fetch {
        byte[] get(String url);
    }

    private static final class MockHttpServer implements AutoCloseable {

        private static final byte[] RESPONSE_HEADERS = (
                "HTTP/1.1 200 OK\r\n" +
                        "Content-Type: application/octet-stream\r\n" +
                        "Transfer-Encoding: chunked\r\n" +
                        "Connection: keep-alive\r\n" +
                        "\r\n").getBytes(StandardCharsets.US_ASCII);

        private static final byte[] CHUNK_HEADER = "400\r\n".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] CHUNK_END = "\r\n".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] CHUNK = new byte[1024];

        private final ServerSocket serverSocket;
        private final ExecutorService serverExecutor = Executors.newSingleThreadExecutor();
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final AtomicReference<Socket> activeSocket = new AtomicReference<>();
        private final AtomicLong bytesWritten = new AtomicLong();
        private final CountDownLatch firstChunkWritten = new CountDownLatch(1);

        private MockHttpServer() throws IOException {
            serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            serverExecutor.submit(this::serve);
        }

        private String getUrl() {
            return "http://127.0.0.1:" + serverSocket.getLocalPort() + "/stream";
        }

        private long getBytesWritten() {
            return bytesWritten.get();
        }

        private void serve() {
            try (Socket socket = serverSocket.accept()) {
                activeSocket.set(socket);
                socket.setTcpNoDelay(true);

                BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                String line;
                while ((line = reader.readLine()) != null && !line.isEmpty()) {
                    // Request headers are intentionally ignored.
                }

                OutputStream output = socket.getOutputStream();
                output.write(RESPONSE_HEADERS);
                output.flush();

                while (running.get()) {
                    output.write(CHUNK_HEADER);
                    output.write(CHUNK);
                    output.write(CHUNK_END);
                    output.flush();
                    bytesWritten.addAndGet(CHUNK.length);
                    firstChunkWritten.countDown();
                    Thread.sleep(INACTIVITY_PERIOD_MILLIS);
                }
            } catch (IOException e) {
                // Expected when close() aborts the deliberately endless response.
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void close() {
            running.set(false);
            Socket socket = activeSocket.get();
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // The socket is being deliberately aborted.
                }
            }
            try {
                serverSocket.close();
            } catch (IOException ignored) {
                // The server socket is being shut down.
            }
            serverExecutor.shutdownNow();
            try {
                serverExecutor.awaitTermination(1, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

}
