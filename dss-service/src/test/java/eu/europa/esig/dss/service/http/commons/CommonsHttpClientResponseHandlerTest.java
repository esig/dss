
package eu.europa.esig.dss.service.http.commons;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommonsHttpClientResponseHandlerTest {

    // See DSS-4016
    @Test
    void infiniteResponseCheck() throws Exception {

        final CountDownLatch stopServer = new CountDownLatch(1);

        final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

        final ExecutorService serverExecutor = Executors.newSingleThreadExecutor();
        final ExecutorService clientExecutor = Executors.newSingleThreadExecutor();

        final byte[] chunk = new byte[8192];

        server.setExecutor(serverExecutor);

        server.createContext("/infinite", exchange -> {
            try {
                // HTTP 200 with indefinite chunked response.
                exchange.sendResponseHeaders(200, 0);

                OutputStream output = exchange.getResponseBody();

                while (stopServer.getCount() != 0) {
                    output.write(chunk);
                    output.flush();
                }

            } catch (IOException e) {
                // expected
            } finally {
                exchange.close();
            }
        });

        server.start();

        final CommonsHttpClientResponseHandler handler = new CommonsHttpClientResponseHandler();
        CloseableHttpClient client = HttpClients.createDefault();
        Future<byte[]> future = null;

        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/infinite";

            future = clientExecutor.submit(() -> client.execute(new HttpGet(url), handler));

            Future<byte[]> finalFuture = future;
            assertThrows(ExecutionException.class, () -> finalFuture.get(1, TimeUnit.SECONDS));

        } finally {
            stopServer.countDown();

            if (future != null) {
                try {
                    future.get(1, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                    // Expected when the response was aborted.
                }
            }

            client.close();
            server.stop(0);

            clientExecutor.shutdownNow();
            serverExecutor.shutdownNow();
        }
    }

    // See DSS-4017
    @Test
    void rejectedHttpResponseKeepsThreadBlocked() throws Exception {

        final CountDownLatch allowResponseToFinish = new CountDownLatch(1);

        final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<byte[]> result = null;

        try {
            server.createContext("/not-found", exchange -> {
                try {
                    // 404 with chunked transfer encoding.
                    exchange.sendResponseHeaders(404, 1024);

                    final OutputStream output = exchange.getResponseBody();
                    output.write("Partial error response".getBytes(StandardCharsets.UTF_8));
                    output.flush();

                    // Keep the response open until explicitly released.
                    allowResponseToFinish.await();

                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    exchange.close();
                }
            });

            server.start();

            final String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/not-found";

            final CommonsHttpClientResponseHandler handler = new CommonsHttpClientResponseHandler();
            result = executor.submit(() -> {
                try (CloseableHttpClient client = HttpClients.createDefault()) {
                    return client.execute(new HttpGet(url), handler);
                }
            });

            Future<byte[]> finalResult = result;
            ExecutionException exception = assertThrows(ExecutionException.class, () -> finalResult.get(1, TimeUnit.SECONDS));
            assertInstanceOf(IOException.class, exception.getCause());
            assertInstanceOf(IOException.class, exception.getCause(), "Expected IOException for HTTP 404");
            assertTrue(exception.getCause().getMessage().contains("Not acceptable HTTP Status"), "Unexpected exception message");

        } finally {
            allowResponseToFinish.countDown();

            if (result != null) {
                try {
                    result.get(1, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                    // Expected for the rejected HTTP response.
                }
            }

            server.stop(0);
            executor.shutdownNow();
        }
    }

}
