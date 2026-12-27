package io.siggi.pkiserver;

import com.google.gson.JsonObject;
import io.siggi.http.HTTPRequest;
import io.siggi.http.HTTPResponse;
import io.siggi.http.iphelper.IP;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;

/**
 * The {@code /api/*} endpoints, behind the HTTPS-only gate.
 * <p>
 * Uploads are unauthenticated, so they must only arrive over HTTPS. TLS is terminated by a
 * reverse proxy, so a request is let through only when the TCP connection comes from one of
 * the configured trusted proxies <em>and</em> that proxy says the client used HTTPS
 * ({@code X-Forwarded-Proto: https}). Everything else gets {@code 403} without its body being
 * read. With no trusted proxy configured, the API is disabled.
 * <p>
 * After the gate, the path is checked with {@link RequestPaths} (malformed: {@code 400}), and
 * uploads (POST) are rate limited per client IP and their bodies are limited
 * to {@link Config.Limits#maxUploadBytes()}.
 */
final class Api {
    private static final Logger log = Logging.get(Api.class);

    static final String PREFIX = "/api";
    static final String JSON = "application/json; charset=utf-8";

    /** Handles an upload whose body has passed the gate, rate limits and size limit. */
    @FunctionalInterface
    interface UploadHandler {
        /**
         * Handles the upload and sends the response.
         *
         * @return the status sent; anything but 200 counts as a failed attempt for the
         *         {@link FailureLimiter}
         */
        int handle(HTTPRequest request, byte[] body) throws Exception;
    }

    /**
     * Handles a read-only {@code GET}/{@code HEAD} of {@code <prefix><rest>}, after the gate.
     * {@code rest} is the (non-empty) path after the registered prefix; it may contain slashes.
     */
    @FunctionalInterface
    interface GetHandler {
        void handle(HTTPRequest request, String rest) throws Exception;
    }

    private final Config config;
    private final List<IP> trustedProxies;
    private final RateLimiter rateLimiter;
    private final FailureLimiter failureLimiter;
    private final Map<String, UploadHandler> uploads = new ConcurrentHashMap<>();
    private final Map<String, GetHandler> reads = new ConcurrentHashMap<>();

    Api(Config config) {
        this(config, new RateLimiter(config.limits().uploadsPerMinutePerIp()), new FailureLimiter());
    }

    Api(Config config, RateLimiter rateLimiter, FailureLimiter failureLimiter) {
        this.config = config;
        List<IP> proxies = new ArrayList<>();
        for (String proxy : config.trustedProxies()) {
            proxies.add(IP.getIP(proxy));
        }
        this.trustedProxies = List.copyOf(proxies);
        this.rateLimiter = rateLimiter;
        this.failureLimiter = failureLimiter;
    }

    static boolean isApiPath(String path) {
        return path.equals(PREFIX) || path.startsWith(PREFIX + "/");
    }

    /** Registers the upload endpoint {@code POST <path>}, e.g. {@code /api/crl}. */
    void registerUpload(String path, UploadHandler handler) {
        if (!isApiPath(path)) throw new IllegalArgumentException("not an API path: " + path);
        uploads.put(path, handler);
    }

    /**
     * Registers a read-only endpoint {@code GET <prefix><name>}, e.g. {@code /api/crl/} for
     * {@code GET /api/crl/tls2}. It's behind the same HTTPS gate as uploads, but isn't rate
     * limited and has no body.
     */
    void registerGet(String prefix, GetHandler handler) {
        if (!isApiPath(prefix) || !prefix.endsWith("/")) throw new IllegalArgumentException("bad API prefix: " + prefix);
        reads.put(prefix, handler);
    }

    /**
     * Handles a request for an {@link #isApiPath API path}.
     *
     * @param peer the address the TCP connection actually comes from (not X-Forwarded-For)
     */
    void handle(HTTPRequest request, InetAddress peer) throws Exception {
        String refusal = httpsRefusal(request, peer);
        if (refusal != null) {
            log.fine(() -> "Refused " + request.method + " " + request.url + " from " + peer.getHostAddress()
                    + ": " + refusal);
            error(request, 403, "Forbidden", refusal, true);
            return;
        }
        String pathProblem = RequestPaths.problem(request.url);
        if (pathProblem != null) {
            error(request, 400, "Bad Request", pathProblem, true);
            return;
        }

        UploadHandler upload = uploads.get(request.url);
        if (upload == null) {
            if (handleGet(request)) return;
            error(request, 404, "Not Found", "no such API endpoint", true);
            return;
        }
        if (!request.method.equals("POST")) {
            request.response.setHeader("Allow", "POST");
            error(request, 405, "Method Not Allowed", "use POST", true);
            return;
        }

        String client = request.getIPAddress();
        // Too many failed uploads: refused without reading the body or doing anything else.
        String failureKey = FailureLimiter.clientKey(client);
        long blockedFor = failureLimiter.blockedForSeconds(failureKey);
        if (blockedFor > 0) {
            log.fine(() -> "Refused upload from " + client + " to " + request.url + ": too many failed uploads");
            request.response.setHeader("Retry-After", Long.toString(blockedFor));
            error(request, 429, "Too Many Requests", "too many failed uploads from " + failureKey
                    + ", try again in " + blockedFor + " s", true);
            return;
        }
        if (!rateLimiter.tryAcquire(client)) {
            long retryAfter = rateLimiter.retryAfterSeconds(client);
            log.info("Rate limited upload from " + client + " to " + request.url);
            request.response.setHeader("Retry-After", Long.toString(retryAfter));
            error(request, 429, "Too Many Requests",
                    "too many uploads from " + client + ", try again in " + retryAfter + " s", true);
            return;
        }

        byte[] body;
        try {
            body = readBody(request, config.limits().maxUploadBytes());
        } catch (TooLargeException e) {
            error(request, 413, "Content Too Large",
                    "upload exceeds the limit of " + config.limits().maxUploadBytes() + " bytes", true);
            recordFailure(failureKey, request);
            return;
        }
        if (upload.handle(request, body) != 200) recordFailure(failureKey, request);
    }

    private void recordFailure(String failureKey, HTTPRequest request) {
        if (failureLimiter.recordFailure(failureKey)) {
            log.warning("Blocking uploads from " + failureKey + " (last from " + request.getIPAddress() + "): "
                    + FailureLimiter.MAX_FAILURES + " failed uploads within "
                    + FailureLimiter.WINDOW.toMinutes() + " minutes");
        }
    }

    /** Dispatches to a {@link #registerGet read-only endpoint}, if one matches. */
    private boolean handleGet(HTTPRequest request) throws Exception {
        String path = request.url;
        String prefix = null;
        for (String candidate : reads.keySet()) {
            if (path.length() > candidate.length() && path.startsWith(candidate)
                    && (prefix == null || candidate.length() > prefix.length())) {
                prefix = candidate;
            }
        }
        if (prefix == null) return false;
        GetHandler handler = reads.get(prefix);
        if (!request.method.equals("GET") && !request.method.equals("HEAD")) {
            request.response.setHeader("Allow", "GET, HEAD");
            error(request, 405, "Method Not Allowed", "use GET", true);
            return true;
        }
        handler.handle(request, path.substring(prefix.length()));
        return true;
    }

    /**
     * Why {@code request} doesn't count as having arrived over HTTPS through a trusted proxy,
     * or null if it does. Looks only at the connection and the headers, never the body.
     */
    String httpsRefusal(HTTPRequest request, InetAddress peer) {
        if (trustedProxies.isEmpty()) {
            return "uploads are disabled on this server (no trusted HTTPS proxy is configured)";
        }
        if (!isTrustedProxy(peer)) {
            return "the API is only available over HTTPS";
        }
        if (!"https".equalsIgnoreCase(forwardedProto(request))) {
            return "the API is only available over HTTPS";
        }
        return null;
    }

    boolean isTrustedProxy(InetAddress peer) {
        String address = peer.getHostAddress();
        int scope = address.indexOf('%');
        if (scope >= 0) address = address.substring(0, scope);
        IP ip;
        try {
            ip = IP.getIP(address);
        } catch (RuntimeException e) {
            return false;
        }
        for (IP proxy : trustedProxies) {
            if (proxy.contains(ip)) return true;
        }
        return false;
    }

    /**
     * The protocol set by the proxy that connected to us: the last value of the last
     * {@code X-Forwarded-Proto} header, since a proxy that appends rather than replaces puts
     * its own value after whatever the client sent.
     */
    static String forwardedProto(HTTPRequest request) {
        List<String> values = request.getHeaders("X-Forwarded-Proto");
        if (values == null || values.isEmpty()) return null;
        String last = values.get(values.size() - 1);
        if (last == null) return null;
        int comma = last.lastIndexOf(',');
        return last.substring(comma + 1).trim();
    }

    /**
     * Reads the request body, refusing it as soon as it's known to exceed {@code max} bytes:
     * from {@code Content-Length} before reading anything, otherwise (chunked) while reading.
     */
    static byte[] readBody(HTTPRequest request, long max) throws IOException, TooLargeException {
        List<String> lengths = request.getHeaders("Content-Length");
        if (lengths != null) {
            for (String value : lengths) {
                try {
                    if (Long.parseLong(value.trim()) > max) throw new TooLargeException();
                } catch (NumberFormatException e) {
                    throw new TooLargeException();
                }
            }
        }
        InputStream in = request.getInputStream();
        if (in == null) return new byte[0];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        int n;
        while ((n = in.read(buffer)) != -1) {
            total += n;
            if (total > max) throw new TooLargeException();
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    static final class TooLargeException extends Exception {
        TooLargeException() {
            super(null, null, false, false);
        }
    }

    /** Sends a JSON response. */
    static void json(HTTPRequest request, int status, String reason, JsonObject json) throws IOException {
        byte[] body = (json + "\n").getBytes(StandardCharsets.UTF_8);
        HTTPResponse response = request.response;
        response.setHeader(status + " " + reason);
        response.setHeader("Cache-Control", "no-store");
        response.setContentType(JSON);
        response.contentLength(body.length);
        if (request.method.equals("HEAD")) {
            response.sendHeaders();
        } else {
            response.write(body);
        }
    }

    /**
     * Sends a JSON error. With {@code closeConnection}, the connection is closed afterwards so
     * that a body we didn't read can't be mistaken for the next request.
     */
    static void error(HTTPRequest request, int status, String reason, String message, boolean closeConnection)
            throws IOException {
        JsonObject json = new JsonObject();
        json.addProperty("error", message);
        byte[] body = (json + "\n").getBytes(StandardCharsets.UTF_8);
        HTTPResponse response = request.response;
        response.setHeader(status + " " + reason);
        response.setHeader("Cache-Control", "no-store");
        response.setContentType(JSON);
        if (closeConnection) response.keepAlive(false);
        response.contentLength(body.length);
        if (request.method.equals("HEAD")) {
            response.sendHeaders();
        } else {
            response.write(body);
        }
    }
}
