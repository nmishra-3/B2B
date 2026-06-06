package com.smbc.apac.b2b.gateway.it.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;


public final class GatewayHttpClient {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient   HTTP   = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .build();

    // ===== GET =====

    public static GatewayResponse get(final String url, final String bearerToken) throws Exception {
        return get(url, bearerToken, Map.of());
    }

    public static GatewayResponse get(final String url,
                                       final String bearerToken,
                                       final Map<String, String> extraHeaders) throws Exception {
        final HttpRequest.Builder b = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .timeout(Duration.ofSeconds(30))
            .GET();
        if (bearerToken != null) {
            b.header("Authorization", "Bearer " + bearerToken);
        }
        for (final Map.Entry<String, String> e : extraHeaders.entrySet()) {
            b.header(e.getKey(), e.getValue());
        }
        final HttpResponse<String> resp = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return new GatewayResponse(resp);
    }

    // ===== POST form =====

    /** POST application/x-www-form-urlencoded. Equivalent to postForm() in tests.js. */
    public static GatewayResponse postForm(final String url, final Map<String, String> formFields) throws Exception {
        return postForm(url, formFields, Map.of());
    }

    public static GatewayResponse postForm(final String url,
                                            final Map<String, String> formFields,
                                            final Map<String, String> extraHeaders) throws Exception {
        final String body = encodeForm(formFields);
        final HttpRequest.Builder b = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body));
        for (final Map.Entry<String, String> e : extraHeaders.entrySet()) {
            b.header(e.getKey(), e.getValue());
        }
        final HttpResponse<String> resp = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return new GatewayResponse(resp);
    }

    private static String encodeForm(final Map<String, String> fields) {
        final StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (final Map.Entry<String, String> e : fields.entrySet()) {
            if (!first) sb.append("&");
            sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8));
            sb.append("=");
            sb.append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
            first = false;
        }
        return sb.toString();
    }

    /** Convenience: ordered map builder for form fields. */
    public static Map<String, String> form() {
        return new LinkedHashMap<>();
    }

    // ===== Response wrapper =====

    public static final class GatewayResponse {
        private final int                       statusCode;
        private final Map<String, List<String>> headers;
        private final String                    body;
        private final JsonNode                  jsonBody;

        GatewayResponse(final HttpResponse<String> resp) {
            this.statusCode = resp.statusCode();
            this.headers    = resp.headers().map();
            this.body       = resp.body();
            this.jsonBody   = parseJsonSafely(this.body);
        }

        public int                       statusCode()    { return statusCode; }
        public String                    body()          { return body; }
        public JsonNode                  jsonBody()      { return jsonBody; }
        public boolean                   hasJsonBody()   { return jsonBody != null && jsonBody.isObject(); }
        public Map<String, List<String>> allHeaders()    { return headers; }

        public String header(final String name) {
            for (final Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty()) {
                    return e.getValue().get(0);
                }
            }
            return null;
        }

        private static JsonNode parseJsonSafely(final String s) {
            if (s == null || s.isBlank()) return null;
            try { return MAPPER.readTree(s); }
            catch (final Exception e) { return null; }
        }
    }

    private GatewayHttpClient() {
        // utility class
    }
}
