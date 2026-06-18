package com.smbc.apac.b2b.gateway.handler;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

import org.forgerock.http.Handler;
import org.forgerock.http.protocol.Request;
import org.forgerock.http.protocol.Response;
import org.forgerock.http.protocol.Status;
import org.forgerock.services.context.Context;
import org.forgerock.util.promise.NeverThrowsException;
import org.forgerock.util.promise.Promise;
import org.forgerock.util.promise.Promises;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * JwksProxyHandler v3.0 — proxies AIC's JWKS through a gateway-owned URL.
 *
 * Why this exists:
 *   AIC publishes JWKS on a URL that exposes vendor info (forgerock.io / realms path).
 *   We don't want consumers (APIM, partners) to see that URL. The gateway fronts the
 *   JWKS endpoint under SMBC's domain, fetches from AIC internally, caches it.
 *
 *   In production, AIC's JWKS is intentionally only reachable from the gateway's
 *   network namespace — consumers MUST come through the gateway.
 *
 * Caching:
 *   The handler keeps the last successful AIC JWKS response in memory until the
 *   configured TTL expires. On expiry, the next request triggers a re-fetch.
 *   If the re-fetch fails, the last-good cache is still returned (graceful
 *   degradation) and a WARN is logged. If there is no cache yet AND AIC is
 *   unavailable, returns 503.
 *
 * Behaviour:
 *   - Returns AIC's JWKS body unchanged (no transformation)
 *   - Sets Content-Type: application/json
 *   - Sets Cache-Control: public, max-age=<remaining-ttl>
 *   - Logs every cache hit/miss/refresh
 *
 * Thread safety:
 *   AtomicReference holds the cache entry. Concurrent requests during refresh
 *   may trigger multiple AIC calls; this is acceptable for JWKS (small, infrequent).
 */
public final class JwksProxyHandler implements Handler {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwksProxyHandler.class);

    private final String aicJwksUrl;
    private final int cacheTtlSeconds;
    private final HttpClient httpClient;

    private final AtomicReference<CacheEntry> cache = new AtomicReference<>();

    public JwksProxyHandler(String aicJwksUrl, int cacheTtlSeconds) {
        this.aicJwksUrl      = Objects.requireNonNull(aicJwksUrl, "aicJwksUrl");
        this.cacheTtlSeconds = cacheTtlSeconds > 0 ? cacheTtlSeconds : 300;

        // URI validation up-front so a bad config fails at heaplet creation, not on first request.
        URI parsed = URI.create(aicJwksUrl);
        if (!"https".equals(parsed.getScheme())) {
            throw new IllegalArgumentException("AIC JWKS URL must use https: " + aicJwksUrl);
        }
        if (parsed.getHost() == null || parsed.getHost().isEmpty()) {
            throw new IllegalArgumentException("AIC JWKS URL missing host: " + aicJwksUrl);
        }

        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();

        LOGGER.info("JwksProxyHandler v3.0 initialised: aicJwksUrl={} cacheTtlSeconds={}",
                aicJwksUrl, this.cacheTtlSeconds);
    }

    @Override
    public Promise<Response, NeverThrowsException> handle(Context context, Request request) {
        LOGGER.info("JWKS request received - method={} path={}",
                request.getMethod(), request.getUri().getPath());

        // Only GET allowed for a JWKS endpoint
        if (!"GET".equalsIgnoreCase(request.getMethod())) {
            LOGGER.warn("JWKS request rejected - non-GET method={}", request.getMethod());
            return Promises.newResultPromise(simpleError(Status.METHOD_NOT_ALLOWED,
                    "{\"error\":\"method_not_allowed\"}"));
        }

        CacheEntry entry = cache.get();
        Instant now = Instant.now();

        if (entry != null && now.isBefore(entry.expiresAt)) {
            long ageSeconds = Duration.between(entry.fetchedAt, now).getSeconds();
            long remaining  = Duration.between(now, entry.expiresAt).getSeconds();
            LOGGER.info("JWKS cache hit - ageSeconds={} remainingTtl={}", ageSeconds, remaining);
            return Promises.newResultPromise(jwksResponse(entry.body, remaining));
        }

        // Cache miss or expired - fetch from AIC
        LOGGER.info("JWKS cache miss - fetching from AIC: {}", aicJwksUrl);
        try {
            HttpRequest aicReq = HttpRequest.newBuilder()
                    .uri(URI.create(aicJwksUrl))
                    .timeout(Duration.ofSeconds(10))
                    .header("Accept", "application/json")
                    .GET()
                    .build();

            HttpResponse<String> aicResp = httpClient.send(aicReq, HttpResponse.BodyHandlers.ofString());
            int code = aicResp.statusCode();

            if (code != 200) {
                LOGGER.error("AIC JWKS fetch returned non-200: status={} body={}",
                        code, truncate(aicResp.body()));
                return Promises.newResultPromise(serveFromCacheOr503(entry, "AIC returned " + code));
            }

            String body = aicResp.body();
            if (body == null || body.isEmpty()) {
                LOGGER.error("AIC JWKS fetch returned empty body");
                return Promises.newResultPromise(serveFromCacheOr503(entry, "AIC returned empty body"));
            }

            CacheEntry fresh = new CacheEntry(body, now, now.plusSeconds(cacheTtlSeconds));
            cache.set(fresh);

            LOGGER.info("JWKS fetched from AIC and cached - bodyBytes={} ttlSeconds={}",
                    body.length(), cacheTtlSeconds);
            return Promises.newResultPromise(jwksResponse(body, cacheTtlSeconds));

        } catch (IOException | InterruptedException e) {
            LOGGER.error("AIC JWKS fetch failed: {}", e.getMessage(), e);
            return Promises.newResultPromise(serveFromCacheOr503(entry, e.getClass().getSimpleName()));
        } catch (Throwable t) {
            LOGGER.error("UNCAUGHT exception in JwksProxyHandler", t);
            return Promises.newResultPromise(simpleError(Status.INTERNAL_SERVER_ERROR,
                    "{\"error\":\"server_error\"}"));
        }
    }

    private Response serveFromCacheOr503(CacheEntry stale, String reason) {
        if (stale != null) {
            long ageSeconds = Duration.between(stale.fetchedAt, Instant.now()).getSeconds();
            LOGGER.warn("Serving STALE JWKS from cache (AIC unreachable: {}) - ageSeconds={}",
                    reason, ageSeconds);
            // Stale cache served with short TTL so consumers retry sooner
            return jwksResponse(stale.body, 60);
        }
        LOGGER.error("No JWKS cache available and AIC unreachable ({}). Returning 503.", reason);
        return simpleError(Status.SERVICE_UNAVAILABLE,
                "{\"error\":\"upstream_unavailable\",\"error_description\":\"JWKS source temporarily unreachable\"}");
    }

    private Response jwksResponse(String body, long maxAgeSeconds) {
        Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type",  "application/json");
        r.getHeaders().add("Cache-Control", "public, max-age=" + maxAgeSeconds);
        r.getEntity().setString(body);
        return r;
    }

    private Response simpleError(Status status, String body) {
        Response r = new Response(status);
        r.getHeaders().add("Content-Type", "application/json");
        r.getEntity().setString(body);
        return r;
    }

    private static String truncate(String s) {
        if (s == null) return "<null>";
        return s.length() > 256 ? s.substring(0, 256) + "..." : s;
    }

    private static final class CacheEntry {
        final String  body;
        final Instant fetchedAt;
        final Instant expiresAt;

        CacheEntry(String body, Instant fetchedAt, Instant expiresAt) {
            this.body      = body;
            this.fetchedAt = fetchedAt;
            this.expiresAt = expiresAt;
        }
    }
}