package com.smbc.apac.b2b.gateway.security;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class PolicyEvaluator {

    public enum Status { OK, EVAL_ERROR, AUTH_ERROR }

    public static final class Result {
        public final Status        status;
        public final List<String>  scopes;
        public final String        errorDetail;
        public final boolean       stale;

        private Result(Status s, List<String> sc, String err, boolean stale) {
            this.status      = s;
            this.scopes      = sc;
            this.errorDetail = err;
            this.stale       = stale;
        }
        public static Result ok(List<String> scopes)                  { return new Result(Status.OK, scopes, null, false); }
        public static Result okStale(List<String> scopes, String err) { return new Result(Status.OK, scopes, err, true); }
        public static Result evalError(String err)                    { return new Result(Status.EVAL_ERROR, List.of(), err, false); }
        public static Result authError(String err)                    { return new Result(Status.AUTH_ERROR, List.of(), err, false); }
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(PolicyEvaluator.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private static final int      MAX_RETRIES       = 3;
    private static final long     RETRY_BACKOFF_MS  = 200L;
    private static final Duration HTTP_TIMEOUT      = Duration.ofSeconds(15);

    private final String aicBaseUrl;
    private final String policySetName;
    private final String agentId;
    private final String agentPassword;
    private final String agentJourneyRealm;
    private final String agentLoginJourney;
    private final String policyEvalRealm;
    private final String ssoCookieName;
    private final Duration ssoCacheTtl;
    private final Duration policyCacheTtl;
    private final Duration resourceCatalogTtl;

    private final HttpClient http;

    private volatile String  cachedSsoToken;
    private volatile Instant cachedSsoExpiry = Instant.EPOCH;
    private final Object ssoLock = new Object();

    private volatile List<String> cachedCatalog       = List.of();
    private volatile Instant      cachedCatalogExpiry = Instant.EPOCH;
    private final Object catalogLock = new Object();

    private final ConcurrentHashMap<String, CachedScopes> policyCache = new ConcurrentHashMap<>();

    public PolicyEvaluator(String aicBaseUrl,
                            String policySetName,
                            String agentId,
                            String agentPassword,
                            String agentJourneyRealm,
                            String agentLoginJourney,
                            String policyEvalRealm,
                            String ssoCookieName,
                            Duration ssoCacheTtl,
                            Duration policyCacheTtl) {
        this.aicBaseUrl         = stripTrailingSlash(Objects.requireNonNull(aicBaseUrl));
        this.policySetName      = Objects.requireNonNull(policySetName);
        this.agentId            = Objects.requireNonNull(agentId);
        this.agentPassword      = Objects.requireNonNull(agentPassword);
        this.agentJourneyRealm  = Objects.requireNonNull(agentJourneyRealm);
        this.agentLoginJourney  = Objects.requireNonNull(agentLoginJourney);
        this.policyEvalRealm    = Objects.requireNonNull(policyEvalRealm);
        this.ssoCookieName      = Objects.requireNonNull(ssoCookieName);
        this.ssoCacheTtl        = Objects.requireNonNull(ssoCacheTtl);
        this.policyCacheTtl     = Objects.requireNonNull(policyCacheTtl);
        this.resourceCatalogTtl = Duration.ofHours(1);

        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .version(HttpClient.Version.HTTP_1_1)
                .build();

        LOGGER.info("PolicyEvaluator init: aic={} policySet={} agent={} journeyRealm={} policyRealm={} cookie={} ssoTtl={}s polTtl={}s catTtl={}s",
                aicBaseUrl, policySetName, agentId, agentJourneyRealm, policyEvalRealm,
                ssoCookieName, ssoCacheTtl.toSeconds(), policyCacheTtl.toSeconds(), resourceCatalogTtl.toSeconds());
    }

    public CompletableFuture<Result> getApiScopesAsync(String clientSub) {
        Objects.requireNonNull(clientSub);

        CachedScopes cached = policyCache.get(clientSub);
        if (cached != null && cached.isValid()) {
            return CompletableFuture.completedFuture(Result.ok(cached.scopes));
        }

        return evaluateAsync(clientSub).thenApply(result -> {
            if (result.status == Status.OK) {
                policyCache.put(clientSub, new CachedScopes(result.scopes, Instant.now().plus(policyCacheTtl)));
                LOGGER.info("evaluated sub={} -> {} scopes", clientSub, result.scopes.size());
                return result;
            }
            if (cached != null && !cached.expiredBy(policyCacheTtl)) {
                LOGGER.warn("eval failed sub={}, using stale ({}). detail={}",
                        clientSub, cached.scopes.size(), result.errorDetail);
                return Result.okStale(cached.scopes, result.errorDetail);
            }
            LOGGER.error("eval failed sub={} no usable cache, returning {}", clientSub, result.status);
            return result;
        });
    }

    public Result getApiScopes(String clientSub) {
        try {
            return getApiScopesAsync(clientSub).get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            LOGGER.error("sync getApiScopes failed sub={}", clientSub, e);
            return Result.evalError(e.getMessage());
        }
    }

    private CompletableFuture<Result> evaluateAsync(String clientSub) {
        return ensureSsoTokenAsync()
                .thenCompose(sso -> fetchResourceCatalogAsync(sso)
                        .thenCompose(resources -> {
                            if (resources.isEmpty()) {
                                LOGGER.warn("policy set {} has no resources", policySetName);
                                return CompletableFuture.completedFuture(Result.ok(List.of()));
                            }
                            return doEvalAsync(sso, resources, clientSub, 0);
                        }))
                .exceptionally(ex -> {
                    Throwable cause = unwrap(ex);
                    if (cause instanceof PolicyAuthException) return Result.authError(cause.getMessage());
                    return Result.evalError(cause.getMessage());
                });
    }

    private CompletableFuture<Result> doEvalAsync(String sso, List<String> resources, String clientSub, int attempt) {
        String url = aicBaseUrl + "/am/json/realms/root/realms/" + policyEvalRealm + "/policies?_action=evaluate";

        String jsonBody;
        try {
            jsonBody = JSON.writeValueAsString(Map.of(
                    "resources",   resources,
                    "application", policySetName,
                    "subject",     Map.of("claims", Map.of("sub", clientSub))));
        } catch (Exception e) {
            return CompletableFuture.failedFuture(e);
        }

        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .header(ssoCookieName, sso)
                .header("Accept-API-Version", "resource=1.0, protocol=1.0")
                .header("Content-Type", "application/json")
                .timeout(HTTP_TIMEOUT)
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();

        return http.sendAsync(req, HttpResponse.BodyHandlers.ofString()).thenCompose(res -> {
            String txId = extractAicTxId(res);
            int code = res.statusCode();

            if (code == 401) {
                LOGGER.warn("eval 401 txId={} body={}", txId, truncate(res.body(), 300));
                invalidateSso();
                return CompletableFuture.failedFuture(new PolicyAuthException("eval 401 txId=" + txId));
            }
            if (code >= 500 && attempt < MAX_RETRIES) {
                LOGGER.warn("eval {} attempt={}/{} txId={}", code, attempt + 1, MAX_RETRIES, txId);
                return retryAfter(RETRY_BACKOFF_MS << attempt)
                        .thenCompose(v -> doEvalAsync(sso, resources, clientSub, attempt + 1));
            }
            if (code != 200) {
                return CompletableFuture.failedFuture(
                        new IOException("eval failed status=" + code + " txId=" + txId + " body=" + truncate(res.body(), 400)));
            }

            LOGGER.info("eval ok txId={} sub={} asked={}", txId, clientSub, resources.size());

            try {
                List<?> entries = JSON.readValue(res.body(), List.class);
                Set<String> permitted = new LinkedHashSet<>();
                for (Object entry : entries) {
                    if (!(entry instanceof Map)) continue;
                    Map<?, ?> m = (Map<?, ?>) entry;
                    Object resource = m.get("resource");
                    Object actions  = m.get("actions");
                    if (!(resource instanceof String)) continue;
                    if (!(actions instanceof Map))    continue;
                    if (hasTruthyAction((Map<?, ?>) actions)) {
                        permitted.add((String) resource);
                    }
                }
                return CompletableFuture.completedFuture(Result.ok(List.copyOf(permitted)));
            } catch (Exception e) {
                return CompletableFuture.failedFuture(e);
            }
        });
    }

    private CompletableFuture<String> ensureSsoTokenAsync() {
        String token = this.cachedSsoToken;
        Instant expiry = this.cachedSsoExpiry;
        if (token != null && Instant.now().isBefore(expiry)) {
            return CompletableFuture.completedFuture(token);
        }
        return authenticateAgentAsync(0).thenApply(fresh -> {
            synchronized (ssoLock) {
                this.cachedSsoToken  = fresh;
                this.cachedSsoExpiry = Instant.now().plus(ssoCacheTtl);
            }
            LOGGER.info("sso refreshed ttl={}s", ssoCacheTtl.toSeconds());
            return fresh;
        });
    }

    private CompletableFuture<String> authenticateAgentAsync(int attempt) {
        String url = aicBaseUrl + "/am/json/realms/root/realms/" + agentJourneyRealm
                + "/authenticate?authIndexType=service&authIndexValue=" + urlEncode(agentLoginJourney);

        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .header("X-OpenAM-Username", agentId)
                .header("X-OpenAM-Password", agentPassword)
                .header("Accept-API-Version", "resource=2.0, protocol=1.0")
                .header("Content-Type", "application/json")
                .timeout(HTTP_TIMEOUT)
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();

        return http.sendAsync(req, HttpResponse.BodyHandlers.ofString()).thenCompose(res -> {
            String txId = extractAicTxId(res);
            int code = res.statusCode();
            if (code >= 500 && attempt < MAX_RETRIES) {
                LOGGER.warn("agentLogin {} attempt={}/{} txId={}", code, attempt + 1, MAX_RETRIES, txId);
                return retryAfter(RETRY_BACKOFF_MS << attempt)
                        .thenCompose(v -> authenticateAgentAsync(attempt + 1));
            }
            if (code != 200) {
                LOGGER.error("agentLogin failed status={} txId={} body={}", code, txId, truncate(res.body(), 300));
                return CompletableFuture.failedFuture(
                        new PolicyAuthException("agentLogin failed status=" + code + " txId=" + txId));
            }
            LOGGER.info("agentLogin ok txId={}", txId);
            try {
                Map<?, ?> body = JSON.readValue(res.body(), Map.class);
                Object tokenId = body.get("tokenId");
                if (!(tokenId instanceof String) || ((String) tokenId).isEmpty()) {
                    return CompletableFuture.failedFuture(new IOException("agentLogin missing tokenId"));
                }
                return CompletableFuture.completedFuture((String) tokenId);
            } catch (Exception e) {
                return CompletableFuture.failedFuture(e);
            }
        });
    }

    private CompletableFuture<List<String>> fetchResourceCatalogAsync(String sso) {
        List<String> cached = this.cachedCatalog;
        if (!cached.isEmpty() && Instant.now().isBefore(this.cachedCatalogExpiry)) {
            return CompletableFuture.completedFuture(cached);
        }
        return listResourcesAsync(sso, 0).thenApply(resources -> {
            synchronized (catalogLock) {
                this.cachedCatalog       = resources;
                this.cachedCatalogExpiry = Instant.now().plus(resourceCatalogTtl);
            }
            LOGGER.info("catalog refreshed count={} ttl={}s", resources.size(), resourceCatalogTtl.toSeconds());
            return resources;
        });
    }

    private CompletableFuture<List<String>> listResourcesAsync(String sso, int attempt) {
        String url = aicBaseUrl + "/am/json/realms/root/realms/" + policyEvalRealm
                + "/policies?_queryFilter=" + urlEncode("applicationName eq \"" + policySetName + "\"");

        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .header(ssoCookieName, sso)
                .header("Accept-API-Version", "resource=1.0, protocol=1.0")
                .timeout(HTTP_TIMEOUT)
                .GET()
                .build();

        return http.sendAsync(req, HttpResponse.BodyHandlers.ofString()).thenCompose(res -> {
            String txId = extractAicTxId(res);
            int code = res.statusCode();

            if (code == 401) {
                LOGGER.warn("list 401 txId={} body={}", txId, truncate(res.body(), 300));
                invalidateSso();
                return CompletableFuture.failedFuture(new PolicyAuthException("list 401 txId=" + txId));
            }
            if (code >= 500 && attempt < MAX_RETRIES) {
                LOGGER.warn("list {} attempt={}/{} txId={}", code, attempt + 1, MAX_RETRIES, txId);
                return retryAfter(RETRY_BACKOFF_MS << attempt)
                        .thenCompose(v -> listResourcesAsync(sso, attempt + 1));
            }
            if (code != 200) {
                return CompletableFuture.failedFuture(
                        new IOException("list failed status=" + code + " txId=" + txId + " body=" + truncate(res.body(), 400)));
            }
            try {
                Map<?, ?> listBody = JSON.readValue(res.body(), Map.class);
                Object resultObj = listBody.get("result");
                if (!(resultObj instanceof List)) return CompletableFuture.completedFuture(List.<String>of());

                Set<String> resources = new LinkedHashSet<>();
                for (Object policy : (List<?>) resultObj) {
                    if (!(policy instanceof Map)) continue;
                    Object resObj = ((Map<?, ?>) policy).get("resources");
                    if (!(resObj instanceof List)) continue;
                    for (Object r : (List<?>) resObj) {
                        if (r instanceof String && !((String) r).isEmpty()) {
                            resources.add((String) r);
                        }
                    }
                }
                return CompletableFuture.completedFuture(List.copyOf(resources));
            } catch (Exception e) {
                return CompletableFuture.failedFuture(e);
            }
        });
    }

    private void invalidateSso() {
        synchronized (ssoLock) {
            this.cachedSsoToken  = null;
            this.cachedSsoExpiry = Instant.EPOCH;
        }
    }

    public void invalidateCaches() {
        invalidateSso();
        policyCache.clear();
        synchronized (catalogLock) {
            this.cachedCatalog       = List.of();
            this.cachedCatalogExpiry = Instant.EPOCH;
        }
    }

    private static CompletableFuture<Void> retryAfter(long delayMs) {
        CompletableFuture<Void> f = new CompletableFuture<>();
        CompletableFuture.delayedExecutor(delayMs, TimeUnit.MILLISECONDS).execute(() -> f.complete(null));
        return f;
    }

    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        while ((cur instanceof java.util.concurrent.CompletionException
                || cur instanceof java.util.concurrent.ExecutionException)
                && cur.getCause() != null) {
            cur = cur.getCause();
        }
        return cur;
    }

    private static boolean hasTruthyAction(Map<?, ?> actions) {
        for (Object v : actions.values()) {
            if (Boolean.TRUE.equals(v)) return true;
        }
        return false;
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static String urlEncode(String s) {
        return java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private static String extractAicTxId(HttpResponse<String> res) {
        for (String name : new String[] {
                "x-forgerock-transactionid",
                "X-ForgeRock-TransactionId",
                "x-request-id"
        }) {
            java.util.Optional<String> v = res.headers().firstValue(name);
            if (v.isPresent() && !v.get().isEmpty()) return v.get();
        }
        return "<none>";
    }

    private static final class PolicyAuthException extends IOException {
        PolicyAuthException(String m) { super(m); }
    }

    private static final class CachedScopes {
        final List<String> scopes;
        final Instant      expiresAt;
        CachedScopes(List<String> scopes, Instant expiresAt) {
            this.scopes    = List.copyOf(scopes);
            this.expiresAt = expiresAt;
        }
        boolean isValid() { return Instant.now().isBefore(expiresAt); }
        boolean expiredBy(Duration grace) { return Instant.now().isAfter(expiresAt.plus(grace)); }
    }
}