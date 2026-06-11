package com.smbc.apac.b2b.gateway.filter;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import com.smbc.apac.b2b.gateway.error.ErrorMasker;
import com.smbc.apac.b2b.gateway.error.ErrorMasker.MaskedError;
import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;
import com.smbc.apac.b2b.gateway.security.PolicyEvaluator;
import com.smbc.apac.b2b.gateway.util.FormParser;

import org.forgerock.http.Filter;
import org.forgerock.http.Handler;
import org.forgerock.http.MutableUri;
import org.forgerock.http.protocol.Request;
import org.forgerock.http.protocol.Response;
import org.forgerock.http.protocol.Status;
import org.forgerock.services.context.Context;
import org.forgerock.util.promise.NeverThrowsException;
import org.forgerock.util.promise.Promise;
import org.forgerock.util.promise.Promises;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class IntrospectionFilter implements Filter {

    private static final Logger LOGGER = LoggerFactory.getLogger(IntrospectionFilter.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final long CLOCK_SKEW_MS = 30_000L;
    private static final Base64.Decoder B64URL = Base64.getUrlDecoder();

    private static final Set<String> ALLOWED_RESPONSE_CLAIMS = Set.of(
            "active", "scope", "client_id", "username", "token_type",
            "exp", "iat", "nbf", "sub", "aud", "iss", "jti", "api_scopes");

    private final Set<String> allowedAudiences;

    private final String aicScheme;
    private final String aicHost;
    private final int    aicPort;
    private final String aicPath;
    private final String aicHostHeader;

    private final GatewayKeyProvider gatewayKeyProvider;
    private final String             gatewayIssuer;
    private final PolicyEvaluator    policyEvaluator;

    public IntrospectionFilter(final Set<String> allowedAudiences,
                                final String aicIntrospectUrl,
                                final GatewayKeyProvider gatewayKeyProvider,
                                final String gatewayIssuer,
                                final PolicyEvaluator policyEvaluator) {
        this.allowedAudiences   = Set.copyOf(Objects.requireNonNull(allowedAudiences));
        this.gatewayKeyProvider = Objects.requireNonNull(gatewayKeyProvider);
        this.gatewayIssuer      = Objects.requireNonNull(gatewayIssuer);
        this.policyEvaluator    = Objects.requireNonNull(policyEvaluator);

        final URI parsed = URI.create(Objects.requireNonNull(aicIntrospectUrl));
        this.aicScheme = parsed.getScheme();
        this.aicHost   = parsed.getHost();
        this.aicPath   = parsed.getRawPath();

        if (!"https".equals(this.aicScheme)) {
            throw new IllegalArgumentException("AIC introspect URL must use https: " + aicIntrospectUrl);
        }
        if (this.aicHost == null || this.aicHost.isEmpty()) {
            throw new IllegalArgumentException("AIC introspect URL missing host: " + aicIntrospectUrl);
        }

        this.aicPort       = 443;
        this.aicHostHeader = this.aicHost;

        LOGGER.info("IntrospectionFilter init: aic scheme={} host={} port={} path={} issuer={} skewMs={} allowedAudiences={}",
                aicScheme, aicHost, aicPort, aicPath, gatewayIssuer, CLOCK_SKEW_MS, allowedAudiences);
    }

    @Override
    public Promise<Response, NeverThrowsException> filter(final Context context,
                                                           final Request request,
                                                           final Handler next) {
        LOGGER.info("Introspect request entry - method={} path={}",
                request.getMethod(), request.getUri().getPath());
        try {
            final String body;
            try {
                body = request.getEntity().getString();
            } catch (final Exception e) {
                LOGGER.error("Cannot read introspect request body", e);
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST));
            }

            final Map<String, String> form = FormParser.parse(body);
            final String clientAssertion = form.get("client_assertion");
            final String token           = form.get("token");

            if (clientAssertion == null || clientAssertion.isEmpty()) {
                LOGGER.warn("Rejected introspect request - missing client_assertion parameter");
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                        "Missing client_assertion parameter"));
            }
            if (token == null || token.isEmpty()) {
                LOGGER.warn("Rejected introspect request - missing token parameter");
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                        "Missing token parameter"));
            }

            if (!isAudienceAllowed(clientAssertion)) {
                LOGGER.warn("Rejected introspect request - client_assertion has unknown or missing audience; allowed={}",
                        allowedAudiences);
                return Promises.newResultPromise(error(MaskedError.INVALID_CLIENT));
            }

            if (isJwtToken(token)) {
                LOGGER.info("Introspect path: local JWT validation");
                return introspectJwtLocallyAsync(token);
            }
            LOGGER.info("Introspect path: forward opaque token to AIC");
            return forwardOpaqueToAic(context, request, next);

        } catch (final Throwable t) {
            LOGGER.error("UNCAUGHT exception in IntrospectionFilter", t);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }
    }

    private static boolean isJwtToken(final String token) {
        if (token == null) return false;
        int first  = token.indexOf('.');
        if (first <= 0) return false;
        int second = token.indexOf('.', first + 1);
        if (second <= first + 1) return false;
        int third  = token.indexOf('.', second + 1);
        if (third != -1) return false;

        try {
            byte[] headerBytes = B64URL.decode(token.substring(0, first));
            String headerJson = new String(headerBytes, StandardCharsets.UTF_8);
            Map<?, ?> hdr = JSON.readValue(headerJson, Map.class);
            return hdr.containsKey("alg");
        } catch (final Exception e) {
            return false;
        }
    }

    private Promise<Response, NeverThrowsException> introspectJwtLocallyAsync(final String token) {
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (final ParseException e) {
            LOGGER.warn("JWT introspect inactive - cannot parse token as JWT: {}", e.getMessage());
            return Promises.newResultPromise(inactiveResponse());
        }

        final JWSHeader header = jwt.getHeader();
        if (!JWSAlgorithm.RS256.equals(header.getAlgorithm())) {
            LOGGER.warn("JWT introspect inactive - unexpected alg in header: alg={} expected=RS256",
                    header.getAlgorithm());
            return Promises.newResultPromise(inactiveResponse());
        }
        if (!gatewayKeyProvider.getKid().equals(header.getKeyID())) {
            LOGGER.warn("JWT introspect inactive - unknown kid: presented={} expected={}",
                    header.getKeyID(), gatewayKeyProvider.getKid());
            return Promises.newResultPromise(inactiveResponse());
        }

        try {
            final PublicKey pub = gatewayKeyProvider.loadPublicKey();
            if (!(pub instanceof RSAPublicKey)) {
                LOGGER.error("JWT introspect inactive - gateway public key is not RSA (type={})",
                        pub == null ? "null" : pub.getClass().getSimpleName());
                return Promises.newResultPromise(inactiveResponse());
            }
            if (!jwt.verify(new RSASSAVerifier((RSAPublicKey) pub))) {
                LOGGER.warn("JWT introspect inactive - signature verification failed (kid={})",
                        header.getKeyID());
                return Promises.newResultPromise(inactiveResponse());
            }
        } catch (final JOSEException e) {
            LOGGER.warn("JWT introspect inactive - signature verification threw exception", e);
            return Promises.newResultPromise(inactiveResponse());
        }

        final JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (final ParseException e) {
            LOGGER.warn("JWT introspect inactive - cannot parse claims: {}", e.getMessage());
            return Promises.newResultPromise(inactiveResponse());
        }

        final long now = Instant.now().toEpochMilli();
        if (claims.getExpirationTime() == null
                || claims.getExpirationTime().getTime() + CLOCK_SKEW_MS <= now) {
            LOGGER.info("JWT introspect inactive - token expired (exp={}, now={}, skewMs={})",
                    claims.getExpirationTime(), now, CLOCK_SKEW_MS);
            return Promises.newResultPromise(inactiveResponse());
        }
        if (claims.getNotBeforeTime() != null
                && claims.getNotBeforeTime().getTime() - CLOCK_SKEW_MS > now) {
            LOGGER.info("JWT introspect inactive - token not yet valid (nbf={}, now={}, skewMs={})",
                    claims.getNotBeforeTime(), now, CLOCK_SKEW_MS);
            return Promises.newResultPromise(inactiveResponse());
        }

        if (gatewayIssuer != null && !gatewayIssuer.equals(claims.getIssuer())) {
            LOGGER.warn("JWT introspect inactive - issuer mismatch: presented={} expected={}",
                    claims.getIssuer(), gatewayIssuer);
            return Promises.newResultPromise(inactiveResponse());
        }

        final String sub = claims.getSubject();
        if (sub == null || sub.isEmpty()) {
            LOGGER.warn("JWT introspect inactive - JWT has no sub claim");
            return Promises.newResultPromise(inactiveResponse());
        }

        LOGGER.info("JWT introspect - signature OK, calling PolicyEvaluator for sub={}", sub);
        return responseFromFuture(
                policyEvaluator.getApiScopesAsync(sub)
                        .thenApply(result -> buildIntrospectionResponse(claims, result)));
    }

    private static Response buildIntrospectionResponse(final JWTClaimsSet claims,
                                                        final PolicyEvaluator.Result result) {
        if (result.status == PolicyEvaluator.Status.EVAL_ERROR
                || result.status == PolicyEvaluator.Status.AUTH_ERROR) {
            LOGGER.warn("JWT introspect inactive - policy {} for sub={}, detail={}",
                    result.status, claims.getSubject(), result.errorDetail);
            return inactiveResponse();
        }

        final Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);

        copyIfPresent(claims, body, "sub");
        copyIfPresent(claims, body, "client_id");
        copyIfPresent(claims, body, "username");
        copyIfPresent(claims, body, "scope");
        copyIfPresent(claims, body, "exp");
        copyIfPresent(claims, body, "iat");
        copyIfPresent(claims, body, "nbf");
        copyIfPresent(claims, body, "iss");
        copyIfPresent(claims, body, "aud");
        copyIfPresent(claims, body, "jti");
        copyIfPresent(claims, body, "token_type");

        body.put("api_scopes", result.scopes);
        if (result.stale) {
            body.put("api_scopes_stale", true);
            LOGGER.warn("JWT introspect - returning stale scopes for sub={}", claims.getSubject());
        }
        LOGGER.info("JWT introspect active - sub={} scopes={}", claims.getSubject(), result.scopes);

        final Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type", "application/json");
        r.getHeaders().add("Cache-Control", "no-store");
        r.getHeaders().add("Pragma", "no-cache");
        try {
            r.getEntity().setString(JSON.writeValueAsString(body));
        } catch (final Exception e) {
            LOGGER.error("JWT introspect - failed to serialize response for sub={}", claims.getSubject(), e);
            return inactiveResponse();
        }
        return r;
    }

    private static void copyIfPresent(final JWTClaimsSet src,
                                       final Map<String, Object> dest,
                                       final String name) {
        final Object v = src.getClaim(name);
        if (v != null) {
            if (v instanceof Date) {
                dest.put(name, ((Date) v).toInstant().getEpochSecond());
            } else {
                dest.put(name, v);
            }
        }
    }

    private Promise<Response, NeverThrowsException> forwardOpaqueToAic(final Context context,
                                                                        final Request request,
                                                                        final Handler next) {
        final MutableUri uri = request.getUri();
        try {
            uri.setScheme(aicScheme);
            uri.setHost(aicHost);
            uri.setPort(aicPort);
            uri.setRawPath(aicPath);
            uri.setRawQuery(null);
        } catch (final java.net.URISyntaxException e) {
            LOGGER.error("Opaque introspect - URI rewrite failed", e);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }

        request.getHeaders().remove("Host");
        request.getHeaders().add("Host", aicHostHeader);

        LOGGER.info("Opaque introspect - forwarding to AIC URI={} Host={}", uri.toString(), aicHostHeader);

        return next.handle(context, request).then(response -> {
            final int status = response.getStatus().getCode();
            LOGGER.info("AIC introspect response status={}", status);

            final String txId = response.getHeaders().getFirst("x-forgerock-transactionid");
            if (txId != null) {
                LOGGER.info("AIC txId: {}", txId);
                response.getHeaders().remove("x-forgerock-transactionid");
                response.getHeaders().add("x-request-id", txId);
            }

            if (status >= 400) return maskAicError(response);
            return shapeIntrospectionResponse(response);
        });
    }

    private boolean isAudienceAllowed(final String clientAssertion) {
        try {
            final JWTClaimsSet claims = SignedJWT.parse(clientAssertion).getJWTClaimsSet();
            final List<String> auds = claims.getAudience();
            if (auds == null || auds.isEmpty()) {
                LOGGER.warn("Introspect audience check - client_assertion has no aud claim");
                return false;
            }
            final String aud = auds.get(0);
            final boolean ok = allowedAudiences.contains(aud);
            if (!ok) {
                LOGGER.warn("Introspect audience check - presented aud={} not in allowed={}",
                        aud, allowedAudiences);
            }
            return ok;
        } catch (final ParseException e) {
            LOGGER.warn("Introspect audience check - cannot parse client_assertion: {}", e.getMessage());
            return false;
        }
    }

    private static Response shapeIntrospectionResponse(final Response upstream) {
        final String body;
        try {
            body = upstream.getEntity().getString();
        } catch (final java.io.IOException e) {
            LOGGER.error("Opaque introspect - failed to read AIC response body", e);
            return inactiveResponse();
        }

        final Map<String, Object> upstreamBody;
        try {
            @SuppressWarnings("unchecked")
            final Map<String, Object> parsed = JSON.readValue(body, Map.class);
            upstreamBody = parsed;
        } catch (final Exception e) {
            LOGGER.error("Opaque introspect - AIC body not JSON: {}", body, e);
            return inactiveResponse();
        }

        final Object activeObj = upstreamBody.get("active");
        if (!(activeObj instanceof Boolean) || !((Boolean) activeObj)) {
            LOGGER.info("Opaque introspect - AIC says token inactive");
            return inactiveResponse();
        }

        final Map<String, Object> safe = new LinkedHashMap<>();
        safe.put("active", true);
        for (final String claim : ALLOWED_RESPONSE_CLAIMS) {
            if ("active".equals(claim)) continue;
            final Object v = upstreamBody.get(claim);
            if (v != null) safe.put(claim, v);
        }

        final Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type", "application/json");
        r.getHeaders().add("Cache-Control", "no-store");
        r.getHeaders().add("Pragma", "no-cache");
        try {
            r.getEntity().setString(JSON.writeValueAsString(safe));
        } catch (final Exception e) {
            LOGGER.error("Opaque introspect - failed to serialize sanitised response", e);
            return inactiveResponse();
        }
        LOGGER.info("Opaque introspect active - sanitised response returned");
        return r;
    }

    private static Response maskAicError(final Response upstream) {
        final String body;
        try {
            body = upstream.getEntity().getString();
            LOGGER.warn("AIC introspect error - status={} body={}", upstream.getStatus().getCode(), body);
        } catch (final java.io.IOException e) {
            LOGGER.error("AIC introspect error - failed to read error body", e);
            return error(MaskedError.SERVER_ERROR);
        }

        try {
            @SuppressWarnings("unchecked")
            final Map<String, Object> errBody = JSON.readValue(body, Map.class);
            final Object errorCode = errBody.get("error");
            return error(ErrorMasker.mask(errorCode == null ? null : errorCode.toString()));
        } catch (final java.io.IOException e) {
            return error(MaskedError.SERVER_ERROR);
        }
    }

    private static Response inactiveResponse() {
        final Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type", "application/json");
        r.getHeaders().add("Cache-Control", "no-store");
        r.getHeaders().add("Pragma", "no-cache");
        r.getEntity().setString("{\"active\":false}");
        return r;
    }

    private static Response error(final MaskedError masked) {
        return error(masked, masked.description());
    }

    private static Response error(final MaskedError masked, final String description) {
        final Response r = new Response(Status.valueOf(masked.status()));
        r.getHeaders().add("Content-Type", "application/json");
        try {
            r.getEntity().setString(JSON.writeValueAsString(Map.of(
                    "error", masked.code(),
                    "error_description", description)));
        } catch (final Exception e) {
            r.getEntity().setString("{\"error\":\"server_error\"}");
        }
        return r;
    }

    private static Promise<Response, NeverThrowsException> responseFromFuture(final CompletableFuture<Response> future) {
        final org.forgerock.util.promise.PromiseImpl<Response, NeverThrowsException> promise =
                org.forgerock.util.promise.PromiseImpl.create();
        future.whenComplete((value, ex) -> {
            if (ex != null) {
                LOGGER.error("PolicyEvaluator future failed", ex);
                promise.handleResult(inactiveResponse());
            } else if (value == null) {
                LOGGER.warn("PolicyEvaluator future returned null");
                promise.handleResult(inactiveResponse());
            } else {
                promise.handleResult(value);
            }
        });
        return promise;
    }
}
