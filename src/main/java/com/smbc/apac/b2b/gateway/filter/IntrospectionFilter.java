package com.smbc.apac.b2b.gateway.filter;

import java.net.URI;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import com.smbc.apac.b2b.gateway.error.ErrorMasker;
import com.smbc.apac.b2b.gateway.error.ErrorMasker.MaskedError;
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

/**
 * IntrospectionFilter v3.0 — AIC-delegating introspection.
 *
 * Architectural change from v2.x:
 *   v2.x  Two code paths:
 *           (a) Local JWT validation — verified the signature against the
 *               gateway's own key (because the gateway re-signed tokens).
 *           (b) Opaque path — forwarded to AIC's introspect endpoint.
 *         PolicyEvaluator enriched api_scopes from AIC's policy engine.
 *
 *   v3.0  Single code path: forward every introspect request to AIC.
 *         AIC validates its own tokens (signature, exp, revocation) and
 *         returns active + claims including api_scopes (already set by
 *         the AccessTokenModification Groovy script on issuance).
 *
 * Removed in v3.0:
 *   - GatewayKeyProvider dependency
 *   - gatewayIssuer dependency
 *   - PolicyEvaluator dependency
 *   - Local JWT validation (~80 lines of dead code)
 *   - Async PolicyEvaluator orchestration
 *
 * Retained:
 *   - client_assertion audience validation (defense in depth)
 *   - Response claim whitelist (drops anything AIC might return that we
 *     don't want consumers to see)
 *   - Error masking via ErrorMasker
 *   - Comprehensive logging
 *
 * Note on api_scopes:
 *   AIC's introspect response will include api_scopes because the
 *   AccessTokenModification script puts it on the token claims at issuance.
 *   No gateway-side enrichment needed.
 */
public final class IntrospectionFilter implements Filter {

    private static final Logger LOGGER = LoggerFactory.getLogger(IntrospectionFilter.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    /**
     * Claims that pass through to the caller. Anything else in AIC's introspect
     * response is dropped — defense in depth in case AIC ever leaks something.
     */
    private static final Set<String> ALLOWED_RESPONSE_CLAIMS = Set.of(
            "active", "scope", "client_id", "username", "token_type",
            "exp", "iat", "nbf", "sub", "aud", "iss", "jti", "api_scopes");

    private final Set<String> allowedAudiences;

    private final String aicScheme;
    private final String aicHost;
    private final int    aicPort;
    private final String aicPath;
    private final String aicHostHeader;

    public IntrospectionFilter(final Set<String> allowedAudiences,
                                final String aicIntrospectUrl) {
        this.allowedAudiences = Set.copyOf(Objects.requireNonNull(allowedAudiences, "allowedAudiences"));

        final URI parsed = URI.create(Objects.requireNonNull(aicIntrospectUrl, "aicIntrospectUrl"));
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

        LOGGER.info("IntrospectionFilter v3.0 initialised (AIC-delegating, no local validation): "
                        + "scheme={} host={} port={} path={} allowedAudiences={}",
                aicScheme, aicHost, aicPort, aicPath, allowedAudiences);
        LOGGER.info("Introspection path: all tokens forwarded to AIC; api_scopes returned natively by AIC script");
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
                LOGGER.warn("Rejected introspect request - client_assertion audience not allowed; allowed={}",
                        allowedAudiences);
                return Promises.newResultPromise(error(MaskedError.INVALID_CLIENT));
            }

            // Single code path - always forward to AIC.
            // AIC handles JWT signature verification, opaque token lookup, exp,
            // revocation, and returns the full claim set including api_scopes
            // (which the AccessTokenModification script put on the token).
            return forwardToAic(context, request, next);

        } catch (final Throwable t) {
            LOGGER.error("UNCAUGHT exception in IntrospectionFilter", t);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }
    }

    private Promise<Response, NeverThrowsException> forwardToAic(final Context context,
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
            LOGGER.error("Introspect - URI rewrite failed", e);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }

        request.getHeaders().remove("Host");
        request.getHeaders().add("Host", aicHostHeader);

        LOGGER.info("Forwarding introspect to AIC URI={} Host={}", uri.toString(), aicHostHeader);

        return next.handle(context, request).then(response -> {
            final int status = response.getStatus().getCode();
            LOGGER.info("AIC introspect response status={}", status);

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

    /**
     * Whitelist filter on AIC's introspect response. Drops anything not in
     * ALLOWED_RESPONSE_CLAIMS. This is defense in depth — AIC's
     * AccessTokenModification script should already have cleaned the token,
     * but the introspect response is a separate surface (additional claims
     * like auditTrackingId can appear there even when stripped from the token).
     */
    private static Response shapeIntrospectionResponse(final Response upstream) {
        final String body;
        try {
            body = upstream.getEntity().getString();
        } catch (final java.io.IOException e) {
            LOGGER.error("Introspect - failed to read AIC response body", e);
            return inactiveResponse();
        }

        final Map<String, Object> upstreamBody;
        try {
            @SuppressWarnings("unchecked")
            final Map<String, Object> parsed = JSON.readValue(body, Map.class);
            upstreamBody = parsed;
        } catch (final Exception e) {
            LOGGER.error("Introspect - AIC body not JSON: {}", body, e);
            return inactiveResponse();
        }

        final Object activeObj = upstreamBody.get("active");
        if (!(activeObj instanceof Boolean) || !((Boolean) activeObj)) {
            LOGGER.info("Introspect - AIC says token inactive");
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
        r.getHeaders().add("Content-Type",  "application/json");
        r.getHeaders().add("Cache-Control", "no-store");
        r.getHeaders().add("Pragma",        "no-cache");

        try {
            r.getEntity().setString(JSON.writeValueAsString(safe));
        } catch (final Exception e) {
            LOGGER.error("Introspect - failed to serialise sanitised response", e);
            return inactiveResponse();
        }
        LOGGER.info("Introspect active - sanitised response returned, claims={}", safe.keySet());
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
        r.getHeaders().add("Content-Type",  "application/json");
        r.getHeaders().add("Cache-Control", "no-store");
        r.getHeaders().add("Pragma",        "no-cache");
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
}