package com.smbc.apac.b2b.gateway.filter;

import java.net.URI;
import java.text.ParseException;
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
 * TokenIssuanceFilter v3.0 — Pass-through mode.
 *
 * Architectural change from v2.x:
 *   v2.x  Gateway received the AIC-issued JWT, sanitised claims, re-signed with
 *         the gateway's own RSA key, returned the new JWT to the client.
 *   v3.0  Gateway no longer re-signs. AIC is responsible for:
 *           - Stripping vendor-specific claims (AccessTokenModification Groovy script)
 *           - Setting the issuer URL (OAuth2 Provider Issuer config field)
 *           - Computing api_scopes from the ESV mapping
 *           - Signing the JWT with AIC's own key
 *         The gateway only validates the inbound request, forwards to AIC,
 *         masks errors, and returns AIC's response unchanged.
 *
 * Removed in v3.0:
 *   - ClaimsSanitizer dependency
 *   - JwtSigner dependency
 *   - reSignToken() method
 *   - Gateway-side key material requirement
 *
 * Retained:
 *   - Auth method detection (private_key_jwt / client_secret_post / client_secret_basic)
 *   - Audience validation
 *   - client_id injection into the form body
 *   - URI rewriting to AIC endpoint
 *   - Host header swap
 *   - Error masking on AIC error responses
 *   - Comprehensive logging (PINGGW-010 logging preserved)
 */
public final class TokenIssuanceFilter implements Filter {

    private static final Logger LOGGER = LoggerFactory.getLogger(TokenIssuanceFilter.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Set<String> allowedAudiences;

    private final String aicScheme;
    private final String aicHost;
    private final int    aicPort;
    private final String aicPath;
    private final String aicHostHeader;

    public TokenIssuanceFilter(Set<String> allowedAudiences,
                               String aicTokenUrl) {
        this.allowedAudiences = Set.copyOf(Objects.requireNonNull(allowedAudiences, "allowedAudiences"));

        URI parsed = URI.create(Objects.requireNonNull(aicTokenUrl, "aicTokenUrl"));
        this.aicScheme = parsed.getScheme();
        this.aicHost   = parsed.getHost();
        this.aicPath   = parsed.getRawPath();

        if (!"https".equals(this.aicScheme)) {
            throw new IllegalArgumentException("AIC token URL must use https: " + aicTokenUrl);
        }
        if (this.aicHost == null || this.aicHost.isEmpty()) {
            throw new IllegalArgumentException("AIC token URL missing host: " + aicTokenUrl);
        }

        this.aicPort       = 443;
        this.aicHostHeader = this.aicHost;

        LOGGER.info("TokenIssuanceFilter v3.0 initialised (pass-through, no re-sign): scheme={} host={} port={} path={} hostHeader={} allowedAudiences={}",
                aicScheme, aicHost, aicPort, aicPath, aicHostHeader, allowedAudiences);
        LOGGER.info("Supported auth methods: private_key_jwt, client_secret_post, client_secret_basic");
        LOGGER.info("Token shape: AIC issues the token; AccessTokenModification script handles claim stripping and api_scopes");
    }

    @Override
    public Promise<Response, NeverThrowsException> filter(Context context,
                                                          Request request,
                                                          Handler next) {
        LOGGER.info("Token request entry - method={} path={}",
                request.getMethod(), request.getUri().getPath());
        try {
            String body;
            try {
                body = request.getEntity().getString();
            } catch (Exception e) {
                LOGGER.error("Cannot read request body for token request", e);
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST));
            }

            Map<String, String> form = FormParser.parse(body);
            String clientAssertion = form.get("client_assertion");
            String clientSecret    = form.get("client_secret");

            String authHeader = request.getHeaders().getFirst("Authorization");
            boolean hasBasicAuth = authHeader != null && authHeader.startsWith("Basic ");

            boolean hasAssertion = clientAssertion != null && !clientAssertion.isEmpty();
            boolean hasSecret    = (clientSecret != null && !clientSecret.isEmpty()) || hasBasicAuth;

            LOGGER.info("Token request auth detection - hasAssertion={} hasSecret={} hasBasicAuth={}",
                    hasAssertion, hasSecret, hasBasicAuth);

            if (hasAssertion && hasSecret) {
                LOGGER.warn("Rejected token request - both client_assertion and client_secret supplied");
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                        "Use only one client authentication method"));
            }

            if (!hasAssertion && !hasSecret) {
                LOGGER.warn("Rejected token request - no client authentication supplied");
                return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                        "Missing client authentication (client_assertion or client_secret)"));
            }

            String clientId;

            if (hasAssertion) {
                JWTClaimsSet assertionClaims;
                try {
                    assertionClaims = SignedJWT.parse(clientAssertion).getJWTClaimsSet();
                } catch (ParseException e) {
                    LOGGER.warn("Rejected token request - malformed client_assertion: {}", e.getMessage());
                    return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                            "Malformed client_assertion JWT"));
                }

                clientId = assertionClaims.getIssuer();
                if (clientId == null) clientId = form.get("client_id");
                List<String> auds = assertionClaims.getAudience();
                String aud = (auds != null && !auds.isEmpty()) ? auds.get(0) : null;

                LOGGER.info("Token request (private_key_jwt) - client={}, aud={}", clientId, aud);

                if (!allowedAudiences.contains(aud)) {
                    LOGGER.warn("Rejected token request - unknown audience: presented={} allowed={}",
                            aud, allowedAudiences);
                    return Promises.newResultPromise(error(MaskedError.INVALID_CLIENT));
                }

                form.put("client_id", clientId);
            } else {
                clientId = form.get("client_id");
                if (clientId == null || clientId.isEmpty()) {
                    if (!hasBasicAuth) {
                        LOGGER.warn("Rejected token request - client_secret supplied without client_id and no Basic auth header");
                        return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                                "Missing client_id"));
                    }
                    clientId = "<basic-auth>";
                }
                LOGGER.info("Token request (client_secret) - client={}", clientId);
            }

            String newBody = FormParser.build(form);
            request.getEntity().setString(newBody);
            request.getHeaders().remove("Content-Length");

            MutableUri uri = request.getUri();
            uri.setScheme(aicScheme);
            uri.setHost(aicHost);
            uri.setPort(aicPort);
            uri.setRawPath(aicPath);
            uri.setRawQuery(null);

            request.getHeaders().remove("Host");
            request.getHeaders().add("Host", aicHostHeader);

            LOGGER.info("Forwarding to AIC URI={} Host={} client={}", uri.toString(), aicHostHeader, clientId);

            final String capturedClientId = clientId;

            return next.handle(context, request).then(response -> {
                LOGGER.info("AIC response for client={}: status={}",
                        capturedClientId, response.getStatus().getCode());

                // Mask error responses; pass success responses through unchanged.
                // In v2.x this is where reSignToken() would have replaced the JWT.
                // In v3.0, AIC's response body is returned as-is.
                if (response.getStatus().getCode() >= 400) {
                    return maskAicError(response, capturedClientId);
                }

                LOGGER.info("Returning AIC response unchanged to client={} (pass-through)", capturedClientId);
                return response;
            });

        } catch (Throwable t) {
            LOGGER.error("UNCAUGHT exception in TokenIssuanceFilter", t);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }
    }

    private Response maskAicError(Response response, String clientId) {
        String body;
        try {
            body = response.getEntity().getString();
            LOGGER.warn("AIC error for client={}: status={} body={}",
                    clientId, response.getStatus().getCode(), body);
        } catch (java.io.IOException e) {
            LOGGER.error("Cannot read AIC error body for client={}", clientId, e);
            return error(MaskedError.SERVER_ERROR);
        }
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> errBody = JSON.readValue(body, Map.class);
            Object errorCode = errBody.get("error");
            MaskedError masked = ErrorMasker.mask(errorCode == null ? null : errorCode.toString());
            return error(masked);
        } catch (java.io.IOException e) {
            return error(MaskedError.SERVER_ERROR);
        }
    }

    private static Response error(MaskedError masked) {
        return error(masked, masked.description());
    }

    private static Response error(MaskedError masked, String description) {
        Response r = new Response(Status.valueOf(masked.status()));
        r.getHeaders().add("Content-Type", "application/json");
        try {
            r.getEntity().setString(JSON.writeValueAsString(Map.of(
                    "error", masked.code(),
                    "error_description", description)));
        } catch (Exception e) {
            r.getEntity().setString("{\"error\":\"server_error\"}");
        }
        return r;
    }
}