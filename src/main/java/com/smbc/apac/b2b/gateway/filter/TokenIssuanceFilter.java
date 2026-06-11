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
import com.smbc.apac.b2b.gateway.security.ClaimsSanitizer;
import com.smbc.apac.b2b.gateway.security.JwtSigner;
import com.smbc.apac.b2b.gateway.security.JwtSigner.JwtSigningException;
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


public final class TokenIssuanceFilter implements Filter {

    private static final Logger LOGGER = LoggerFactory.getLogger(TokenIssuanceFilter.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Set<String> allowedAudiences;
    private final ClaimsSanitizer sanitizer;
    private final JwtSigner jwtSigner;

    private final String aicScheme;
    private final String aicHost;
    private final int    aicPort;
    private final String aicPath;
    private final String aicHostHeader;

    public TokenIssuanceFilter(Set<String> allowedAudiences,
                               ClaimsSanitizer sanitizer,
                               JwtSigner jwtSigner,
                               String aicTokenUrl) {
        this.allowedAudiences = Set.copyOf(Objects.requireNonNull(allowedAudiences, "allowedAudiences"));
        this.sanitizer        = Objects.requireNonNull(sanitizer,                   "sanitizer");
        this.jwtSigner        = Objects.requireNonNull(jwtSigner,                   "jwtSigner");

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

        LOGGER.info("TokenIssuanceFilter v2.2 initialised: scheme={} host={} port={} path={} hostHeader={} allowedAudiences={}",
                aicScheme, aicHost, aicPort, aicPath, aicHostHeader, allowedAudiences);
        LOGGER.info("Supported auth methods: private_key_jwt, client_secret_post, client_secret_basic");
        LOGGER.info("Scope mapping: delegated to AIC ESV esv.apac.b2b.scope.mappings (no gateway-side mapping)");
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

                String txId = response.getHeaders().getFirst("x-forgerock-transactionid");
                if (txId != null) {
                    LOGGER.info("AIC txId [{}]: {}", capturedClientId, txId);
                    response.getHeaders().remove("x-forgerock-transactionid");
                    response.getHeaders().add("x-request-id", txId);
                }

                if (response.getStatus().getCode() >= 400) {
                    return maskAicError(response, capturedClientId);
                }
                return reSignToken(response, capturedClientId);
            });

        } catch (Throwable t) {
            LOGGER.error("UNCAUGHT exception in TokenIssuanceFilter", t);
            return Promises.newResultPromise(error(MaskedError.SERVER_ERROR));
        }
    }

    private Response reSignToken(Response response, String clientId) {
        String responseBody;
        try {
            responseBody = response.getEntity().getString();
        } catch (java.io.IOException e) {
            LOGGER.error("Cannot read AIC response body for client={}", clientId, e);
            return error(MaskedError.SERVER_ERROR);
        }

        Map<String, Object> tokenResponse;
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> parsed = JSON.readValue(responseBody, Map.class);
            tokenResponse = parsed;
        } catch (Exception e) {
            LOGGER.error("AIC body not JSON for client={}: {}", clientId, responseBody, e);
            return error(MaskedError.SERVER_ERROR);
        }

        Object accessTokenObj = tokenResponse.get("access_token");
        if (!(accessTokenObj instanceof String)) {
            LOGGER.error("No access_token in AIC response for client={}, keys={}",
                    clientId, tokenResponse.keySet());
            return error(MaskedError.SERVER_ERROR);
        }
        String aicJwt = (String) accessTokenObj;

        JWTClaimsSet original;
        try {
            original = jwtSigner.parseClaimsWithoutVerifying(aicJwt);
        } catch (JwtSigningException e) {
            LOGGER.error("Cannot parse AIC JWT for client={}", clientId, e);
            return error(MaskedError.SERVER_ERROR);
        }

        JWTClaimsSet finalClaims = sanitizer.sanitize(original);

        String reSignedJwt;
        try {
            reSignedJwt = jwtSigner.sign(finalClaims);
            LOGGER.info("JWT re-signed for client={}", clientId);
        } catch (JwtSigningException e) {
            LOGGER.error("Signing error for client={}", clientId, e);
            return error(MaskedError.SERVER_ERROR);
        }
        tokenResponse.put("access_token", reSignedJwt);

        try {
            Response cleanResponse = new Response(Status.OK);
            cleanResponse.getHeaders().add("Content-Type", "application/json");
            cleanResponse.getEntity().setString(JSON.writeValueAsString(tokenResponse));
            return cleanResponse;
        } catch (Exception e) {
            LOGGER.error("Cannot serialize response for client={}", clientId, e);
            return error(MaskedError.SERVER_ERROR);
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
