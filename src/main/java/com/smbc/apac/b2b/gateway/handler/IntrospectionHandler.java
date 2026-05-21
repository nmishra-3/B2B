package com.smbc.apac.b2b.gateway.handler;

import java.text.ParseException;
import java.util.HashSet;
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
import com.smbc.apac.b2b.gateway.security.JwtValidator;
import com.smbc.apac.b2b.gateway.security.JwtValidator.ValidationResult;
import com.smbc.apac.b2b.gateway.util.FormParser;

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


public final class IntrospectionHandler implements Handler {

    private static final Logger LOGGER = LoggerFactory.getLogger(IntrospectionHandler.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String INACTIVE_BODY = "{\"active\":false}";

    private final Set<String> allowedAudiences;
    private final JwtValidator validator;

    public IntrospectionHandler(Set<String> allowedAudiences, JwtValidator validator) {
        this.allowedAudiences = Set.copyOf(Objects.requireNonNull(allowedAudiences));
        this.validator        = Objects.requireNonNull(validator);
    }

    @Override
    public Promise<Response, NeverThrowsException> handle(Context context, Request request) {
        String body;
        try {
            body = request.getEntity().getString();
        } catch (Exception e) {
            return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST));
        }
        Map<String, String> form = FormParser.parse(body);

        String clientAssertion = form.get("client_assertion");
        String token = form.get("token");

        if (clientAssertion == null) {
            return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                    "Missing client_assertion parameter"));
        }
        if (token == null) {
            return Promises.newResultPromise(error(MaskedError.INVALID_REQUEST,
                    "Missing token parameter"));
        }

       
        if (!isAudienceAllowed(clientAssertion)) {
            LOGGER.warn("Introspect: rejected unknown client_assertion audience");
            return Promises.newResultPromise(error(MaskedError.INVALID_CLIENT));
        }

   
        ValidationResult result = validator.validate(token);
        if (!result.isActive()) {
            return Promises.newResultPromise(inactiveResponse());
        }

        return Promises.newResultPromise(activeResponse(result.getClaims()));
    }

 

    private boolean isAudienceAllowed(String clientAssertion) {
        try {
            JWTClaimsSet claims = SignedJWT.parse(clientAssertion).getJWTClaimsSet();
            List<String> auds = claims.getAudience();
            return auds != null && !auds.isEmpty() && allowedAudiences.contains(auds.get(0));
        } catch (ParseException e) {
            return false;
        }
    }

    private Response activeResponse(JWTClaimsSet claims) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);
        copyIfPresent(body, claims, "sub");
        copyIfPresent(body, claims, "client_id");
        copyIfPresent(body, claims, "scope");
        copyIfPresent(body, claims, "token_type");
        if (claims.getExpirationTime() != null) {
            body.put("exp", claims.getExpirationTime().getTime() / 1000);
        }
        if (claims.getIssueTime() != null) {
            body.put("iat", claims.getIssueTime().getTime() / 1000);
        }
        copyIfPresent(body, claims, "iss");
        copyIfPresent(body, claims, "aud");
        copyIfPresent(body, claims, "jti");
        copyIfPresent(body, claims, "api_scopes");

        Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type", "application/json");
        try {
            r.getEntity().setString(JSON.writeValueAsString(body));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            return inactiveResponse();
        }
        return r;
    }

    private static void copyIfPresent(Map<String, Object> target, JWTClaimsSet claims, String key) {
        Object val = claims.getClaim(key);
        if (val != null) target.put(key, val);
    }

    private static Response inactiveResponse() {
        Response r = new Response(Status.OK);
        r.getHeaders().add("Content-Type", "application/json");
        r.getEntity().setString(INACTIVE_BODY);
        return r;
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
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            r.getEntity().setString("{\"error\":\"server_error\"}");
        }
        return r;
    }
}
