package com.smbc.apac.b2b.gateway.it.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;


public final class ServiceAccountAuthHelper {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient   HTTP   = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .build();

    private static volatile String cachedToken;

    /** Returns a valid AIC access token using the default scope, caching the result. */
    public static synchronized String obtainAccessToken() throws Exception {
        if (cachedToken != null) return cachedToken;
        cachedToken = obtainAccessTokenWithScope(TestConfig.aicScope());
        return cachedToken;
    }

    /**
     * Request a token with an arbitrary scope (used by SIT-ACL-09-A to test
     * insufficient-scope behaviour). Result is NOT cached.
     */
    public static String obtainAccessTokenWithScope(final String scope) throws Exception {
        final RSAKey privateJwk = loadServiceAccountJwk();
        final String assertion  = buildAssertion(privateJwk);
        return exchangeAssertionForToken(assertion, scope);
    }

    public static void resetCache() {
        cachedToken = null;
    }

    /** Load the service account JWK (public for use by tests that build their own JWTs). */
    public static RSAKey loadServiceAccountJwk() throws Exception {
        final String path = TestConfig.serviceAccountJwkPath();
        final Path file = Path.of(path);
        if (!Files.exists(file)) {
            throw new IllegalStateException("Service account JWK not found at: " + path);
        }
        String jwkJson = Files.readString(file);
        final JsonNode root = MAPPER.readTree(jwkJson);
        if (root.has("privateKey")) {
            jwkJson = root.get("privateKey").toString();
        }
        return RSAKey.parse(jwkJson);
    }

    static String buildAssertion(final RSAKey privateJwk) throws JOSEException {
        final String saId     = TestConfig.serviceAccountId();
        final String audience = TestConfig.aicTokenUrl();
        final Instant now     = Instant.now();

        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(saId)
            .subject(saId)
            .audience(audience)
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(300)))
            .build();

        final SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
            claims);
        jwt.sign(new RSASSASigner(privateJwk));
        return jwt.serialize();
    }

    private static String exchangeAssertionForToken(final String assertion, final String scope) throws Exception {
        final String tokenUrl = TestConfig.aicTokenUrl();
        final String form =
              "client_id="  + urlEncode("service-account")
            + "&grant_type=" + urlEncode("urn:ietf:params:oauth:grant-type:jwt-bearer")
            + "&assertion="  + urlEncode(assertion)
            + "&scope="      + urlEncode(scope);

        final HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create(tokenUrl))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .timeout(Duration.ofSeconds(30))
            .POST(HttpRequest.BodyPublishers.ofString(form))
            .build();

        final HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IllegalStateException(
                "Service account token request failed: HTTP " + resp.statusCode()
                + " Body: " + resp.body());
        }

        final JsonNode body = MAPPER.readTree(resp.body());
        final JsonNode tokenNode = body.get("access_token");
        if (tokenNode == null || tokenNode.isNull()) {
            throw new IllegalStateException("Token response did not contain access_token: " + resp.body());
        }
        return tokenNode.asText();
    }

    private static String urlEncode(final String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private ServiceAccountAuthHelper() {
        // utility class
    }
}
