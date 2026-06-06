package com.smbc.apac.b2b.gateway.it.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;


public final class JwtDecoder {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient   HTTP   = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .build();

    /** Decode JWT header without verifying signature. */
    public static JsonNode decodeHeader(final String jwt) throws Exception {
        return MAPPER.readTree(b64UrlDecode(splitPart(jwt, 0)));
    }

    /** Decode JWT payload without verifying signature. */
    public static JsonNode decodePayload(final String jwt) throws Exception {
        return MAPPER.readTree(b64UrlDecode(splitPart(jwt, 1)));
    }

    /**
     * Verify the JWT's signature against a JWKS published at the given URL.
     * Returns true if signature is valid AND the kid matches a key in the JWKS.
     */
    public static boolean verifyAgainstJwks(final String jwt, final String jwksUrl) throws Exception {
        final JWKSet jwks = fetchJwks(jwksUrl);
        final SignedJWT signed = SignedJWT.parse(jwt);
        final String kid = signed.getHeader().getKeyID();

        if (kid == null) {
            return false;
        }
        final RSAKey key = (RSAKey) jwks.getKeyByKeyId(kid);
        if (key == null) {
            return false;
        }
        final JWSVerifier verifier = new RSASSAVerifier(key);
        return signed.verify(verifier);
    }

    /** Fetch a JWKS from a URL and parse it. */
    public static JWKSet fetchJwks(final String jwksUrl) throws Exception {
        final HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create(jwksUrl))
            .timeout(Duration.ofSeconds(15))
            .GET()
            .build();
        final HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IllegalStateException(
                "JWKS fetch failed: HTTP " + resp.statusCode() + " from " + jwksUrl);
        }
        return JWKSet.parse(resp.body());
    }

    /**
     * Tamper a token: replace its payload but keep the original signature.
     * Used by SIT-ACL-08-A.
     */
    public static String tamperPayload(final String jwt, final String newPayloadJson) {
        final String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            throw new IllegalArgumentException("Not a valid JWT (expected 3 parts)");
        }
        final String tamperedPayload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(newPayloadJson.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return parts[0] + "." + tamperedPayload + "." + parts[2];
    }

    // ===== internals =====

    private static String splitPart(final String jwt, final int index) {
        final String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            throw new IllegalArgumentException("Not a valid JWT (expected 3 parts)");
        }
        return parts[index];
    }

    private static byte[] b64UrlDecode(final String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    private JwtDecoder() {
        // utility class
    }
}
