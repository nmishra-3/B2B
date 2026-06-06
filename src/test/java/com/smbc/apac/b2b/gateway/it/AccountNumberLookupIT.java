package com.smbc.apac.b2b.gateway.it;

import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.smbc.apac.b2b.gateway.it.support.EvidenceWriter;
import com.smbc.apac.b2b.gateway.it.support.GatewayHttpClient;
import com.smbc.apac.b2b.gateway.it.support.GatewayHttpClient.GatewayResponse;
import com.smbc.apac.b2b.gateway.it.support.JwtDecoder;
import com.smbc.apac.b2b.gateway.it.support.ServiceAccountAuthHelper;
import com.smbc.apac.b2b.gateway.it.support.TestConfig;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;


@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DisplayName("SIT-ACL: AccountNumber lookup")
class AccountNumberLookupIT {

    private static String token;

    @BeforeAll
    static void obtainToken() throws Exception {
        token = ServiceAccountAuthHelper.obtainAccessToken();
        assertThat(token).as("AIC service-account token must be obtainable").isNotNull().isNotEmpty();
    }

    // ---- SIT-ACL-01-A ------------------------------------------------------------
    @Test @Order(1)
    @DisplayName("SIT-ACL-01-A: Happy path - AccountNumber returned, response shaped")
    void happyPath() throws Exception {
        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-01-A")
            .heading("SIT-ACL-01-A  Happy path - AccountNumber returned, response shaped")
            .request("GET", url, token);

        final GatewayResponse resp = GatewayHttpClient.get(url, token);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 200").isEqualTo(200);
            assertThat(resp.header("content-type")).containsIgnoringCase("application/json");
            assertThat(resp.hasJsonBody()).isTrue();
            final JsonNode body = resp.jsonBody();
            assertThat(body.has("AccountNumber")).isTrue();
            assertThat(body.get("AccountNumber").asText()).isNotEmpty();
            assertThat(body.size()).as("EXACTLY one field").isEqualTo(1);
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-02-A ------------------------------------------------------------
    @Test @Order(2)
    @DisplayName("SIT-ACL-02-A: No AIC internal fields leaked")
    void noAicInternalsLeak() throws Exception {
        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-02-A")
            .heading("SIT-ACL-02-A  No AIC internal fields leaked")
            .request("GET", url, token);

        final GatewayResponse resp = GatewayHttpClient.get(url, token);
        ev.response(resp);

        final String[] forbidden = {
            "coreOAuth2ClientConfig", "advancedOAuth2ClientConfig", "signEncOAuth2ClientConfig",
            "coreOpenIDClientConfig", "customProperties", "jwkSet", "clientSecret",
            "redirectionUris", "clientType", "tokenEndpointAuthMethod", "subjectType",
            "grantTypes", "_rev"
        };

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            for (final String f : forbidden) {
                assertThat(resp.body()).as("%s absent", f).doesNotContain(f);
            }
            assertThat(resp.body().toLowerCase()).doesNotContain("forgerock");
            assertThat(resp.body().toLowerCase()).doesNotContain("forgeblocks");
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-03-A ------------------------------------------------------------
    @Test @Order(3)
    @DisplayName("SIT-ACL-03-A: Cache-Control: no-store")
    void cacheControl() throws Exception {
        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-03-A")
            .heading("SIT-ACL-03-A  Cache-Control: no-store on response")
            .request("GET", url, token);

        final GatewayResponse resp = GatewayHttpClient.get(url, token);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            assertThat(resp.header("cache-control")).isNotNull()
                .satisfies(cc -> assertThat(cc.toLowerCase()).contains("no-store"));
            assertThat(resp.header("pragma")).isNotNull()
                .satisfies(p -> assertThat(p.toLowerCase()).contains("no-cache"));
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-04-A ------------------------------------------------------------
    @Test @Order(4)
    @DisplayName("SIT-ACL-04-A: Missing bearer token - rejected, body sanitised")
    void missingBearerToken() throws Exception {
        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-04-A")
            .heading("SIT-ACL-04-A  Missing bearer token - rejected")
            .request("GET", url, null);

        final GatewayResponse resp = GatewayHttpClient.get(url, null);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isIn(401, 403);
            assertThat(resp.hasJsonBody()).isTrue();
            final JsonNode body = resp.jsonBody();
            assertThat(body.size()).isEqualTo(1);
            assertThat(body.get("error").asText()).isEqualTo("upstream_error");
            assertThat(resp.body().toLowerCase()).doesNotContain("forgerock").doesNotContain("forgeblocks");
            assertThat(resp.body()).doesNotContain("customProperties");
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-05-A ------------------------------------------------------------
    @Test @Order(5)
    @DisplayName("SIT-ACL-05-A: Non-existent client ID - upstream error sanitised")
    void unknownClientId() throws Exception {
        final String fakeId = "NonExistentClient_" + System.currentTimeMillis();
        final String url = TestConfig.lookupUrl(fakeId);
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-05-A")
            .heading("SIT-ACL-05-A  Non-existent client ID - sanitised error")
            .request("GET", url, token);

        final GatewayResponse resp = GatewayHttpClient.get(url, token);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isBetween(400, 499);
            assertThat(resp.hasJsonBody()).isTrue();
            assertThat(resp.jsonBody().get("error").asText()).isEqualTo("upstream_error");
            assertThat(resp.body().toLowerCase()).doesNotContain("forgerock");
            assertThat(resp.body()).doesNotContain("customProperties");
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-06-A ------------------------------------------------------------
    @Test @Order(6)
    @DisplayName("SIT-ACL-06-A: AccountNumber returned unmasked")
    void accountNumberUnmasked() throws Exception {
        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-06-A")
            .heading("SIT-ACL-06-A  AccountNumber returned unmasked")
            .request("GET", url, token);

        final GatewayResponse resp = GatewayHttpClient.get(url, token);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String an = resp.jsonBody().get("AccountNumber").asText();
            assertThat(an).isNotEmpty();
            assertThat(an).as("not masked").doesNotContain("*");
            assertThat(an.toLowerCase()).doesNotContain("redacted");
            assertThat(an.length()).isGreaterThan(4);
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-07-A (NEW): Expired token --------------------------------------
    @Test @Order(7)
    @DisplayName("SIT-ACL-07-A: Expired service account token - rejected")
    void expiredToken() throws Exception {
        // Build an assertion with exp already in the past
        final RSAKey privateJwk = ServiceAccountAuthHelper.loadServiceAccountJwk();
        final Instant now = Instant.now();
        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(TestConfig.serviceAccountId())
            .subject(TestConfig.serviceAccountId())
            .audience(TestConfig.aicTokenUrl())
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now.minusSeconds(600)))
            .expirationTime(Date.from(now.minusSeconds(300)))     // expired 5 min ago
            .build();
        final SignedJWT expired = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
            claims);
        expired.sign(new RSASSASigner(privateJwk));
        final String expiredJwt = expired.serialize();

        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-07-A")
            .heading("SIT-ACL-07-A  Expired service account token - rejected by AIC")
            .request("GET", url, expiredJwt);

        final GatewayResponse resp = GatewayHttpClient.get(url, expiredJwt);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 401").isEqualTo(401);
            assertThat(resp.hasJsonBody()).isTrue();
            assertThat(resp.jsonBody().has("error")).isTrue();
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-08-A (NEW): Tampered payload, original signature ---------------
    @Test @Order(8)
    @DisplayName("SIT-ACL-08-A: Tampered token payload - invalid signature, rejected")
    void tamperedPayload() throws Exception {
        // Tamper an otherwise-valid token: replace payload, keep signature
        final String validToken = token;
        final JsonNode origPayload = JwtDecoder.decodePayload(validToken);
        final String tamperedPayload =
            "{\"iss\":\"" + origPayload.get("iss").asText() + "\","
            + "\"sub\":\"tampered-subject\","
            + "\"aud\":\"" + TestConfig.aicTokenUrl() + "\","
            + "\"iat\":" + Instant.now().getEpochSecond() + ","
            + "\"exp\":" + (Instant.now().getEpochSecond() + 300) + ","
            + "\"jti\":\"" + UUID.randomUUID() + "\"}";
        final String tampered = JwtDecoder.tamperPayload(validToken, tamperedPayload);

        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-08-A")
            .heading("SIT-ACL-08-A  Tampered token payload - invalid signature")
            .request("GET", url, tampered);

        final GatewayResponse resp = GatewayHttpClient.get(url, tampered);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 401").isEqualTo(401);
            assertThat(resp.hasJsonBody()).isTrue();
            assertThat(resp.jsonBody().has("error")).isTrue();
            assertThat(resp.body().toLowerCase())
                .as("no AIC detail leak")
                .doesNotContain("forgerock").doesNotContain("forgeblocks");
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-08-B (NEW): Self-signed JWT with throwaway key -----------------
    @Test @Order(9)
    @DisplayName("SIT-ACL-08-B: Self-signed JWT (throwaway key) - forged token rejected")
    void selfSignedForgedJwt() throws Exception {
        // Generate a throwaway RSA keypair, sign a JWT with it impersonating the SA
        final KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        final KeyPair throwaway = gen.generateKeyPair();
        final RSAKey throwawayJwk = new RSAKey.Builder((RSAPublicKey) throwaway.getPublic())
            .privateKey((RSAPrivateKey) throwaway.getPrivate())
            .keyID("throwaway-key")
            .build();

        final Instant now = Instant.now();
        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(TestConfig.serviceAccountId())
            .subject(TestConfig.serviceAccountId())
            .audience(TestConfig.aicTokenUrl())
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(300)))
            .build();
        final SignedJWT forged = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(JOSEObjectType.JWT)
                .keyID("throwaway-key")
                .build(),
            claims);
        forged.sign(new RSASSASigner(throwawayJwk));
        final String forgedJwt = forged.serialize();

        final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-08-B")
            .heading("SIT-ACL-08-B  Self-signed JWT - forged token rejected")
            .request("GET", url, forgedJwt);

        final GatewayResponse resp = GatewayHttpClient.get(url, forgedJwt);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 401").isEqualTo(401);
            assertThat(resp.hasJsonBody()).isTrue();
            assertThat(resp.jsonBody().has("error")).isTrue();
            assertThat(resp.body().toLowerCase())
                .doesNotContain("forgerock").doesNotContain("forgeblocks");
        } finally {
            ev.save();
        }
    }

    // ---- SIT-ACL-09-A (NEW): Insufficient scope ---------------------------------
    @Test @Order(10)
    @DisplayName("SIT-ACL-09-A: Insufficient scope - AIC rejects at token issuance")
    void insufficientScope() throws Exception {
        // Request a token with a scope that doesn't grant AM admin access
        final String narrowScope = "fr:idm:read";
        boolean tokenIssued = false;
        String narrowToken = null;
        int tokenRequestStatus;
        String tokenRequestError = "";

        final EvidenceWriter ev = new EvidenceWriter("SIT-ACL-09-A")
            .heading("SIT-ACL-09-A  Insufficient scope - AIC rejects, GW returns rejection");

        try {
            narrowToken = ServiceAccountAuthHelper.obtainAccessTokenWithScope(narrowScope);
            tokenIssued = true;
            tokenRequestStatus = 200;
        } catch (final IllegalStateException e) {
            // Token request rejected (preferred AIC behaviour)
            tokenRequestStatus = 400;
            tokenRequestError = e.getMessage();
            ev.line("Token request rejected at issuance: " + e.getMessage());
        }

        try {
            if (tokenIssued) {
                // AIC issued token with narrow scope - lookup must now be rejected
                final String url = TestConfig.lookupUrl(TestConfig.lookupClientId());
                ev.request("GET", url, narrowToken);
                final GatewayResponse resp = GatewayHttpClient.get(url, narrowToken);
                ev.response(resp);

                assertThat(resp.statusCode())
                    .as("Lookup must reject token with insufficient scope")
                    .isIn(401, 403);
                assertThat(resp.hasJsonBody()).isTrue();
                assertThat(resp.jsonBody().has("error")).isTrue();
            } else {
                // AIC blocked at token issuance - preferred behaviour
                assertThat(tokenRequestError).containsIgnoringCase("invalid_scope");
            }
        } finally {
            ev.save();
        }
    }
}
