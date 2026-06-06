package com.smbc.apac.b2b.gateway.it;

import com.fasterxml.jackson.databind.JsonNode;
import com.smbc.apac.b2b.gateway.it.support.ClientAssertionFactory;
import com.smbc.apac.b2b.gateway.it.support.EvidenceWriter;
import com.smbc.apac.b2b.gateway.it.support.GatewayHttpClient;
import com.smbc.apac.b2b.gateway.it.support.GatewayHttpClient.GatewayResponse;
import com.smbc.apac.b2b.gateway.it.support.JwtDecoder;
import com.smbc.apac.b2b.gateway.it.support.TestConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;


@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DisplayName("TC-GW-01..06: Token issuance + JWKS")
class TokenIssuanceIT {

    // ---- TC-GW-01-A -------------------------------------------------------------
    @Test
    @Order(1)
    @DisplayName("TC-GW-01-A: Valid client assertion - token issued")
    void validClientAssertion() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-01-A")
            .heading("TC-GW-01-A  Valid client assertion - token issued");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 200").isEqualTo(200);
            assertThat(resp.hasJsonBody()).as("response is JSON").isTrue();
            assertThat(resp.jsonBody().get("access_token")).as("access_token present").isNotNull();
            assertThat(resp.jsonBody().get("token_type").asText())
                .as("token_type=Bearer").isEqualToIgnoringCase("Bearer");
            assertThat(resp.jsonBody().get("expires_in").asInt())
                .as("expires_in > 0").isGreaterThan(0);
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-01-B -------------------------------------------------------------
    @Test
    @Order(2)
    @DisplayName("TC-GW-01-B: Invalid client_assertion (wrong key) - rejected")
    void invalidClientAssertionWrongKey() throws Exception {
        final String forgedAssertion =
            ClientAssertionFactory.buildAssertionWithWrongKey(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(forgedAssertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-01-B")
            .heading("TC-GW-01-B  Invalid client_assertion (wrong key) - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 4xx").isBetween(400, 499);
            assertThat(resp.hasJsonBody()).as("response is JSON").isTrue();
            assertThat(resp.jsonBody().has("error")).as("error field present").isTrue();
            // Body MUST NOT leak AIC internals
            assertThat(resp.body().toLowerCase())
                .as("no AIC URL leak").doesNotContain("forgerock").doesNotContain("forgeblocks");
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-02-A -------------------------------------------------------------
    @Test
    @Order(3)
    @DisplayName("TC-GW-02-A: Response headers - AIC internal headers stripped")
    void aicHeadersStripped() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-02-A")
            .heading("TC-GW-02-A  Response headers - AIC internal headers stripped");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 200").isEqualTo(200);
            // Headers that AIC would normally emit but gateway should strip
            for (final String h : new String[] { "x-frame-options", "x-content-type-options",
                                                  "x-forgerock-transactionid", "x-amapi-version",
                                                  "set-cookie" }) {
                assertThat(resp.header(h))
                    .as("AIC internal header %s should be absent", h)
                    .isNull();
            }
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-02-B -------------------------------------------------------------
    @Test
    @Order(4)
    @DisplayName("TC-GW-02-B: Decoded GW token - AIC internal claims absent")
    void aicClaimsAbsentFromToken() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-02-B")
            .heading("TC-GW-02-B  Decoded token - AIC internal claims absent");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final JsonNode payload = JwtDecoder.decodePayload(at);
            ev.line("Decoded payload: " + payload.toPrettyString());

            for (final String claim : new String[] { "tokenName", "authGrantId", "auth_time",
                                                      "realm", "auditTrackingId", "tokenType" }) {
                assertThat(payload.has(claim))
                    .as("AIC internal claim '%s' must be absent", claim)
                    .isFalse();
            }
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-02-C -------------------------------------------------------------
    @Test
    @Order(5)
    @DisplayName("TC-GW-02-C: iss claim - partner-facing, no AIC URL")
    void issuerIsPartnerFacing() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-02-C")
            .heading("TC-GW-02-C  iss claim - partner-facing, no AIC URL");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final JsonNode payload = JwtDecoder.decodePayload(at);
            final String iss = payload.get("iss").asText();
            ev.line("iss = " + iss);

            assertThat(iss).as("iss matches expected gateway issuer").isEqualTo(TestConfig.gwIssuer());
            assertThat(iss.toLowerCase())
                .as("iss does not contain AIC hostname")
                .doesNotContain("forgerock").doesNotContain("forgeblocks");
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-03-A -------------------------------------------------------------
    @Test
    @Order(6)
    @DisplayName("TC-GW-03-A: Token header - alg + kid + typ correct")
    void tokenHeaderStructure() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-03-A")
            .heading("TC-GW-03-A  Token header - alg + kid + typ");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final JsonNode header = JwtDecoder.decodeHeader(at);
            ev.line("Decoded header: " + header.toPrettyString());

            assertThat(header.get("alg").asText()).as("alg").isEqualTo(TestConfig.gwTokenAlg());
            assertThat(header.get("kid").asText()).as("kid").isEqualTo(TestConfig.gwKid());
            assertThat(header.get("typ").asText()).as("typ").isEqualTo(TestConfig.gwTokenTyp());
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-03-A (PS256 explicit) --------------------------------------------
    @Test
    @Order(7)
    @DisplayName("TC-GW-03-A-PS256: PS256 client assertion accepted")
    void ps256AssertionAccepted() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-03-A-PS256")
            .heading("TC-GW-03-A-PS256  PS256 client assertion accepted");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 200").isEqualTo(200);
            assertThat(resp.jsonBody().get("access_token")).isNotNull();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-03-A (ES256 explicit) --------------------------------------------
    @Test
    @Order(8)
    @DisplayName("TC-GW-03-A-ES256: ES256 client assertion accepted")
    void es256AssertionAccepted() throws Exception {
        final String assertion = ClientAssertionFactory.buildES256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-03-A-ES256")
            .heading("TC-GW-03-A-ES256  ES256 client assertion accepted");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 200").isEqualTo(200);
            assertThat(resp.jsonBody().get("access_token")).isNotNull();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-03-B -------------------------------------------------------------
    @Test
    @Order(9)
    @DisplayName("TC-GW-03-B: Token signature verifies against gateway JWKS")
    void signatureVerifiesAgainstGatewayJwks() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-03-B")
            .heading("TC-GW-03-B  Signature verifies against gateway JWKS");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final boolean ok = JwtDecoder.verifyAgainstJwks(at, TestConfig.gatewayJwksUrl());
            ev.line("Signature verified against " + TestConfig.gatewayJwksUrl() + ": " + ok);
            assertThat(ok).as("token signature verifies against GW JWKS").isTrue();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-03-C -------------------------------------------------------------
    @Test
    @Order(10)
    @DisplayName("TC-GW-03-C: Token signature does NOT verify against AIC JWKS")
    void signatureDoesNotVerifyAgainstAicJwks() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-03-C")
            .heading("TC-GW-03-C  Signature does NOT verify against AIC JWKS");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final boolean ok = JwtDecoder.verifyAgainstJwks(at, TestConfig.aicJwksUrl());
            ev.line("Signature verified against AIC JWKS: " + ok);
            assertThat(ok)
                .as("token signature must NOT verify against AIC JWKS (proves gateway re-signs)")
                .isFalse();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-05-A -------------------------------------------------------------
    @Test
    @Order(11)
    @DisplayName("TC-GW-05-A: Missing grant_type - rejected")
    void missingGrantType() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = GatewayHttpClient.form();
        // intentionally omit grant_type
        form.put("client_id", TestConfig.clientId());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.put("client_assertion", assertion);
        form.put("scope", TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-05-A")
            .heading("TC-GW-05-A  Missing grant_type - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 400").isEqualTo(400);
            assertThat(resp.jsonBody().get("error").asText()).isEqualTo("invalid_request");
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-05-B -------------------------------------------------------------
    @Test
    @Order(12)
    @DisplayName("TC-GW-05-B: Invalid client_id - rejected")
    void invalidClientId() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = GatewayHttpClient.form();
        form.put("grant_type", "client_credentials");
        form.put("client_id", "NotARegisteredClient_" + System.currentTimeMillis());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.put("client_assertion", assertion);
        form.put("scope", TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-05-B")
            .heading("TC-GW-05-B  Invalid client_id - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 4xx").isBetween(400, 499);
            assertThat(resp.jsonBody().has("error")).isTrue();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-05-C -------------------------------------------------------------
    @Test
    @Order(13)
    @DisplayName("TC-GW-05-C: Missing client_assertion - rejected")
    void missingClientAssertion() throws Exception {
        final Map<String, String> form = GatewayHttpClient.form();
        form.put("grant_type", "client_credentials");
        form.put("client_id", TestConfig.clientId());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        // intentionally omit client_assertion
        form.put("scope", TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-05-C")
            .heading("TC-GW-05-C  Missing client_assertion - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 400 or 401").isIn(400, 401);
            assertThat(resp.jsonBody().has("error")).isTrue();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-05-D -------------------------------------------------------------
    @Test
    @Order(14)
    @DisplayName("TC-GW-05-D: Wrong grant_type - rejected")
    void wrongGrantType() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());
        form.put("grant_type", "password");   // overwrite

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-05-D")
            .heading("TC-GW-05-D  Wrong grant_type - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 400").isEqualTo(400);
            assertThat(resp.jsonBody().get("error").asText())
                .as("error=unsupported_grant_type or invalid_grant")
                .isIn("unsupported_grant_type", "invalid_grant", "invalid_request");
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-05-E -------------------------------------------------------------
    @Test
    @Order(15)
    @DisplayName("TC-GW-05-E: Wrong client_assertion_type - rejected")
    void wrongClientAssertionType() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer");

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-05-E")
            .heading("TC-GW-05-E  Wrong client_assertion_type - rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).as("HTTP 4xx").isBetween(400, 499);
            assertThat(resp.jsonBody().has("error")).isTrue();
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-06-A -------------------------------------------------------------
    @Test
    @Order(16)
    @DisplayName("TC-GW-06-A: Valid scope preserved in token")
    void validScopePreserved() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope());

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-06-A")
            .heading("TC-GW-06-A  Valid scope preserved in token");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            assertThat(resp.statusCode()).isEqualTo(200);
            final String at = resp.jsonBody().get("access_token").asText();
            final JsonNode payload = JwtDecoder.decodePayload(at);
            final JsonNode scope = payload.get("scope");
            ev.line("scope claim: " + scope);

            // scope may be a string ("a b c") or an array (["a","b","c"])
            final String scopeStr = scope.isArray() ? scope.toString() : scope.asText();
            assertThat(scopeStr).contains(TestConfig.clientScope());
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-06-B -------------------------------------------------------------
    @Test
    @Order(17)
    @DisplayName("TC-GW-06-B: Unauthorized scope - no escalation")
    void unauthorizedScopeNoEscalation() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = tokenForm(assertion, TestConfig.clientScope() + " admin:write");

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-06-B")
            .heading("TC-GW-06-B  Unauthorized scope - no escalation");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            if (resp.statusCode() == 400) {
                // AIC rejects the request - preferred
                assertThat(resp.jsonBody().get("error").asText()).isEqualTo("invalid_scope");
            } else if (resp.statusCode() == 200) {
                // AIC issued the token but stripped the unauthorized scope - acceptable
                final String at = resp.jsonBody().get("access_token").asText();
                final JsonNode payload = JwtDecoder.decodePayload(at);
                final String scopeStr = payload.get("scope").toString();
                assertThat(scopeStr)
                    .as("admin:write must NOT be in the issued token")
                    .doesNotContain("admin:write");
            } else {
                throw new AssertionError("Unexpected status: " + resp.statusCode());
            }
        } finally {
            ev.save();
        }
    }

    // ---- TC-GW-06-C -------------------------------------------------------------
    @Test
    @Order(18)
    @DisplayName("TC-GW-06-C: No scope parameter - defaults applied or rejected")
    void noScopeParameter() throws Exception {
        final String assertion = ClientAssertionFactory.buildPS256Assertion(TestConfig.tokenAudience());
        final Map<String, String> form = GatewayHttpClient.form();
        form.put("grant_type", "client_credentials");
        form.put("client_id", TestConfig.clientId());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.put("client_assertion", assertion);
        // intentionally omit scope

        final EvidenceWriter ev = new EvidenceWriter("TC-GW-06-C")
            .heading("TC-GW-06-C  No scope parameter - defaults applied or rejected");

        final GatewayResponse resp = GatewayHttpClient.postForm(TestConfig.gatewayTokenUrl(), form);
        ev.response(resp);

        try {
            // Either rejected (400) OR issued with default scope (200)
            assertThat(resp.statusCode()).as("HTTP 200 or 4xx").isIn(200, 400, 401, 403);
            if (resp.statusCode() == 200) {
                final String at = resp.jsonBody().get("access_token").asText();
                final JsonNode payload = JwtDecoder.decodePayload(at);
                assertThat(payload.has("scope")).as("issued token should still have a scope claim").isTrue();
            }
        } finally {
            ev.save();
        }
    }

    // ===== helpers =====

    /** Build the standard token-request form body. */
    private static Map<String, String> tokenForm(final String assertion, final String scope) {
        final Map<String, String> form = GatewayHttpClient.form();
        form.put("grant_type", "client_credentials");
        form.put("client_id", TestConfig.clientId());
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.put("client_assertion", assertion);
        form.put("scope", scope);
        return form;
    }
}
