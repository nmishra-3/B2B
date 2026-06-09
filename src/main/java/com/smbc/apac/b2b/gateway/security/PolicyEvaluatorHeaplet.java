package com.smbc.apac.b2b.gateway.security;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

public final class PolicyEvaluatorHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {

        String aicBaseUrl        = config.get("aicBaseUrl").required().asString();
        String policySetName     = config.get("policySetName").required().asString();
        String agentId           = config.get("agentId").required().asString();
        String agentPasswordB64  = config.get("agentPassword").required().asString();
        String agentJourneyRealm = config.get("agentJourneyRealm").required().asString();
        String agentLoginJourney = config.get("agentLoginJourney").defaultTo("AgentLogin").asString();
        String policyEvalRealm   = config.get("policyEvalRealm").required().asString();
        String ssoCookieNameB64  = config.get("ssoCookieName").required().asString();

        long ssoCacheTtlSeconds    = Long.parseLong(
                config.get("ssoCacheTtlSeconds").defaultTo("3000").asString());
        long policyCacheTtlSeconds = Long.parseLong(
                config.get("policyCacheTtlSeconds").defaultTo("3600").asString());

        String agentPassword = decodeBase64Value(agentPasswordB64, "agentPassword");
        String ssoCookieName = decodeBase64Value(ssoCookieNameB64, "ssoCookieName");

        return new PolicyEvaluator(
                aicBaseUrl,
                policySetName,
                agentId,
                agentPassword,
                agentJourneyRealm,
                agentLoginJourney,
                policyEvalRealm,
                ssoCookieName,
                Duration.ofSeconds(ssoCacheTtlSeconds),
                Duration.ofSeconds(policyCacheTtlSeconds)
        );
    }

    static String decodeBase64Value(String b64, String fieldName) throws HeapException {
        if (b64 == null || b64.isBlank()) {
            throw new HeapException(fieldName + " is missing");
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(b64);
            if (decoded.length == 0) {
                throw new HeapException(fieldName + " decodes to empty");
            }
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new HeapException(fieldName + " is not valid base64", e);
        }
    }
}