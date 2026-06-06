package com.smbc.apac.b2b.gateway.security;

import java.time.Duration;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

public final class PolicyEvaluatorHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {

        String aicBaseUrl        = config.get("aicBaseUrl").required().asString();
        String policySetName     = config.get("policySetName").required().asString();
        String agentId           = config.get("agentId").required().asString();
        String agentPasswordEnvVar
                                 = config.get("agentPasswordEnvVar").defaultTo("AGENT_SECRET_PASSWORD").asString();
        String agentJourneyRealm = config.get("agentJourneyRealm").required().asString();
        String agentLoginJourney = config.get("agentLoginJourney").defaultTo("AgentLogin").asString();
        String policyEvalRealm   = config.get("policyEvalRealm").required().asString();
        String ssoCookieNameEnvVar
                                 = config.get("ssoCookieNameEnvVar").defaultTo("AIC_SSO_COOKIE_NAME").asString();

        long ssoCacheTtlSeconds    = Long.parseLong(
                config.get("ssoCacheTtlSeconds").defaultTo("3000").asString());
        long policyCacheTtlSeconds = Long.parseLong(
                config.get("policyCacheTtlSeconds").defaultTo("3600").asString());

        String agentPassword = System.getenv(agentPasswordEnvVar);
        if (agentPassword == null || agentPassword.isEmpty()) {
            throw new HeapException("env var " + agentPasswordEnvVar + " not set");
        }

        String ssoCookieName = System.getenv(ssoCookieNameEnvVar);
        if (ssoCookieName == null || ssoCookieName.isEmpty()) {
            throw new HeapException("env var " + ssoCookieNameEnvVar + " not set");
        }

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
}