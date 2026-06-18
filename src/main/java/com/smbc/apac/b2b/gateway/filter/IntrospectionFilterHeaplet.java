package com.smbc.apac.b2b.gateway.filter;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.forgerock.http.Filter;
import org.forgerock.json.JsonValue;
import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * IntrospectionFilterHeaplet v3.0 — AIC-delegating.
 *
 * Heaplet config (route JSON) — REQUIRED keys:
 *   allowedAudiences  : List of strings — audiences acceptable in client_assertion
 *   aicIntrospectUrl  : String          — AIC's introspect endpoint URL
 *
 * Heaplet config — REMOVED in v3.0:
 *   keyProvider      — gateway no longer validates JWTs locally
 *   gatewayIssuer    — gateway no longer issues; AIC is issuer
 *   policyEvaluator  — api_scopes come from AIC's introspect response now,
 *                      already populated by the AccessTokenModification script
 */
public final class IntrospectionFilterHeaplet extends GenericHeaplet {

    private static final Logger LOGGER = LoggerFactory.getLogger(IntrospectionFilterHeaplet.class);

    @Override
    public Object create() throws HeapException {
        JsonValue cfg = config;

        // allowedAudiences (required)
        List<String> auds = cfg.get("allowedAudiences").required().asList(String.class);
        if (auds == null || auds.isEmpty()) {
            throw new HeapException("IntrospectionFilter: allowedAudiences must be a non-empty list");
        }
        Set<String> allowed = Collections.unmodifiableSet(new HashSet<>(auds));

        // aicIntrospectUrl (required)
        String aicIntrospectUrl = cfg.get("aicIntrospectUrl").required().asString();

        // v2.x leftovers - warn and ignore
        for (String legacyKey : new String[]{ "keyProvider", "gatewayIssuer", "policyEvaluator" }) {
            if (cfg.isDefined(legacyKey)) {
                LOGGER.warn("IntrospectionFilter v3.0: '{}' config is no longer used. "
                        + "All introspection is delegated to AIC. Remove this key from the route JSON.",
                        legacyKey);
            }
        }

        Filter filter = new IntrospectionFilter(allowed, aicIntrospectUrl);
        LOGGER.info("IntrospectionFilter heaplet created: allowedAudiences={} aicIntrospectUrl={}",
                allowed, aicIntrospectUrl);
        return filter;
    }
}