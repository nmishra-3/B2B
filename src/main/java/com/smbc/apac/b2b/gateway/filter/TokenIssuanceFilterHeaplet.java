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


public final class TokenIssuanceFilterHeaplet extends GenericHeaplet {

    private static final Logger LOGGER = LoggerFactory.getLogger(TokenIssuanceFilterHeaplet.class);

    @Override
    public Object create() throws HeapException {
        JsonValue cfg = config;

        // allowedAudiences (required)
        List<String> auds = cfg.get("allowedAudiences").required().asList(String.class);
        if (auds == null || auds.isEmpty()) {
            throw new HeapException("TokenIssuanceFilter: allowedAudiences must be a non-empty list");
        }
        Set<String> allowed = Collections.unmodifiableSet(new HashSet<>(auds));

        // aicTokenUrl (required)
        String aicTokenUrl = cfg.get("aicTokenUrl").required().asString();

        // v2.x leftovers - warn and ignore
        if (cfg.isDefined("keyProvider")) {
            LOGGER.warn("TokenIssuanceFilter v3.0: 'keyProvider' config is no longer used. "
                    + "Gateway does not re-sign tokens. Remove this key from the route JSON.");
        }
        if (cfg.isDefined("gatewayIssuer")) {
            LOGGER.warn("TokenIssuanceFilter v3.0: 'gatewayIssuer' config is no longer used. "
                    + "AIC sets the iss claim via its OAuth2 Provider Issuer config. "
                    + "Remove this key from the route JSON.");
        }

        Filter filter = new TokenIssuanceFilter(allowed, aicTokenUrl);
        LOGGER.info("TokenIssuanceFilter heaplet created: allowedAudiences={} aicTokenUrl={}", allowed, aicTokenUrl);
        return filter;
    }
}