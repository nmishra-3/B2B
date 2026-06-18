package com.smbc.apac.b2b.gateway.handler;

import org.forgerock.http.Handler;
import org.forgerock.json.JsonValue;
import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Heaplet for JwksProxyHandler.
 *
 * Config (route JSON):
 *   aicJwksUrl       (string, required) — AIC's JWKS endpoint URL (HTTPS only)
 *   cacheTtlSeconds  (int,    optional) — cache TTL in seconds, defaults to 300
 *
 * Legacy keys (silently ignored with a warning, in case the old route file is reused):
 *   privateKeyPath, publicKeyPath, kid, keyProvider — v2.x gateway-key-build config
 */
public final class JwksProxyHandlerHeaplet extends GenericHeaplet {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwksProxyHandlerHeaplet.class);

    @Override
    public Object create() throws HeapException {
        JsonValue cfg = config;

        String aicJwksUrl = cfg.get("aicJwksUrl").required().asString();
        int cacheTtl      = cfg.get("cacheTtlSeconds").defaultTo(300).asInteger();

        // v2.x leftovers - warn and ignore
        for (String legacyKey : new String[]{ "privateKeyPath", "publicKeyPath", "kid", "keyProvider" }) {
            if (cfg.isDefined(legacyKey)) {
                LOGGER.warn("JwksProxyHandler v3.0: '{}' config is no longer used. "
                        + "Gateway proxies AIC's JWKS instead of building its own. "
                        + "Remove this key from the route JSON.", legacyKey);
            }
        }

        Handler handler = new JwksProxyHandler(aicJwksUrl, cacheTtl);
        LOGGER.info("JwksProxyHandler heaplet created: aicJwksUrl={} cacheTtlSeconds={}",
                aicJwksUrl, cacheTtl);
        return handler;
    }
}