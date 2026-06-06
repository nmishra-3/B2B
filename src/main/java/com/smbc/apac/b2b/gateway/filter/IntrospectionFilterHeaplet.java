package com.smbc.apac.b2b.gateway.filter;

import java.util.LinkedHashSet;
import java.util.Set;

import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;
import com.smbc.apac.b2b.gateway.security.PolicyEvaluator;

import org.forgerock.json.JsonValue;
import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;

public final class IntrospectionFilterHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {

        final JsonValue audsJson = config.get("allowedAudiences").required();
        final Set<String> allowedAudiences = new LinkedHashSet<>();
        for (final JsonValue v : audsJson) {
            allowedAudiences.add(v.asString());
        }
        if (allowedAudiences.isEmpty()) {
            throw new HeapException("allowedAudiences must not be empty");
        }

        final String aicIntrospectUrl = config.get("aicIntrospectUrl").required().asString();
        final String gatewayIssuer    = config.get("gatewayIssuer").required().asString();

        final GatewayKeyProvider gatewayKeyProvider = config.get("gatewayKeyProvider")
                .required()
                .as(v -> heap.resolve(v, GatewayKeyProvider.class));

        final PolicyEvaluator policyEvaluator = config.get("policyEvaluator")
                .required()
                .as(v -> heap.resolve(v, PolicyEvaluator.class));

        return new IntrospectionFilter(allowedAudiences,
                aicIntrospectUrl,
                gatewayKeyProvider,
                gatewayIssuer,
                policyEvaluator);
    }
}