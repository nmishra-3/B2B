package com.smbc.apac.b2b.gateway.handler;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;
import com.smbc.apac.b2b.gateway.security.JwtValidator;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;


public final class IntrospectionHandlerHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {
        List<String> audList = config.get("allowedAudiences").required().asList(String.class);
        Set<String> allowedAudiences = new HashSet<>(audList);

        GatewayKeyProvider keyProvider = heap.resolve(
                config.get("keyProvider").required(),
                GatewayKeyProvider.class);

        String expectedIssuer = config.get("expectedIssuer").required().asString();

        JwtValidator validator = new JwtValidator(keyProvider, expectedIssuer);
        return new IntrospectionHandler(allowedAudiences, validator);
    }
}
