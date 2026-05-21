package com.smbc.apac.b2b.gateway.handler;

import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;


public final class JwksHandlerHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {
        GatewayKeyProvider keyProvider = heap.resolve(
                config.get("keyProvider").required(),
                GatewayKeyProvider.class);
        return new JwksHandler(keyProvider);
    }
}
