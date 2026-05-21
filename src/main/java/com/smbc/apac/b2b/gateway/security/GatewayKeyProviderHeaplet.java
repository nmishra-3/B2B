package com.smbc.apac.b2b.gateway.security;

import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;


public final class GatewayKeyProviderHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {
        String privPath = config.get("privateKeyPath").required().asString();
        String pubPath  = config.get("publicKeyPath").required().asString();
        String kid      = config.get("kid").required().asString();
        return new GatewayKeyProvider(privPath, pubPath, kid);
    }
}
