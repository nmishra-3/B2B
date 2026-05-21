package com.smbc.apac.b2b.gateway.filter;

import java.util.LinkedHashSet;
import java.util.Set;

import com.smbc.apac.b2b.gateway.security.ClaimsSanitizer;
import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;
import com.smbc.apac.b2b.gateway.security.JwtSigner;

import org.forgerock.json.JsonValue;
import org.forgerock.openig.heap.GenericHeaplet;
import org.forgerock.openig.heap.HeapException;


public final class TokenIssuanceFilterHeaplet extends GenericHeaplet {

    @Override
    public Object create() throws HeapException {

        
        JsonValue audsJson = config.get("allowedAudiences").required();
        Set<String> allowedAudiences = new LinkedHashSet<>();
        for (JsonValue v : audsJson) {
            allowedAudiences.add(v.asString());
        }
        if (allowedAudiences.isEmpty()) {
            throw new HeapException("allowedAudiences must not be empty");
        }

      
        String gatewayIssuer = config.get("gatewayIssuer").required().asString();

      
        String aicTokenUrl = config.get("aicTokenUrl").required().asString();

    
        GatewayKeyProvider keyProvider = heap.resolve(
                config.get("keyProvider").required(),
                GatewayKeyProvider.class);

       
        ClaimsSanitizer sanitizer = new ClaimsSanitizer(gatewayIssuer);
        JwtSigner       jwtSigner = new JwtSigner(keyProvider);

        return new TokenIssuanceFilter(
                allowedAudiences,
                sanitizer,
                jwtSigner,
                aicTokenUrl
        );
    }
}