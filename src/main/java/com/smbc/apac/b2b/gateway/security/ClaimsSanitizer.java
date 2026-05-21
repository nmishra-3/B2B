package com.smbc.apac.b2b.gateway.security;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import com.nimbusds.jwt.JWTClaimsSet;


public final class ClaimsSanitizer {

   
    public static final Set<String> DEFAULT_STRIPPED_CLAIMS = Set.of(
            "cts",              
            "auditTrackingId",  
            "authGrantId",      
            "subname",          
            "tokenName",        
            "realm",            
            "expires_in",       
            "grant_type",       
            "nbf",              
            "auth_level",      
            "user_id",          
            "username"          
    );

    private final Set<String> strippedClaims;
    private final String gatewayIssuer;

    public ClaimsSanitizer(Set<String> strippedClaims, String gatewayIssuer) {
        this.strippedClaims = (strippedClaims == null) ? DEFAULT_STRIPPED_CLAIMS : Set.copyOf(strippedClaims);
        this.gatewayIssuer  = gatewayIssuer;
    }

    public ClaimsSanitizer(String gatewayIssuer) {
        this(DEFAULT_STRIPPED_CLAIMS, gatewayIssuer);
    }


    public JWTClaimsSet sanitize(JWTClaimsSet original) {
        Map<String, Object> claims = new HashMap<>(original.getClaims());

      
        for (String c : strippedClaims) {
            claims.remove(c);
        }

    
        claims.put("iss", gatewayIssuer);

       
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        for (Map.Entry<String, Object> e : claims.entrySet()) {
            builder.claim(e.getKey(), e.getValue());
        }
        return builder.build();
    }
}
