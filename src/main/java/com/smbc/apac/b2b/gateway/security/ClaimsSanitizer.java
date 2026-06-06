package com.smbc.apac.b2b.gateway.security;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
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
            "auth_level",
            "auth_time",
            "user_id",
            "username",
            "api_scopes"
    );

    private final Set<String> strippedClaims;
    private final String      gatewayIssuer;

    public ClaimsSanitizer(String gatewayIssuer) {
        this(DEFAULT_STRIPPED_CLAIMS, gatewayIssuer);
    }

    public ClaimsSanitizer(Set<String> strippedClaims, String gatewayIssuer) {
        this.strippedClaims = (strippedClaims == null || strippedClaims.isEmpty())
                ? DEFAULT_STRIPPED_CLAIMS
                : Set.copyOf(strippedClaims);
        this.gatewayIssuer  = Objects.requireNonNull(gatewayIssuer);
    }

    public JWTClaimsSet sanitize(JWTClaimsSet original) {
        Objects.requireNonNull(original);

        Map<String, Object> kept = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : original.getClaims().entrySet()) {
            String name = entry.getKey();
            if (strippedClaims.contains(name)) continue;
            if ("iss".equals(name)) continue;
            kept.put(name, entry.getValue());
        }
        kept.put("iss", gatewayIssuer);

        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder();
        for (Map.Entry<String, Object> e : kept.entrySet()) {
            b.claim(e.getKey(), e.getValue());
        }
        return b.build();
    }
}