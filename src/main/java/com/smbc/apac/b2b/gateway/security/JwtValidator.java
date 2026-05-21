package com.smbc.apac.b2b.gateway.security;

import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.util.Date;
import java.util.Objects;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class JwtValidator {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwtValidator.class);

    private final GatewayKeyProvider keyProvider;
    private final String expectedIssuer;

    public JwtValidator(GatewayKeyProvider keyProvider, String expectedIssuer) {
        this.keyProvider    = Objects.requireNonNull(keyProvider,    "keyProvider");
        this.expectedIssuer = Objects.requireNonNull(expectedIssuer, "expectedIssuer");
    }

   
    public ValidationResult validate(String jwt) {
        if (jwt == null || jwt.isEmpty()) {
            LOGGER.debug("Validation failed: empty token");
            return ValidationResult.inactive();
        }

        SignedJWT parsed;
        try {
            parsed = SignedJWT.parse(jwt);
        } catch (ParseException e) {
            LOGGER.debug("Validation failed: malformed JWT ({})", e.getMessage());
            return ValidationResult.inactive();
        }

       
        String kid = parsed.getHeader().getKeyID();
        if (!keyProvider.getKid().equals(kid)) {
            LOGGER.debug("Validation failed: kid mismatch (expected={}, got={})",
                    keyProvider.getKid(), kid);
            return ValidationResult.inactive();
        }

      
        try {
            JWSVerifier verifier = new RSASSAVerifier((RSAPublicKey) keyProvider.loadPublicKey());
            if (!parsed.verify(verifier)) {
                LOGGER.debug("Validation failed: signature verification failed");
                return ValidationResult.inactive();
            }
        } catch (JOSEException e) {
            LOGGER.warn("Validation failed: signature verifier error", e);
            return ValidationResult.inactive();
        }

       
        JWTClaimsSet claims;
        try {
            claims = parsed.getJWTClaimsSet();
        } catch (ParseException e) {
            LOGGER.debug("Validation failed: claims parse error");
            return ValidationResult.inactive();
        }

        Date now = new Date();
        Date exp = claims.getExpirationTime();
        if (exp == null || now.after(exp)) {
            LOGGER.debug("Validation failed: token expired (exp={}, now={})", exp, now);
            return ValidationResult.inactive();
        }

        Date nbf = claims.getNotBeforeTime();
        if (nbf != null && now.before(nbf)) {
            LOGGER.debug("Validation failed: not yet valid (nbf={}, now={})", nbf, now);
            return ValidationResult.inactive();
        }

        String iss = claims.getIssuer();
        if (!expectedIssuer.equals(iss)) {
            LOGGER.debug("Validation failed: issuer mismatch (expected={}, got={})",
                    expectedIssuer, iss);
            return ValidationResult.inactive();
        }

        LOGGER.debug("Token valid for sub={} jti={}", claims.getSubject(), claims.getJWTID());
        return ValidationResult.active(claims);
    }

   
    public static final class ValidationResult {
        private final boolean active;
        private final JWTClaimsSet claims;

        private ValidationResult(boolean active, JWTClaimsSet claims) {
            this.active = active;
            this.claims = claims;
        }

        public static ValidationResult active(JWTClaimsSet claims) {
            return new ValidationResult(true, claims);
        }

        public static ValidationResult inactive() {
            return new ValidationResult(false, null);
        }

        public boolean isActive() { return active; }
        public JWTClaimsSet getClaims() { return claims; }
    }
}
