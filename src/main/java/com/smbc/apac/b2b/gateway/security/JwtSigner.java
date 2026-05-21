package com.smbc.apac.b2b.gateway.security;

import java.security.interfaces.RSAPrivateKey;
import java.text.ParseException;
import java.util.Date;
import java.util.Objects;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class JwtSigner {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwtSigner.class);

    private final GatewayKeyProvider keyProvider;

    public JwtSigner(GatewayKeyProvider keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
    }

    
    public String sign(JWTClaimsSet claims) throws JwtSigningException {
        Objects.requireNonNull(claims, "claims");

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(com.nimbusds.jose.JOSEObjectType.JWT)
                .keyID(keyProvider.getKid())
                .build();

        SignedJWT jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(new RSASSASigner((RSAPrivateKey) keyProvider.loadPrivateKey()));
            String serialised = jwt.serialize();
            LOGGER.debug("Signed JWT for sub={} jti={} exp={}",
                    claims.getSubject(), claims.getJWTID(), claims.getExpirationTime());
            return serialised;
        } catch (JOSEException e) {
            throw new JwtSigningException("Failed to sign JWT", e);
        }
    }

   
    public JWTClaimsSet parseClaimsWithoutVerifying(String jwt) throws JwtSigningException {
        try {
            return SignedJWT.parse(jwt).getJWTClaimsSet();
        } catch (ParseException e) {
            throw new JwtSigningException("Failed to parse JWT", e);
        }
    }

  
    public static Date secondsFromNow(long seconds) {
        return new Date(System.currentTimeMillis() + (seconds * 1000));
    }

  
    public static final class JwtSigningException extends Exception {
        private static final long serialVersionUID = 1L;
        public JwtSigningException(String message, Throwable cause) { super(message, cause); }
    }
}
