package com.smbc.apac.b2b.gateway.it.support;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;


public final class ClientAssertionFactory {

  
    public static String buildPS256Assertion(final String audience) throws Exception {
        return buildPS256Assertion(audience, TestConfig.clientId(), TestConfig.clientKid(),
                                   TestConfig.clientKeyPath(), 300);
    }

    public static String buildPS256Assertion(final String audience,
                                              final String issSub,
                                              final String kid,
                                              final String keyPath,
                                              final long lifetimeSeconds) throws Exception {
        final RSAPrivateKey privateKey = loadRsaPrivateKey(keyPath);
        final Instant now = Instant.now();

        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(issSub)
            .subject(issSub)
            .audience(audience)
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(lifetimeSeconds)))
            .build();

        final SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.PS256)
                .type(JOSEObjectType.JWT)
                .keyID(kid)
                .build(),
            claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    /** Build an ES256-signed client_assertion. Equivalent to JS buildClientAssertionES256(). */
    public static String buildES256Assertion(final String audience) throws Exception {
        return buildES256Assertion(audience, TestConfig.clientId(), TestConfig.clientEcKid(),
                                   TestConfig.clientEcKeyPath(), 300);
    }

    public static String buildES256Assertion(final String audience,
                                              final String issSub,
                                              final String kid,
                                              final String keyPath,
                                              final long lifetimeSeconds) throws Exception {
        final ECPrivateKey privateKey = loadEcPrivateKey(keyPath);
        final Instant now = Instant.now();

        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(issSub)
            .subject(issSub)
            .audience(audience)
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(lifetimeSeconds)))
            .build();

        final SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(JOSEObjectType.JWT)
                .keyID(kid)
                .build(),
            claims);
        jwt.sign(new ECDSASigner(privateKey));
        return jwt.serialize();
    }

    /**
     * Build a PS256 assertion signed with a fresh throwaway RSA key.
     * Used for negative tests (TC-GW-01-B). The gateway/AIC should reject
     * this because the signing key is not registered against the client.
     */
    public static String buildAssertionWithWrongKey(final String audience) throws Exception {
        final java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        final java.security.KeyPair pair = gen.generateKeyPair();
        final RSAPrivateKey wrongKey = (RSAPrivateKey) pair.getPrivate();

        final Instant now = Instant.now();
        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(TestConfig.clientId())
            .subject(TestConfig.clientId())
            .audience(audience)
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(300)))
            .build();

        final SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.PS256)
                .type(JOSEObjectType.JWT)
                .keyID(TestConfig.clientKid())
                .build(),
            claims);
        jwt.sign(new RSASSASigner(wrongKey));
        return jwt.serialize();
    }

    // ===== PEM parsing helpers =====

    private static RSAPrivateKey loadRsaPrivateKey(final String pemPath) throws Exception {
        final byte[] der = readPkcs8Pem(pemPath);
        final KeyFactory kf = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static ECPrivateKey loadEcPrivateKey(final String pemPath) throws Exception {
        final byte[] der = readPkcs8Pem(pemPath);
        final KeyFactory kf = KeyFactory.getInstance("EC");
        return (ECPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /**
     * Read a PKCS#8 PEM file, strip the BEGIN/END markers and base64-decode.
     */
    private static byte[] readPkcs8Pem(final String pemPath) throws IOException {
        if (!Files.exists(Path.of(pemPath))) {
            throw new IllegalStateException("Private key not found at: " + pemPath
                + " (set env var to override)");
        }
        final String pem = Files.readString(Path.of(pemPath));
        final String body = pem
            .replaceAll("-----BEGIN [A-Z ]+-----", "")
            .replaceAll("-----END [A-Z ]+-----", "")
            .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(body);
    }

    private ClientAssertionFactory() {
        // utility class
    }
}
