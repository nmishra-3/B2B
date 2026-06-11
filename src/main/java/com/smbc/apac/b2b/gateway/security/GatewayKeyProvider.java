package com.smbc.apac.b2b.gateway.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class GatewayKeyProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(GatewayKeyProvider.class);

    private final String privateKeyPath;
    private final String publicKeyPath;
    private final String kid;

    private volatile PrivateKey privateKey;
    private volatile PublicKey publicKey;

    public GatewayKeyProvider(String privateKeyPath, String publicKeyPath, String kid) {
        this.privateKeyPath = Objects.requireNonNull(privateKeyPath, "privateKeyPath");
        this.publicKeyPath  = Objects.requireNonNull(publicKeyPath,  "publicKeyPath");
        this.kid            = Objects.requireNonNull(kid,            "kid");
        LOGGER.info("GatewayKeyProvider initialised - kid={} privateKeyPath={} publicKeyPath={}",
                kid, privateKeyPath, publicKeyPath);
    }


    public String getKid() {
        return kid;
    }


    public PrivateKey loadPrivateKey() {
        if (privateKey == null) {
            synchronized (this) {
                if (privateKey == null) {
                    LOGGER.info("Loading gateway private key from {} (kid={})", privateKeyPath, kid);
                    privateKey = readPkcs8PrivateKey(privateKeyPath);
                    LOGGER.info("Gateway private key loaded successfully from {} (kid={})",
                            privateKeyPath, kid);
                }
            }
        }
        return privateKey;
    }


    public PublicKey loadPublicKey() {
        if (publicKey == null) {
            synchronized (this) {
                if (publicKey == null) {
                    LOGGER.info("Loading gateway public key from {} (kid={})", publicKeyPath, kid);
                    publicKey = readX509PublicKey(publicKeyPath);
                    LOGGER.info("Gateway public key loaded successfully from {} (kid={})",
                            publicKeyPath, kid);
                }
            }
        }
        return publicKey;
    }


    private static PrivateKey readPkcs8PrivateKey(String path) {
        try {
            String pem = new String(Files.readAllBytes(Path.of(path)));
            byte[] der = decodePemBody(pem,
                    "-----BEGIN PRIVATE KEY-----",
                    "-----END PRIVATE KEY-----");
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            return KeyFactory.getInstance("RSA").generatePrivate(spec);
        } catch (IOException e) {
            LOGGER.error("Failed to read gateway private key file at path={} - cause: {} ({})",
                    path, e.getMessage(), e.getClass().getSimpleName(), e);
            throw new IllegalStateException(
                    "Failed to load gateway private key from " + path, e);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            LOGGER.error("Failed to parse gateway private key from path={} - cause: {} ({})",
                    path, e.getMessage(), e.getClass().getSimpleName(), e);
            throw new IllegalStateException(
                    "Failed to load gateway private key from " + path, e);
        }
    }

    private static PublicKey readX509PublicKey(String path) {
        try {
            String pem = new String(Files.readAllBytes(Path.of(path)));
            byte[] der = decodePemBody(pem,
                    "-----BEGIN PUBLIC KEY-----",
                    "-----END PUBLIC KEY-----");
            X509EncodedKeySpec spec = new X509EncodedKeySpec(der);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (IOException e) {
            LOGGER.error("Failed to read gateway public key file at path={} - cause: {} ({})",
                    path, e.getMessage(), e.getClass().getSimpleName(), e);
            throw new IllegalStateException(
                    "Failed to load gateway public key from " + path, e);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            LOGGER.error("Failed to parse gateway public key from path={} - cause: {} ({})",
                    path, e.getMessage(), e.getClass().getSimpleName(), e);
            throw new IllegalStateException(
                    "Failed to load gateway public key from " + path, e);
        }
    }

    private static byte[] decodePemBody(String pem, String beginMarker, String endMarker) {
        String body = pem
                .replace(beginMarker, "")
                .replace(endMarker, "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}
