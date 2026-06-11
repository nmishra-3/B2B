package com.smbc.apac.b2b.gateway.handler;

import java.security.interfaces.RSAPublicKey;
import java.util.Objects;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import com.smbc.apac.b2b.gateway.security.GatewayKeyProvider;

import org.forgerock.http.Handler;
import org.forgerock.http.protocol.Request;
import org.forgerock.http.protocol.Response;
import org.forgerock.http.protocol.Status;
import org.forgerock.services.context.Context;
import org.forgerock.util.promise.NeverThrowsException;
import org.forgerock.util.promise.Promise;
import org.forgerock.util.promise.Promises;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class JwksHandler implements Handler {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwksHandler.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final GatewayKeyProvider keyProvider;
    private volatile String cachedJwksJson;

    public JwksHandler(GatewayKeyProvider keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        LOGGER.info("JwksHandler initialised (kid={})", keyProvider.getKid());
    }

    @Override
    public Promise<Response, NeverThrowsException> handle(Context context, Request request) {
        LOGGER.info("JWKS request entry - method={} path={}",
                request.getMethod(), request.getUri().getPath());
        try {
            String jwks = buildJwksJson();
            Response response = new Response(Status.OK);
            response.getHeaders().add("Content-Type", "application/json");
            response.getHeaders().add("Cache-Control", "public, max-age=300");
            response.getEntity().setString(jwks);
            LOGGER.info("JWKS request served OK (kid={})", keyProvider.getKid());
            return Promises.newResultPromise(response);
        } catch (Exception e) {
            LOGGER.error("Failed to serve JWKS (kid={}) - cause: {}",
                    keyProvider.getKid(), e.getMessage(), e);
            Response error = new Response(Status.INTERNAL_SERVER_ERROR);
            error.getHeaders().add("Content-Type", "application/json");
            error.getEntity().setString("{\"error\":\"server_error\"}");
            return Promises.newResultPromise(error);
        }
    }

    private String buildJwksJson() throws Exception {
        if (cachedJwksJson == null) {
            synchronized (this) {
                if (cachedJwksJson == null) {
                    LOGGER.info("JWKS cache miss - building document (kid={})", keyProvider.getKid());
                    RSAPublicKey pub = (RSAPublicKey) keyProvider.loadPublicKey();
                    RSAKey jwk = new RSAKey.Builder(pub)
                            .keyID(keyProvider.getKid())
                            .keyUse(KeyUse.SIGNATURE)
                            .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                            .build();

                    JWKSet jwkSet = new JWKSet(jwk);
                    cachedJwksJson = jwkSet.toPublicJWKSet().toString();
                    LOGGER.info("Gateway JWKS document built and cached (kid={})", keyProvider.getKid());
                }
            }
        }
        return cachedJwksJson;
    }
}
