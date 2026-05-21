package com.smbc.apac.b2b.gateway.error;

import java.util.Map;


public final class ErrorMasker {

  
    public enum MaskedError {
        INVALID_CLIENT(401, "invalid_client", "Client authentication failed"),
        INVALID_REQUEST(400, "invalid_request", "The request is missing a required parameter"),
        INVALID_GRANT(400, "invalid_grant", "The provided authorization grant is invalid"),
        INVALID_SCOPE(400, "invalid_scope", "The requested scope is invalid or unknown"),
        INVALID_TOKEN(401, "invalid_token", "The access token is invalid or expired"),
        UNAUTHORIZED_CLIENT(401, "unauthorized_client", "The client is not authorized to request a token"),
        UNSUPPORTED_GRANT_TYPE(400, "unsupported_grant_type", "The grant type is not supported"),
        SERVER_ERROR(500, "server_error", "An error occurred processing your request");

        private final int status;
        private final String code;
        private final String description;

        MaskedError(int status, String code, String description) {
            this.status = status;
            this.code = code;
            this.description = description;
        }

        public int status() { return status; }
        public String code() { return code; }
        public String description() { return description; }
    }

  
    private static final Map<String, MaskedError> AIC_ERROR_MAP = Map.of(
            "invalid_client",         MaskedError.INVALID_CLIENT,
            "invalid_request",        MaskedError.INVALID_REQUEST,
            "invalid_grant",          MaskedError.INVALID_GRANT,
            "invalid_scope",          MaskedError.INVALID_SCOPE,
            "invalid_token",          MaskedError.INVALID_TOKEN,
            "unauthorized_client",    MaskedError.UNAUTHORIZED_CLIENT,
            "unsupported_grant_type", MaskedError.UNSUPPORTED_GRANT_TYPE
    );

    private ErrorMasker() {} // utility class

  
    public static MaskedError mask(String aicErrorCode) {
        if (aicErrorCode == null) return MaskedError.SERVER_ERROR;
        return AIC_ERROR_MAP.getOrDefault(aicErrorCode, MaskedError.SERVER_ERROR);
    }
}
