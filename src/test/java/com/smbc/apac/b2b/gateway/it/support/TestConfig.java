package com.smbc.apac.b2b.gateway.it.support;

public final class TestConfig {

    /** Realm segment used in the gateway URL path for caller-facing endpoints. */
    public static final String GATEWAY_REALM_PATH = "/oauth2/alpha";

    // ===== Gateway =====
    public static String gatewayHost()         { return env("GW_HOST", "http://localhost:8080"); }
    public static String gatewayTokenUrl()     { return gatewayHost() + GATEWAY_REALM_PATH + "/token"; }
    public static String gatewayJwksUrl()      { return env("GW_JWKS_URL", gatewayHost() + GATEWAY_REALM_PATH + "/jwks"); }
    public static String gatewayRevokeUrl()    { return gatewayHost() + GATEWAY_REALM_PATH + "/revoke"; }
    public static String gatewayIntrospectUrl(){ return gatewayHost() + GATEWAY_REALM_PATH + "/introspect"; }

    public static String gwKid()       { return env("GW_KID",       "apac-b2b-gateway-rs256-1"); }
    public static String gwIssuer()    { return env("GW_ISSUER",    "https://idp.smbc.com"); }
    public static String gwTokenAlg()  { return env("GW_TOKEN_ALG", "RS256"); }
    public static String gwTokenTyp()  { return env("GW_TOKEN_TYP", "at+jwt"); }

    // ===== Client (external) =====
    public static String tokenAudience()  { return env("TOKEN_AUDIENCE", "https://idp.smbc.com/oauth2/token"); }
    public static String clientId()       { return env("CLIENT_ID",      "ExternalBankingClient"); }
    public static String clientScope()    { return env("CLIENT_SCOPE",   "payment-services"); }
    public static String clientKid()      { return env("CLIENT_KID",     "rsa-ps256-1"); }
    public static String clientKeyPath()  {
        return env("CLIENT_KEY_PATH",
            "C:\\Users\\namit.mishra\\OneDrive - Accenture\\Desktop\\PingAIC\\rsa_priv.pem");
    }
    public static String clientEcKid()    { return env("CLIENT_EC_KID", "ec-p256-1"); }
    public static String clientEcKeyPath(){
        return env("CLIENT_EC_KEY_PATH",
            "C:\\Users\\namit.mishra\\OneDrive - Accenture\\Desktop\\PingAIC\\ec_priv.pem");
    }

    // ===== AIC =====
    public static String aicJwksUrl()    {
        return env("AIC_JWKS_URL",
            "https://openam-smbc-ase1-dev.id.forgerock.io/am/oauth2/realms/root/realms/alpha/connect/jwk_uri");
    }

    // ===== Service account (for lookup tests) =====
    public static String serviceAccountId()      { return env("SVC_ACCOUNT_ID", "08270a0c-81ce-45f2-84f1-3516b1cdb914"); }
    public static String serviceAccountJwkPath() {
        return env("SVC_JWK_PATH",
            "C:\\Users\\namit.mishra\\OneDrive - Accenture\\Desktop\\PingAIC\\service_account_AccountNumber_privateKey.jwk");
    }
    public static String aicTokenUrl()   { return env("AIC_TOKEN_URL", "https://openam-smbc-ase1-dev.id.forgerock.io/am/oauth2/access_token"); }
    public static String aicScope()      { return env("AIC_SCOPE",      "fr:am:*"); }
    public static String lookupRealm()   { return env("LOOKUP_REALM",   "alpha"); }
    public static String lookupClientId(){ return env("LOOKUP_CLIENT_ID","ExternalBankingClient"); }

    public static String lookupUrl(final String clientId) {
        return gatewayHost()
            + "/am/json/realms/root/realms/" + lookupRealm()
            + "/realm-config/agents/OAuth2Client/" + clientId;
    }

    // ===== Evidence =====
    public static String evidenceDir()   { return env("EVIDENCE_DIR", "./evidence"); }

    // ===== Helpers =====
    private static String env(final String name, final String defaultValue) {
        final String v = System.getenv(name);
        return (v != null && !v.isEmpty()) ? v : defaultValue;
    }

    private TestConfig() {
        // utility class
    }
}