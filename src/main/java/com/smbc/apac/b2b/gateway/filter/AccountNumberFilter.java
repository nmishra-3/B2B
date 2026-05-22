package com.smbc.apac.b2b.gateway.filter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.forgerock.http.Filter;
import org.forgerock.http.Handler;
import org.forgerock.http.protocol.Headers;
import org.forgerock.http.protocol.Request;
import org.forgerock.http.protocol.Response;
import org.forgerock.http.protocol.Status;
import org.forgerock.services.context.Context;
import org.forgerock.util.promise.NeverThrowsException;
import org.forgerock.util.promise.Promise;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Filter that fronts AIC's OAuth2 Client admin endpoint and reshapes the
 * response so that only the AccountNumber custom property leaves the gateway.
 *
 * Pre-forward request handling:
 *   - Strips inbound Host header (was "localhost:8080" from the caller).
 *     AIC routes requests to tenants based on Host - the wrong Host causes
 *     a "Realm not found" 400 from AIC. PingGateway's ReverseProxyHandler
 *     will set Host correctly from baseURI when the inbound header is absent.
 *   - Injects Accept-API-Version: resource=1.0 if absent (AIC CREST contract).
 *
 * Response handling:
 *   - On 2xx: walks advancedOAuth2ClientConfig.customProperties.value[]
 *     looking for "AccountNumber : VALUE" (whitespace-tolerant) and returns
 *     {"AccountNumber":"VALUE"}. Everything else from AIC is dropped.
 *   - On non-2xx: status preserved, body replaced with {"error":"upstream_error"}.
 *   - On malformed/missing AccountNumber: appropriate error envelope.
 */
public final class AccountNumberFilter implements Filter {

    private static final Logger LOG = LoggerFactory.getLogger(AccountNumberFilter.class);

    private static final String HOST_HEADER               = "Host";
    private static final String ACCEPT_API_VERSION_HEADER = "Accept-API-Version";
    private static final String ACCEPT_API_VERSION_VALUE  = "resource=1.0";

    private static final String ACCOUNT_NUMBER_KEY = "AccountNumber";

    /** "AccountNumber" + optional whitespace + ":" + optional whitespace + value */
    private static final Pattern ACCOUNT_NUMBER_PATTERN =
            Pattern.compile("^AccountNumber\\s*:\\s*(.*)$");

    private static final String PATH_ADVANCED     = "advancedOAuth2ClientConfig";
    private static final String PATH_CUSTOM_PROPS = "customProperties";
    private static final String PATH_VALUE        = "value";

    @Override
    public Promise<Response, NeverThrowsException> filter(final Context context,
                                                          final Request request,
                                                          final Handler next) {

        stripInboundHostHeader(request);
        ensureAcceptApiVersionHeader(request);

        return next.handle(context, request)
                   .then(AccountNumberFilter::shapeResponse);
    }

    /**
     * Remove the inbound Host header so PingGateway's ReverseProxyHandler will
     * set it from the upstream baseURI. Without this, AIC sees Host:localhost
     * (or whatever the gateway was called on) and returns "Realm not found"
     * because it routes tenants by Host.
     */
    private static void stripInboundHostHeader(final Request request) {
        final Headers headers = request.getHeaders();
        if (headers.get(HOST_HEADER) != null) {
            LOG.debug("Stripping inbound Host header so upstream is set correctly");
            headers.remove(HOST_HEADER);
        }
    }

    private static void ensureAcceptApiVersionHeader(final Request request) {
        final Headers headers = request.getHeaders();
        if (headers.get(ACCEPT_API_VERSION_HEADER) == null) {
            headers.put(ACCEPT_API_VERSION_HEADER, ACCEPT_API_VERSION_VALUE);
            LOG.debug("Injected {} header on upstream request", ACCEPT_API_VERSION_HEADER);
        }
    }

    static Response shapeResponse(final Response upstream) {
        final Status status = upstream.getStatus();

        if (!status.isSuccessful()) {
            LOG.info("Upstream AIC returned non-success status {} - returning sanitised error",
                     status.getCode());
            return errorResponse(status, "upstream_error");
        }

        final Object parsed;
        try {
            parsed = upstream.getEntity().getJson();
        } catch (IOException e) {
            LOG.warn("Failed to parse upstream response as JSON", e);
            return errorResponse(Status.BAD_GATEWAY, "upstream_invalid_response");
        }

        if (!(parsed instanceof Map)) {
            LOG.warn("Upstream response was not a JSON object (was {})",
                     parsed == null ? "null" : parsed.getClass().getSimpleName());
            return errorResponse(Status.BAD_GATEWAY, "upstream_invalid_response");
        }

        @SuppressWarnings("unchecked")
        final Map<String, Object> root = (Map<String, Object>) parsed;

        final ExtractResult result = extractAccountNumber(root);
        switch (result.outcome) {
            case FOUND:
                return okResponse(result.value);
            case MISSING:
                LOG.info("AccountNumber not found in upstream client config");
                return errorResponse(Status.NOT_FOUND, "account_number_not_configured");
            case MALFORMED:
            default:
                LOG.warn("AccountNumber entry present but value is empty or malformed");
                return errorResponse(Status.BAD_GATEWAY, "account_number_malformed");
        }
    }

    static ExtractResult extractAccountNumber(final Map<String, Object> root) {
        final Object advanced = root.get(PATH_ADVANCED);
        if (!(advanced instanceof Map)) {
            return ExtractResult.missing();
        }

        @SuppressWarnings("unchecked")
        final Object customProps = ((Map<String, Object>) advanced).get(PATH_CUSTOM_PROPS);
        if (!(customProps instanceof Map)) {
            return ExtractResult.missing();
        }

        @SuppressWarnings("unchecked")
        final Object values = ((Map<String, Object>) customProps).get(PATH_VALUE);
        if (!(values instanceof List)) {
            return ExtractResult.missing();
        }

        for (Object entry : (List<?>) values) {
            if (!(entry instanceof String)) {
                continue;
            }
            final String text = (String) entry;
            final Matcher m = ACCOUNT_NUMBER_PATTERN.matcher(text);
            if (!m.matches()) {
                continue;
            }
            final String raw = m.group(1).trim();
            if (raw.isEmpty()) {
                return ExtractResult.malformed();
            }
            return ExtractResult.found(raw);
        }
        return ExtractResult.missing();
    }

    private static Response okResponse(final String accountNumber) {
        final Map<String, Object> body = new LinkedHashMap<>();
        body.put(ACCOUNT_NUMBER_KEY, accountNumber);
        return jsonResponse(Status.OK, body);
    }

    private static Response errorResponse(final Status status, final String errorCode) {
        final Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", errorCode);
        return jsonResponse(status, body);
    }

    private static Response jsonResponse(final Status status, final Map<String, Object> body) {
        final Response r = new Response(status);
        r.getHeaders().put("Content-Type", "application/json");
        r.getHeaders().put("Cache-Control", "no-store");
        r.getHeaders().put("Pragma", "no-cache");
        r.getEntity().setJson(body);
        return r;
    }

    static final class ExtractResult {
        enum Outcome { FOUND, MISSING, MALFORMED }

        final Outcome outcome;
        final String value;

        private ExtractResult(final Outcome outcome, final String value) {
            this.outcome = outcome;
            this.value = value;
        }
        static ExtractResult found(final String value)  { return new ExtractResult(Outcome.FOUND, value); }
        static ExtractResult missing()                  { return new ExtractResult(Outcome.MISSING, null); }
        static ExtractResult malformed()                { return new ExtractResult(Outcome.MALFORMED, null); }
    }
}