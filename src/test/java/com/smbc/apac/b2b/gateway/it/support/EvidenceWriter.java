package com.smbc.apac.b2b.gateway.it.support;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;


public final class EvidenceWriter {

    private static final String SEPARATOR =
        "============================================================";

    private final String       testId;
    private final List<String> lines = new ArrayList<>();

    public EvidenceWriter(final String testId) {
        this.testId = testId;
    }

    public EvidenceWriter heading(final String title) {
        lines.add(SEPARATOR);
        lines.add(title);
        return this;
    }

    public EvidenceWriter line(final String s) {
        lines.add(s);
        return this;
    }

    public EvidenceWriter request(final String method, final String url, final String bearerToken) {
        lines.add("Request:");
        lines.add("  " + method + " " + url);
        lines.add("  Request Headers:");
        lines.add("    Authorization: " + (bearerToken != null ? "Bearer ***REDACTED***" : "(none)"));
        return this;
    }

    public EvidenceWriter response(final GatewayHttpClient.GatewayResponse r) {
        lines.add("Response:");
        lines.add("  HTTP " + r.statusCode());
        lines.add("  Response Headers:");
        for (final Map.Entry<String, List<String>> e : r.allHeaders().entrySet()) {
            for (final String v : e.getValue()) {
                lines.add("    " + e.getKey() + ": " + v);
            }
        }
        lines.add("  Response Body:");
        if (r.hasJsonBody()) {
            for (final String ln : r.jsonBody().toPrettyString().split("\n")) {
                lines.add("    " + ln);
            }
        } else if (r.body() != null && !r.body().isEmpty()) {
            lines.add("    " + r.body());
        }
        return this;
    }

    public EvidenceWriter check(final String name, final boolean passed) {
        lines.add((passed ? "PASS" : "FAIL") + ": " + name);
        return this;
    }

    public EvidenceWriter resultBanner(final boolean allPassed) {
        lines.add("Result: " + (allPassed ? "PASS" : "FAIL"));
        return this;
    }

    public Path save() throws IOException {
        final Path dir = Path.of(TestConfig.evidenceDir());
        Files.createDirectories(dir);
        final Path file = dir.resolve(testId + ".log");
        Files.writeString(file, String.join("\n", lines));
        return file;
    }
}
