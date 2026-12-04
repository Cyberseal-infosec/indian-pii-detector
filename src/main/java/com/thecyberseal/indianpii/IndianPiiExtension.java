package com.thecyberseal.indianpii;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Indian PII Detector - flags Aadhaar, PAN, GSTIN, UPI IDs, Indian mobile numbers
 * and IFSC codes in HTTP responses.
 *
 * Works in Burp Suite Community (Proxy annotations + "Indian PII" tab) and adds
 * passive scanner issues in Burp Suite Professional.
 *
 * Author: TheCyberSeal - https://www.thecyberseal.com/
 */
public class IndianPiiExtension implements BurpExtension {

    static final String NAME = "Indian PII Detector";
    /** Skip very large bodies to keep the proxy fast. */
    static final int MAX_SCAN_BYTES = 5 * 1024 * 1024;

    private MontoyaApi api;
    private PiiTab tab;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);

        tab = new PiiTab(api);
        api.userInterface().registerSuiteTab("Indian PII", tab.getComponent());

        api.proxy().registerResponseHandler(new ProxyHandler());

        if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
            api.scanner().registerScanCheck(new PiiScanCheck());
            api.logging().logToOutput(NAME + ": passive scan check registered (Professional).");
        }

        api.extension().registerUnloadingHandler(() -> {
            if (tab != null) {
                tab.clear();
            }
            api.logging().logToOutput(NAME + " unloaded.");
        });

        api.logging().logToOutput(NAME + " loaded. By TheCyberSeal - https://www.thecyberseal.com/");
    }

    /** Returns true for responses worth scanning (skips images, fonts, media, huge bodies). */
    static boolean shouldScan(HttpResponse response) {
        if (response == null || response.body() == null) {
            return false;
        }
        int len = response.body().length();
        if (len == 0 || len > MAX_SCAN_BYTES) {
            return false;
        }
        String mime = response.inferredMimeType().name();
        return !(mime.startsWith("IMAGE") || mime.startsWith("FONT")
                || mime.startsWith("VIDEO") || mime.startsWith("SOUND"));
    }

    /** Builds a short note like "PII: Aadhaar x2, PAN x1". */
    static String summarise(List<PiiDetector.Finding> findings) {
        Set<PiiDetector.PiiType> types = new LinkedHashSet<>();
        for (PiiDetector.Finding f : findings) {
            types.add(f.type);
        }
        StringBuilder sb = new StringBuilder("PII: ");
        boolean first = true;
        for (PiiDetector.PiiType t : types) {
            long count = findings.stream().filter(f -> f.type == t).count();
            if (!first) {
                sb.append(", ");
            }
            sb.append(t.name()).append(" x").append(count);
            first = false;
        }
        return sb.toString();
    }

    private final class ProxyHandler implements ProxyResponseHandler {
        @Override
        public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
            try {
                if (!shouldScan(response)) {
                    return ProxyResponseReceivedAction.continueWith(response);
                }
                List<PiiDetector.Finding> findings = PiiDetector.scan(response.toString());
                if (findings.isEmpty()) {
                    return ProxyResponseReceivedAction.continueWith(response);
                }

                String url = response.initiatingRequest().url();
                tab.addFindings(url, findings);

                if (!tab.highlightEnabled()) {
                    return ProxyResponseReceivedAction.continueWith(response);
                }
                boolean strong = findings.stream().anyMatch(f -> f.type.strong);
                Annotations annotations = Annotations.annotations(
                        summarise(findings),
                        strong ? HighlightColor.RED : HighlightColor.ORANGE);
                return ProxyResponseReceivedAction.continueWith(response, annotations);
            } catch (Exception e) {
                api.logging().logToError(NAME + " error: " + e);
                return ProxyResponseReceivedAction.continueWith(response);
            }
        }

        @Override
        public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
            return ProxyResponseToBeSentAction.continueWith(response);
        }
    }

    /** Passive scan check, only registered in Burp Suite Professional. */
    private final class PiiScanCheck implements burp.api.montoya.scanner.ScanCheck {
        @Override
        public burp.api.montoya.scanner.AuditResult activeAudit(
                HttpRequestResponse baseRequestResponse,
                burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint auditInsertionPoint) {
            return burp.api.montoya.scanner.AuditResult.auditResult(List.of());
        }

        @Override
        public burp.api.montoya.scanner.AuditResult passiveAudit(HttpRequestResponse rr) {
            if (!rr.hasResponse() || !shouldScan(rr.response())) {
                return burp.api.montoya.scanner.AuditResult.auditResult(List.of());
            }
            List<PiiDetector.Finding> findings = PiiDetector.scan(rr.response().toString());
            if (findings.isEmpty()) {
                return burp.api.montoya.scanner.AuditResult.auditResult(List.of());
            }
            return burp.api.montoya.scanner.AuditResult.auditResult(
                    List.of(PiiIssues.build(rr, findings)));
        }

        @Override
        public burp.api.montoya.scanner.ConsolidationAction consolidateIssues(
                burp.api.montoya.scanner.audit.issues.AuditIssue newIssue,
                burp.api.montoya.scanner.audit.issues.AuditIssue existingIssue) {
            boolean same = newIssue.name().equals(existingIssue.name())
                    && newIssue.baseUrl().equals(existingIssue.baseUrl())
                    && newIssue.detail().equals(existingIssue.detail());
            return same
                    ? burp.api.montoya.scanner.ConsolidationAction.KEEP_EXISTING
                    : burp.api.montoya.scanner.ConsolidationAction.KEEP_BOTH;
        }
    }
}
