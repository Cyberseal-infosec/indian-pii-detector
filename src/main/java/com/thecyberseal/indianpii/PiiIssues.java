package com.thecyberseal.indianpii;

import burp.api.montoya.core.Marker;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.List;

/** Builds Burp scanner issues for Professional users. */
final class PiiIssues {

    private static final String BACKGROUND =
            "The application returned data that matches the format of Indian personal or "
            + "financial identifiers such as Aadhaar numbers, PAN, GSTIN, UPI IDs, mobile "
            + "numbers or IFSC codes. Aadhaar numbers are validated with the Verhoeff checksum "
            + "and GSTINs with their mod-36 check character to reduce false positives.<br><br>"
            + "Exposure of such data can breach the Digital Personal Data Protection (DPDP) Act, "
            + "2023, and the Aadhaar Act, 2016, and enables identity theft and fraud.";

    private static final String REMEDIATION =
            "Return personal identifiers only when the user is authorised to see them and the "
            + "feature needs them. Mask identifiers in responses (for example show only the last "
            + "four digits of an Aadhaar number), and check authorisation on every object to "
            + "prevent IDOR-style bulk exposure.";

    private PiiIssues() {
    }

    static AuditIssue build(HttpRequestResponse rr, List<PiiDetector.Finding> findings) {
        boolean strong = findings.stream().anyMatch(f -> f.type.strong);
        boolean critical = findings.stream().anyMatch(f ->
                f.type == PiiDetector.PiiType.AADHAAR || f.type == PiiDetector.PiiType.PAN);

        StringBuilder detail = new StringBuilder("The response contains the following Indian PII:<ul>");
        List<Marker> markers = new ArrayList<>();
        for (PiiDetector.Finding f : findings) {
            detail.append("<li><b>").append(f.type.label).append("</b>: ")
                  .append(escape(PiiDetector.mask(f.value))).append("</li>");
            markers.add(Marker.marker(f.start, f.end));
        }
        detail.append("</ul>Values are masked here; the full values are highlighted in the response.");

        return AuditIssue.auditIssue(
                "Indian PII disclosed in response",
                detail.toString(),
                REMEDIATION,
                rr.request().url(),
                critical ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.LOW,
                strong ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                BACKGROUND,
                null,
                AuditIssueSeverity.MEDIUM,
                rr.withResponseMarkers(markers));
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
