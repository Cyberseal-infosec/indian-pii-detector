package com.thecyberseal.indianpii;

import java.util.List;

/** Dependency-free tests: run with `gradle test` or directly with java. */
public class PiiDetectorTest {

    private static int failures = 0;

    public static void main(String[] args) {
        // Build a valid Aadhaar-format number from its Verhoeff check digit.
        String base = "23456789012";
        String aadhaar = base + PiiDetector.verhoeffCheckDigit(base);
        String spaced = aadhaar.substring(0, 4) + " " + aadhaar.substring(4, 8) + " " + aadhaar.substring(8);
        String badAadhaar = base + ((PiiDetector.verhoeffCheckDigit(base) + 1) % 10);

        String gst14 = "27AAPFU0939F1Z";
        String gstin = gst14 + PiiDetector.gstinCheckChar(gst14);
        char wrong = gstin.charAt(14) == 'A' ? 'B' : 'A';
        String badGstin = gst14 + wrong;

        check("verhoeff valid", PiiDetector.verhoeffValid(aadhaar));
        check("verhoeff invalid", !PiiDetector.verhoeffValid(badAadhaar));

        check("aadhaar plain", has(PiiDetector.scan("{\"uid\":\"" + aadhaar + "\"}"), PiiDetector.PiiType.AADHAAR));
        check("aadhaar spaced", has(PiiDetector.scan("Aadhaar: " + spaced), PiiDetector.PiiType.AADHAAR));
        check("aadhaar bad checksum ignored", !has(PiiDetector.scan(badAadhaar), PiiDetector.PiiType.AADHAAR));
        check("aadhaar inside longer number ignored",
                !has(PiiDetector.scan("1" + aadhaar + "9"), PiiDetector.PiiType.AADHAAR));
        check("aadhaar not also reported as mobile",
                !has(PiiDetector.scan(aadhaar), PiiDetector.PiiType.MOBILE));

        check("pan", has(PiiDetector.scan("pan=ABCPE1234F&x=1"), PiiDetector.PiiType.PAN));
        check("pan lowercase ignored", !has(PiiDetector.scan("abcpe1234f"), PiiDetector.PiiType.PAN));

        check("gstin", has(PiiDetector.scan("GST " + gstin), PiiDetector.PiiType.GSTIN));
        check("gstin bad checksum ignored", !has(PiiDetector.scan(badGstin), PiiDetector.PiiType.GSTIN));
        check("pan inside gstin not double reported", !has(PiiDetector.scan(gstin), PiiDetector.PiiType.PAN));

        check("upi", has(PiiDetector.scan("pay to ramesh.k@okaxis now"), PiiDetector.PiiType.UPI));
        check("upi ybl", has(PiiDetector.scan("\"vpa\":\"9876543210@ybl\""), PiiDetector.PiiType.UPI));
        check("email not upi", !has(PiiDetector.scan("mail me at ramesh@gmail.com"), PiiDetector.PiiType.UPI));
        check("email domain like upi.com not upi",
                !has(PiiDetector.scan("x@upi.com"), PiiDetector.PiiType.UPI));

        check("mobile +91", has(PiiDetector.scan("call +91 9876543210"), PiiDetector.PiiType.MOBILE));
        check("mobile plain", has(PiiDetector.scan("\"phone\":\"9876543210\""), PiiDetector.PiiType.MOBILE));
        check("mobile starting 5 ignored", !has(PiiDetector.scan("5876543210"), PiiDetector.PiiType.MOBILE));
        check("all-same digits ignored", !has(PiiDetector.scan("9999999999"), PiiDetector.PiiType.MOBILE));
        check("timestamp ignored", !has(PiiDetector.scan("ts=1733300000123"), PiiDetector.PiiType.MOBILE));

        check("ifsc", has(PiiDetector.scan("ifsc: SBIN0001234"), PiiDetector.PiiType.IFSC));
        check("ifsc wrong 5th char ignored", !has(PiiDetector.scan("SBIN1001234"), PiiDetector.PiiType.IFSC));

        check("mask aadhaar", PiiDetector.mask(spaced).endsWith(aadhaar.substring(8)) && PiiDetector.mask(spaced).startsWith("**** "));

        System.out.println(failures == 0 ? "ALL TESTS PASSED" : failures + " TEST(S) FAILED");
        if (failures > 0) {
            System.exit(1);
        }
    }

    private static boolean has(List<PiiDetector.Finding> findings, PiiDetector.PiiType type) {
        return findings.stream().anyMatch(f -> f.type == type);
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "PASS  " : "FAIL  ") + name);
        if (!ok) {
            failures++;
        }
    }
}
