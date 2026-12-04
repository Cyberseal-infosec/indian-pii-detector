package com.thecyberseal.indianpii;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java detection engine for Indian PII. Has no Burp dependency so it can be
 * unit-tested on its own.
 */
public final class PiiDetector {

    public enum PiiType {
        AADHAAR("Aadhaar number", true),
        PAN("PAN (Permanent Account Number)", true),
        GSTIN("GSTIN", true),
        UPI("UPI ID", true),
        MOBILE("Indian mobile number", false),
        IFSC("IFSC code", false);

        public final String label;
        /** true = checksum/format strong enough to report as "Firm" confidence. */
        public final boolean strong;

        PiiType(String label, boolean strong) {
            this.label = label;
            this.strong = strong;
        }
    }

    public static final class Finding {
        public final PiiType type;
        public final String value;
        public final int start;
        public final int end;

        Finding(PiiType type, String value, int start, int end) {
            this.type = type;
            this.value = value;
            this.start = start;
            this.end = end;
        }

        @Override
        public String toString() {
            return type + ":" + value + "@" + start;
        }
    }

    // Aadhaar: 12 digits, first digit 2-9, optional space/hyphen grouping 4-4-4.
    private static final Pattern AADHAAR = Pattern.compile(
            "(?<![\\d])([2-9]\\d{3})([ -]?)(\\d{4})\\2(\\d{4})(?![\\d])");

    // PAN: AAAAA9999A, 4th char is holder type.
    private static final Pattern PAN = Pattern.compile(
            "(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPTK][A-Z]\\d{4}[A-Z](?![A-Za-z0-9])");

    // GSTIN: 2-digit state + PAN + entity + 'Z' + checksum.
    private static final Pattern GSTIN = Pattern.compile(
            "(?<![A-Za-z0-9])\\d{2}[A-Z]{5}\\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])");

    // UPI: handle@psp, restricted to known PSP handles so normal emails are not flagged.
    private static final String UPI_HANDLES =
            "okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|pthdfc|ptsbi|ptyes|ptaxis|"
            + "apl|yapl|rapl|upi|axisbank|icici|hdfcbank|sbi|kotak|kbl|indus|federal|fbl|"
            + "idfcbank|idfcfirst|aubank|rbl|yesbank|yesbankltd|barodampay|pnb|unionbank|"
            + "cnrb|boi|cbin|ikwik|freecharge|jupiteraxis|waaxis|wahdfcbank|waicici|wasbi|"
            + "slc|superyes|naviaxis|abfspay|airtel|jio|postbank|dbs|hsbc|sc|citi";
    private static final Pattern UPI = Pattern.compile(
            "(?<![A-Za-z0-9._-])[A-Za-z0-9._-]{2,64}@(?:" + UPI_HANDLES + ")(?![A-Za-z0-9.-])",
            Pattern.CASE_INSENSITIVE);

    // Indian mobile: optional +91 / 91 / 0 prefix, then 10 digits starting 6-9.
    private static final Pattern MOBILE = Pattern.compile(
            "(?<![\\d+])(?:\\+91[ -]?|91[ -]?|0)?([6-9]\\d{9})(?![\\d])");

    // IFSC: 4 letters, '0', 6 alphanumerics.
    private static final Pattern IFSC = Pattern.compile(
            "(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])");

    private PiiDetector() {
    }

    public static List<Finding> scan(String text) {
        List<Finding> out = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return out;
        }

        Matcher m = AADHAAR.matcher(text);
        while (m.find()) {
            String digits = m.group(1) + m.group(3) + m.group(4);
            if (verhoeffValid(digits) && !allSameDigit(digits)) {
                out.add(new Finding(PiiType.AADHAAR, m.group(), m.start(), m.end()));
            }
        }

        m = GSTIN.matcher(text);
        while (m.find()) {
            if (gstinValid(m.group())) {
                out.add(new Finding(PiiType.GSTIN, m.group(), m.start(), m.end()));
            }
        }

        m = PAN.matcher(text);
        while (m.find()) {
            out.add(new Finding(PiiType.PAN, m.group(), m.start(), m.end()));
        }

        m = UPI.matcher(text);
        while (m.find()) {
            out.add(new Finding(PiiType.UPI, m.group(), m.start(), m.end()));
        }

        m = IFSC.matcher(text);
        while (m.find()) {
            out.add(new Finding(PiiType.IFSC, m.group(), m.start(), m.end()));
        }

        m = MOBILE.matcher(text);
        while (m.find()) {
            String num = m.group(1);
            if (allSameDigit(num) || overlaps(out, m.start(), m.end())) {
                continue;
            }
            out.add(new Finding(PiiType.MOBILE, m.group(), m.start(), m.end()));
        }

        return out;
    }

    private static boolean overlaps(List<Finding> found, int start, int end) {
        for (Finding f : found) {
            if (start < f.end && f.start < end) {
                return true;
            }
        }
        return false;
    }

    private static boolean allSameDigit(String s) {
        for (int i = 1; i < s.length(); i++) {
            if (s.charAt(i) != s.charAt(0)) {
                return false;
            }
        }
        return true;
    }

    // ---- Verhoeff checksum (used by UIDAI for Aadhaar) ----
    private static final int[][] D = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
            {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
            {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
            {4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
            {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
            {6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
            {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
            {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
            {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}};
    private static final int[][] P = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
            {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
            {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
            {9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
            {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
            {2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
            {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}};
    private static final int[] INV = {0, 4, 3, 2, 1, 5, 6, 7, 8, 9};

    public static boolean verhoeffValid(String digits) {
        int c = 0;
        int len = digits.length();
        for (int i = 0; i < len; i++) {
            int d = digits.charAt(len - 1 - i) - '0';
            if (d < 0 || d > 9) {
                return false;
            }
            c = D[c][P[i % 8][d]];
        }
        return c == 0;
    }

    /** Computes the Verhoeff check digit for a number (used for generating test data). */
    public static int verhoeffCheckDigit(String digits) {
        int c = 0;
        int len = digits.length();
        for (int i = 0; i < len; i++) {
            int d = digits.charAt(len - 1 - i) - '0';
            c = D[c][P[(i + 1) % 8][d]];
        }
        return INV[c];
    }

    // ---- GSTIN checksum (mod 36) ----
    private static final String GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    public static char gstinCheckChar(String first14) {
        int sum = 0;
        for (int i = 0; i < 14; i++) {
            int val = GST_CHARS.indexOf(first14.charAt(i));
            int prod = val * ((i % 2 == 0) ? 1 : 2);
            sum += (prod / 36) + (prod % 36);
        }
        return GST_CHARS.charAt((36 - (sum % 36)) % 36);
    }

    public static boolean gstinValid(String gstin) {
        return gstin.length() == 15 && gstinCheckChar(gstin.substring(0, 14)) == gstin.charAt(14);
    }

    /** Masks a value for display so the extension's own UI does not leak full PII. */
    public static String mask(String value) {
        String v = value.trim();
        if (v.length() <= 4) {
            return "****";
        }
        int keep = Math.min(4, v.length() / 3);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < v.length() - keep; i++) {
            char ch = v.charAt(i);
            sb.append(Character.isLetterOrDigit(ch) ? '*' : ch);
        }
        sb.append(v.substring(v.length() - keep));
        return sb.toString();
    }
}
