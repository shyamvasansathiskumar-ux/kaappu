package kaappu;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Reads Google Authenticator's "Transfer accounts" QR code:
 *
 *   otpauth-migration://offline?data=<base64 of a protobuf MigrationPayload>
 *
 * MigrationPayload { repeated OtpParameters otp_parameters = 1; int32 version = 2;
 *                    int32 batch_size = 3; int32 batch_index = 4; int32 batch_id = 5; }
 * OtpParameters    { bytes secret = 1; string name = 2; string issuer = 3;
 *                    Algorithm algorithm = 4;  // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
 *                    DigitCount digits = 5;    // 0 unspecified, 1 six, 2 eight
 *                    OtpType type = 6;         // 0 unspecified, 1 HOTP, 2 TOTP
 *                    int64 counter = 7; }
 *
 * Only the wire format needed for these two messages is implemented: varints and
 * length-delimited fields. Anything else (a fixed32/64 field, a truncated length, an
 * unknown wire type) is refused, so a damaged or crafted code fails instead of half-importing.
 * Google's format always uses a 30-second period.
 */
public final class Migration {

    private Migration() {}

    /** One account in the QR code, or the reason it can't be imported. */
    public record Entry(Account account, String skipped, String name) {
        public boolean imported() { return account != null; }
    }

    public record Batch(List<Entry> entries, int batchIndex, int batchSize) {}

    public static Batch parse(String uri) {
        String prefix = "otpauth-migration://offline?";
        String u = uri.trim();
        if (!u.startsWith(prefix)) {
            throw new IllegalArgumentException("not a Google Authenticator transfer code (otpauth-migration://offline?data=...)");
        }
        String data = null;
        for (String pair : u.substring(prefix.length()).split("&")) {
            if (pair.startsWith("data=")) {
                data = URLDecoder.decode(pair.substring(5), StandardCharsets.UTF_8);
            }
        }
        if (data == null || data.isEmpty()) {
            throw new IllegalArgumentException("the transfer code has no data");
        }
        byte[] payload;
        try {
            payload = Base64.getDecoder().decode(data.replace(' ', '+'));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the transfer code's data is not valid base64");
        }
        try {
            return readPayload(payload);
        } finally {
            Arrays.fill(payload, (byte) 0);
        }
    }

    private static Batch readPayload(byte[] b) {
        Reader r = new Reader(b, 0, b.length);
        List<Entry> entries = new ArrayList<>();
        int batchIndex = 0, batchSize = 1;
        while (r.more()) {
            long tag = r.varint();
            int field = (int) (tag >>> 3), wire = (int) (tag & 7);
            if (field == 1 && wire == 2) {
                int[] span = r.span();
                entries.add(readParameters(b, span[0], span[1]));
            } else if (field == 3 && wire == 0) {
                batchSize = (int) r.varint();
            } else if (field == 4 && wire == 0) {
                batchIndex = (int) r.varint();
            } else {
                r.skip(wire);
            }
        }
        if (entries.isEmpty()) {
            throw new IllegalArgumentException("the transfer code holds no accounts");
        }
        return new Batch(entries, batchIndex, batchSize);
    }

    private static Entry readParameters(byte[] b, int from, int to) {
        Reader r = new Reader(b, from, to);
        byte[] secret = null;
        String name = "", issuer = "";
        long algorithm = 0, digits = 0, type = 0;
        while (r.more()) {
            long tag = r.varint();
            int field = (int) (tag >>> 3), wire = (int) (tag & 7);
            switch (field) {
                case 1 -> { int[] s = r.spanOf(wire); secret = Arrays.copyOfRange(b, s[0], s[1]); }
                case 2 -> { int[] s = r.spanOf(wire); name = new String(b, s[0], s[1] - s[0], StandardCharsets.UTF_8); }
                case 3 -> { int[] s = r.spanOf(wire); issuer = new String(b, s[0], s[1] - s[0], StandardCharsets.UTF_8); }
                case 4 -> algorithm = r.varintOf(wire);
                case 5 -> digits = r.varintOf(wire);
                case 6 -> type = r.varintOf(wire);
                default -> r.skip(wire);
            }
        }
        // The name is often "Issuer:account"; split it the same way otpauth:// labels are.
        String label = name;
        int colon = name.indexOf(':');
        if (colon >= 0) {
            String prefix = name.substring(0, colon).trim();
            if (issuer.isEmpty()) issuer = prefix;
            if (prefix.equals(issuer)) label = name.substring(colon + 1).trim();
        }
        String shown = issuer.isEmpty() ? label : issuer + " (" + label + ")";
        try {
            if (type == 1) return new Entry(null, "counter-based (HOTP); Kaappu supports TOTP only", shown);
            if (secret == null) return new Entry(null, "no secret in the code", shown);
            Hotp.Algorithm alg = switch ((int) algorithm) {
                case 0, 1 -> Hotp.Algorithm.SHA1;
                case 2 -> Hotp.Algorithm.SHA256;
                case 3 -> Hotp.Algorithm.SHA512;
                default -> null;
            };
            if (alg == null) return new Entry(null, "uses MD5 or an unknown algorithm", shown);
            int d = digits == 2 ? 8 : 6;
            if (label.isBlank()) label = issuer.isBlank() ? "imported" : issuer;
            return new Entry(new Account(label, issuer, secret, d, Totp.DEFAULT_PERIOD, alg), null, shown);
        } catch (IllegalArgumentException e) {
            return new Entry(null, e.getMessage(), shown);
        } finally {
            if (secret != null) Arrays.fill(secret, (byte) 0);
        }
    }

    /** A bounded protobuf reader: never reads past `end`, refuses what it doesn't understand. */
    private static final class Reader {
        private final byte[] b;
        private int pos;
        private final int end;

        Reader(byte[] b, int from, int to) { this.b = b; this.pos = from; this.end = to; }

        boolean more() { return pos < end; }

        long varint() {
            long v = 0;
            for (int shift = 0; shift < 64; shift += 7) {
                if (pos >= end) throw new IllegalArgumentException("the transfer code is damaged (cut-off number)");
                int x = b[pos++] & 0xff;
                v |= (long) (x & 0x7f) << shift;
                if ((x & 0x80) == 0) return v;
            }
            throw new IllegalArgumentException("the transfer code is damaged (number too long)");
        }

        int[] span() {
            long len = varint();
            if (len < 0 || len > end - pos) throw new IllegalArgumentException("the transfer code is damaged (bad length)");
            int[] s = {pos, pos + (int) len};
            pos += (int) len;
            return s;
        }

        int[] spanOf(int wire) {
            if (wire != 2) throw new IllegalArgumentException("the transfer code is damaged (unexpected field type)");
            return span();
        }

        long varintOf(int wire) {
            if (wire != 0) throw new IllegalArgumentException("the transfer code is damaged (unexpected field type)");
            return varint();
        }

        void skip(int wire) {
            switch (wire) {
                case 0 -> varint();
                case 2 -> span();
                default -> throw new IllegalArgumentException("the transfer code is damaged (unknown field type " + wire + ")");
            }
        }
    }
}
