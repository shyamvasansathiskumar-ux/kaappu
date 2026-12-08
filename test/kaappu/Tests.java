package kaappu;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Zero-dependency test runner. Every published test vector from RFC 4226 Appendix D,
 * RFC 6238 Appendix B and RFC 4648 section 10 is checked, plus the vault and backup.
 * Run with: sh build.sh test
 */
public final class Tests {

    private static int passed = 0;
    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        rfc4226Vectors();
        rfc6238Vectors();
        rfc4648Vectors();
        base32Leniency();
        otpauthUris();
        replayIsRefused();
        driftWindow();
        shamirRoundTrips();
        shamirBelowThresholdIsUseless();
        shareChecksumCatchesTypos();
        vaultRoundTrip();
        vaultRejectsWrongPasswordAndTampering();
        vaultRecoversWithSharesAfterPasswordChange();
        googleTransferImport();
        googleTransferRefusesDamage();
        vaultCopyIsCheckedAndExact();
        lostLaptopEndToEnd();

        System.out.println(passed + " checks passed, " + failures.size() + " failed");
        failures.forEach(f -> System.out.println("  FAIL " + f));
        if (!failures.isEmpty()) System.exit(1);
    }

    // RFC 4226 Appendix D: secret "12345678901234567890", counters 0 to 9.
    static void rfc4226Vectors() {
        byte[] key = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        String[] expected = {"755224", "287082", "359152", "969429", "338314",
                             "254676", "287922", "162583", "399871", "520489"};
        for (int c = 0; c < expected.length; c++) {
            check("RFC 4226 counter " + c, expected[c], Hotp.generate(key, c, 6, Hotp.Algorithm.SHA1));
        }
    }

    // RFC 6238 Appendix B: 8 digits, 30 s step, one seed per hash function.
    static void rfc6238Vectors() {
        byte[] sha1 = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        byte[] sha256 = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);
        byte[] sha512 = "1234567890123456789012345678901234567890123456789012345678901234".getBytes(StandardCharsets.US_ASCII);
        long[] times = {59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L};
        String[][] expected = {
            {"94287082", "46119246", "90693936"},
            {"07081804", "68084774", "25091201"},
            {"14050471", "67062674", "99943326"},
            {"89005924", "91819424", "93441116"},
            {"69279037", "90698825", "38618901"},
            {"65353130", "77737706", "47863826"},
        };
        for (int i = 0; i < times.length; i++) {
            check("RFC 6238 SHA1 t=" + times[i], expected[i][0], Totp.at(new Account("t", "", sha1, 8, 30, Hotp.Algorithm.SHA1), times[i]));
            check("RFC 6238 SHA256 t=" + times[i], expected[i][1], Totp.at(new Account("t", "", sha256, 8, 30, Hotp.Algorithm.SHA256), times[i]));
            check("RFC 6238 SHA512 t=" + times[i], expected[i][2], Totp.at(new Account("t", "", sha512, 8, 30, Hotp.Algorithm.SHA512), times[i]));
        }
    }

    // RFC 4648 section 10.
    static void rfc4648Vectors() {
        String[][] v = {{"", ""}, {"f", "MY======"}, {"fo", "MZXQ===="}, {"foo", "MZXW6==="},
                        {"foob", "MZXW6YQ="}, {"fooba", "MZXW6YTB"}, {"foobar", "MZXW6YTBOI======"}};
        for (String[] p : v) {
            byte[] raw = p[0].getBytes(StandardCharsets.US_ASCII);
            check("base32 encode '" + p[0] + "'", p[1], Base32.encode(raw));
            check("base32 decode '" + p[1] + "'", p[0], new String(Base32.decode(p[1]), StandardCharsets.US_ASCII));
        }
    }

    static void base32Leniency() {
        check("lower case, spaces, no padding", "foobar",
              new String(Base32.decode("mzxw 6ytb oi"), StandardCharsets.US_ASCII));
        expectThrows("rejects '1' (not in the alphabet)", () -> Base32.decode("MZXW1YTB"));
    }

    static void otpauthUris() {
        Account a = Account.fromUri("otpauth://totp/ACME%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30");
        check("uri label", "alice@example.com", a.label());
        check("uri issuer", "ACME Co", a.issuer());
        Account b = Account.fromUri(a.toUri());
        check("uri round trip", Totp.at(a, 1_700_000_000L), Totp.at(b, 1_700_000_000L));
        expectThrows("issuer mismatch is refused",
                () -> Account.fromUri("otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&issuer=Evil"));
        expectThrows("80-bit floor", () -> Account.fromBase32("x", "JBSWY3DP"));
    }

    static void replayIsRefused() {
        Account a = Account.fromBase32("x", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        Totp.Verifier v = new Totp.Verifier(a, 1);
        long t = 1_700_000_000L;
        String code = Totp.at(a, t);
        check("first use accepted", Totp.Result.ACCEPTED, v.verify(code, t));
        check("same code again refused", Totp.Result.REPLAYED, v.verify(code, t + 5));
        check("wrong code rejected", Totp.Result.REJECTED, v.verify(code.equals("000000") ? "111111" : "000000", t));
    }

    static void driftWindow() {
        Account a = Account.fromBase32("x", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        long t = 1_700_000_000L;
        check("one step late accepted", Totp.Result.ACCEPTED, new Totp.Verifier(a, 1).verify(Totp.at(a, t - 30), t));
        check("three steps late rejected", Totp.Result.REJECTED, new Totp.Verifier(a, 1).verify(Totp.at(a, t - 90), t));
    }

    static void shamirRoundTrips() {
        byte[] secret = new byte[32];
        new java.security.SecureRandom().nextBytes(secret);
        Shamir.Share[] s = Shamir.split(secret, 3, 5);
        int[][] subsets = {{0, 1, 2}, {0, 2, 4}, {1, 3, 4}, {4, 3, 0}, {2, 3, 4}};
        for (int[] sub : subsets) {
            List<Shamir.Share> pick = new ArrayList<>();
            for (int i : sub) pick.add(s[i]);
            check("3-of-5 with shares " + Arrays.toString(sub), true, Arrays.equals(secret, Shamir.combine(pick)));
        }
        Shamir.Share[] two = Shamir.split(secret, 2, 3);
        check("2-of-3 via text encoding", true, Arrays.equals(secret,
                Shamir.combine(List.of(Shamir.Share.decode(two[2].encode()), Shamir.Share.decode(two[0].encode())))));
        expectThrows("duplicate share refused", () -> Shamir.combine(List.of(two[0], two[0])));
    }

    static void shamirBelowThresholdIsUseless() {
        byte[] secret = "kaappu".getBytes(StandardCharsets.US_ASCII);
        Shamir.Share[] s = Shamir.split(secret, 3, 5);
        expectThrows("2 shares of a 3-of-5 refused", () -> Shamir.combine(List.of(s[0], s[1])));
    }

    static void shareChecksumCatchesTypos() {
        String text = Shamir.split(new byte[] {1, 2, 3, 4}, 2, 3)[0].encode();
        char[] c = text.toCharArray();
        int i = text.indexOf('-', "kaappu-share-2-1-".length() - 1) + 2;
        c[i] = c[i] == 'a' ? 'b' : 'a';
        expectThrows("one wrong character is caught", () -> Shamir.Share.decode(new String(c)));
    }

    static void vaultRoundTrip() throws Exception {
        Path dir = Files.createTempDirectory("kaappu-test");
        Path file = dir.resolve("v.kpu");
        char[] pw = "correct horse battery".toCharArray();
        try (Vault v = Vault.create(file, pw.clone(), 100_000)) {
            v.add(Account.fromBase32("github", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"));
            v.save();
        }
        try (Vault v = Vault.open(file, pw.clone())) {
            check("account survives save and reopen", "github", v.accounts().get(0).label());
        }
        String raw = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
        check("secret is not stored in plain text", false, raw.contains("JBSWY3DP") || raw.contains("github"));
    }

    static void vaultRejectsWrongPasswordAndTampering() throws Exception {
        Path file = Files.createTempDirectory("kaappu-test").resolve("v.kpu");
        try (Vault v = Vault.create(file, "correct horse battery".toCharArray(), 100_000)) {
            v.add(Account.fromBase32("mail", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"));
            v.save();
        }
        expectThrowsIo("wrong password", () -> Vault.open(file, "wrong horse battery".toCharArray()));
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length - 1] ^= 0x01;
        Files.write(file, bytes);
        expectThrowsIo("one flipped bit in the ciphertext", () -> Vault.open(file, "correct horse battery".toCharArray()));
    }

    static void vaultRecoversWithSharesAfterPasswordChange() throws Exception {
        Path file = Files.createTempDirectory("kaappu-test").resolve("v.kpu");
        Shamir.Share[] shares;
        try (Vault v = Vault.create(file, "first passphrase here".toCharArray(), 100_000)) {
            v.add(Account.fromBase32("bank", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"));
            v.save();
            shares = v.backupShares(2, 3);
            v.changePassword("second passphrase here".toCharArray());
        }
        expectThrowsIo("old password no longer works", () -> Vault.open(file, "first passphrase here".toCharArray()));
        try (Vault v = Vault.openWithShares(file, List.of(shares[1], shares[2]))) {
            check("shares from before the password change still open it", "bank", v.accounts().get(0).label());
        }
        Shamir.Share[] other = Shamir.split(new byte[32], 2, 3);
        expectThrowsIo("shares from another vault are refused", () -> Vault.openWithShares(file, List.of(other[0], other[1])));
    }

    // --- Google Authenticator transfer QR (otpauth-migration://) ---

    private static void varint(java.io.ByteArrayOutputStream o, long v) {
        while ((v & ~0x7FL) != 0) { o.write((int) ((v & 0x7F) | 0x80)); v >>>= 7; }
        o.write((int) v);
    }

    private static void field(java.io.ByteArrayOutputStream o, int f, byte[] bytes) {
        varint(o, ((long) f << 3) | 2); varint(o, bytes.length); o.writeBytes(bytes);
    }

    private static void field(java.io.ByteArrayOutputStream o, int f, long v) {
        varint(o, (long) f << 3); varint(o, v);
    }

    private static byte[] otp(byte[] secret, String name, String issuer, int alg, int digits, int type) {
        var o = new java.io.ByteArrayOutputStream();
        field(o, 1, secret);
        field(o, 2, name.getBytes(StandardCharsets.UTF_8));
        if (!issuer.isEmpty()) field(o, 3, issuer.getBytes(StandardCharsets.UTF_8));
        field(o, 4, alg); field(o, 5, digits); field(o, 6, type);
        return o.toByteArray();
    }

    private static String migrationUri(byte[]... params) {
        var o = new java.io.ByteArrayOutputStream();
        for (byte[] p : params) field(o, 1, p);
        field(o, 2, 1); field(o, 3, 1); field(o, 4, 0); field(o, 5, 12345);
        String b64 = java.util.Base64.getEncoder().encodeToString(o.toByteArray());
        return "otpauth-migration://offline?data=" + java.net.URLEncoder.encode(b64, StandardCharsets.UTF_8);
    }

    static void googleTransferImport() {
        byte[] rfc = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        byte[] rfc256 = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);
        String uri = migrationUri(
                otp(rfc, "GitHub:shyam", "GitHub", 1, 1, 2),
                otp(rfc256, "alice@example.com", "Bank", 2, 2, 2),
                otp(rfc, "old-hotp", "", 1, 1, 1),
                otp(rfc, "md5-thing", "Legacy", 4, 1, 2));
        Migration.Batch b = Migration.parse(uri);
        check("transfer: four entries read", 4, b.entries().size());
        Account gh = b.entries().get(0).account();
        check("transfer: label split from 'Issuer:account'", "shyam", gh.label());
        check("transfer: issuer kept", "GitHub", gh.issuer());
        // The imported secret must give the RFC 6238 SHA-1 code at t = 59 (8 digits shown there; 6 here).
        check("transfer: imported SHA-1 account gives the RFC code", "287082", Totp.at(gh, 59));
        Account bank = b.entries().get(1).account();
        check("transfer: SHA-256 and 8 digits kept", "46119246", Totp.at(bank, 59));
        check("transfer: HOTP skipped with a reason", false, b.entries().get(2).imported());
        check("transfer: MD5 skipped with a reason", false, b.entries().get(3).imported());
        expectThrows("transfer: an ordinary otpauth:// URI is not a transfer code", () -> Migration.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"));
    }

    static void googleTransferRefusesDamage() {
        byte[] rfc = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        String good = migrationUri(otp(rfc, "a", "b", 1, 1, 2));
        String b64 = java.net.URLDecoder.decode(good.substring(good.indexOf("data=") + 5), StandardCharsets.UTF_8);
        byte[] raw = java.util.Base64.getDecoder().decode(b64);
        byte[] cut = Arrays.copyOf(raw, raw.length / 2);
        expectThrows("transfer: a cut-off code is refused, not half-imported",
                () -> Migration.parse("otpauth-migration://offline?data=" + java.util.Base64.getEncoder().encodeToString(cut)));
        byte[] bad = raw.clone();
        bad[0] = (byte) ((1 << 3) | 5);   // field 1 with wire type 5 (fixed32): not part of this format
        expectThrows("transfer: an unexpected field type is refused",
                () -> Migration.parse("otpauth-migration://offline?data=" + java.util.Base64.getEncoder().encodeToString(bad)));
        expectThrows("transfer: no data", () -> Migration.parse("otpauth-migration://offline?data="));
    }

    static void vaultCopyIsCheckedAndExact() throws Exception {
        Path dir = Files.createTempDirectory("kaappu-copy");
        Path file = dir.resolve("vault.kpu");
        try (Vault v = Vault.create(file, "copy test passphrase".toCharArray(), 100_000)) {
            v.add(Account.fromBase32("mail", "JBSWY3DPEHPK3PXPJBSWY3DP"));
            v.save();
        }
        Path copy = dir.resolve("elsewhere.kpu");
        String h = Vault.copyFile(file, copy);
        check("copy: byte-for-byte the same", Vault.fileHash(file), h);
        try (Vault v = Vault.open(copy, "copy test passphrase".toCharArray())) {
            check("copy: opens with the password", "mail", v.accounts().get(0).label());
        }
        Path notes = dir.resolve("notes.txt");
        Files.writeString(notes, "my notes");
        expectThrowsIo("copy: won't overwrite a file that isn't a vault", () -> Vault.copyFile(file, notes));
        check("copy: the other file is untouched", "my notes", Files.readString(notes));
        Files.writeString(dir.resolve("junk.kpu"), "junk");
        expectThrowsIo("copy: won't copy something that isn't a vault", () -> Vault.copyFile(dir.resolve("junk.kpu"), dir.resolve("x.kpu")));
    }

    /** The promise in the README, run through the real command line: lose the laptop, keep the accounts. */
    static void lostLaptopEndToEnd() throws Exception {
        Path home = Files.createTempDirectory("kaappu-e2e");
        Path vault = home.resolve("laptop/.kaappu/vault.kpu");
        Path usb = Files.createDirectories(home.resolve("usb"));
        String pw = "a long enough passphrase";
        cli(vault, pw + "\n" + pw + "\n", "init");
        cli(vault, pw + "\nJBSWY3DPEHPK3PXPJBSWY3DP\n", "add", "mail");
        String backup = cli(vault, pw + "\n", "backup", "2", "3");
        List<String> shares = backup.lines().map(String::trim).filter(l -> l.startsWith("kaappu-share-")).toList();
        check("e2e: three shares printed", 3, shares.size());
        String status0 = cli(vault, "", "status");
        check("e2e: status warns when there is no copy", true, status0.contains("Copies: none recorded"));
        cli(vault, "", "copy", usb.toString());
        String status1 = cli(vault, "", "status");
        check("e2e: status says the copy is current", true, status1.contains("(up to date)"));
        cli(vault, pw + "\nJBSWY3DPEHPK3PXPJBSWY3DQ\n", "add", "bank");
        String status2 = cli(vault, "", "status");
        check("e2e: status notices the copy is out of date", true, status2.contains("OUT OF DATE"));
        cli(vault, "", "copy", usb.toString());

        // The laptop is gone. A new computer has nothing but the USB copy and two shares.
        Path fresh = home.resolve("new-laptop/.kaappu/vault.kpu");
        Path copy;
        try (var files = Files.list(usb)) { copy = files.filter(f -> f.toString().endsWith(".kpu")).findFirst().orElseThrow(); }
        String newPw = "a brand new passphrase";
        String out = cli(fresh, shares.get(0) + "\n" + shares.get(2) + "\n" + newPw + "\n" + newPw + "\n", "recover", copy.toString());
        check("e2e: two shares and the copy bring back both accounts", true, out.contains("2 account(s) recovered"));
        try (Vault v = Vault.open(fresh, newPw.toCharArray())) {
            check("e2e: the restored vault opens with the new password", 2, v.accounts().size());
        }
        String noCopy = cli(home.resolve("third/.kaappu/vault.kpu"), shares.get(0) + "\n" + shares.get(1) + "\n", "recover");
        check("e2e: shares alone, with no copy, say what's missing", true, noCopy.contains("give the copy you kept"));
    }

    private static String cli(Path vault, String stdin, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), "kaappu.Main"));
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().put("KAAPPU_VAULT", vault.toString());
        pb.environment().remove("JAVA_TOOL_OPTIONS");
        pb.environment().remove("_JAVA_OPTIONS");
        Process p = pb.start();
        try (var in = p.getOutputStream()) { in.write(stdin.getBytes(StandardCharsets.UTF_8)); }
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        return out;
    }

    // --- tiny assertion helpers ---

    private static void check(String name, Object expected, Object actual) {
        if (expected.equals(actual)) {
            passed++;
        } else {
            failures.add(name + ": expected " + expected + ", got " + actual);
        }
    }

    private interface Thrower { void run() throws Exception; }

    private static void expectThrows(String name, Thrower t) {
        try {
            t.run();
            failures.add(name + ": expected an exception, none thrown");
        } catch (IllegalArgumentException e) {
            passed++;
        } catch (Exception e) {
            failures.add(name + ": wrong exception " + e);
        }
    }

    private static void expectThrowsIo(String name, Thrower t) {
        try {
            t.run();
            failures.add(name + ": expected an IOException, none thrown");
        } catch (java.io.IOException e) {
            passed++;
        } catch (Exception e) {
            failures.add(name + ": wrong exception " + e);
        }
    }
}
