package dev.vemodalen.shielddemo;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.security.GeneralSecurityException;

/** Cross-language smoke check for the same reader included in the APK. */
public final class CheckResource {
    private static void reject(byte[] data, String key) throws Exception {
        try {
            ShieldResource.open(new ByteArrayInputStream(data), key);
        } catch (GeneralSecurityException expected) {
            return;
        }
        throw new AssertionError("Accepted invalid input");
    }

    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get(args[0]));
        String key = new String(Files.readAllBytes(Paths.get(args[1])), "US-ASCII").trim();
        byte[] expected = Files.readAllBytes(Paths.get(args[2]));
        if (!Arrays.equals(ShieldResource.open(new ByteArrayInputStream(data), key), expected)) {
            throw new AssertionError("Different resource bytes");
        }
        reject(data, (key.startsWith("1") ? "0" : "1") + key.substring(1));
        reject(Arrays.copyOf(data, data.length - 1), key);
        data[data.length - 1] ^= 1;
        reject(data, key);
        System.out.println("Native Java reader passed. Wrong key, truncation and tampering rejected.");
    }
}
