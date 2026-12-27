package dev.vemodalen.shielddemo;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Decrypt a bounded JSON resource with an externally supplied AES key. */
public final class ShieldResource {
    private static final byte[] MAGIC = {'V', 'S', 'A', '1'};

    private ShieldResource() {}

    public static byte[] open(InputStream source, String text) throws Exception {
        if (!text.matches("[a-fA-F0-9]{64}")) throw new GeneralSecurityException();
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] block = new byte[8192];
        for (int n; (n = source.read(block)) != -1; ) {
            if (buffer.size() + n > 1048576 + 32) throw new GeneralSecurityException();
            buffer.write(block, 0, n);
        }
        byte[] data = buffer.toByteArray();
        if (data.length <= 32 || !Arrays.equals(Arrays.copyOf(data, 4), MAGIC)) {
            throw new GeneralSecurityException();
        }
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) Integer.parseInt(text.substring(2*i, 2*i+2), 16);
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, data, 4, 12));
        cipher.updateAAD(MAGIC);
        return cipher.doFinal(data, 16, data.length - 16);
    }
}
