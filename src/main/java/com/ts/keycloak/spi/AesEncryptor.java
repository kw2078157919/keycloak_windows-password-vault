package com.ts.keycloak.spi;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Base64;

public class AesEncryptor {

    // IMPORTANT: This is a generated demonstration master key (256-bit Base64
    // string).
    // DANGER: For production environments, you MUST load this key from environment
    // variables, a secure vault, or Keycloak's configuration, and NOT hardcode it.
    private static final String DEMO_MASTER_KEY_BASE64 = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=";

    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128; // in bits

    public static String encrypt(String plaintext) throws Exception {
        byte[] decodedKey = Base64.getDecoder().decode(DEMO_MASTER_KEY_BASE64);
        SecretKey key = new SecretKeySpec(decodedKey, 0, decodedKey.length, "AES");

        byte[] iv = new byte[GCM_IV_LENGTH];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);

        byte[] cipherText = cipher.doFinal(plaintext.getBytes("UTF-8"));

        // Concatenate IV and the resulting cipher text
        ByteBuffer byteBuffer = ByteBuffer.allocate(iv.length + cipherText.length);
        byteBuffer.put(iv);
        byteBuffer.put(cipherText);
        byte[] cipherMessage = byteBuffer.array();

        // Base64 encode the combined result
        return Base64.getEncoder().encodeToString(cipherMessage);
    }
}
