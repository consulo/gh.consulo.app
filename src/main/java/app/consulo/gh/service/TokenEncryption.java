package app.consulo.gh.service;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * Encrypts a token with an RSA public key supplied by the IDE. The matching private key never leaves the IDE,
 * so the stored ciphertext cannot be read by this server or by anyone who dumps its memory.
 */
public final class TokenEncryption {
    public static final int MIN_KEY_BITS = 2048;

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private TokenEncryption() {
    }

    /**
     * @param clientPublicKey base64url of an X.509 / SubjectPublicKeyInfo RSA public key
     * @param associatedData  bound in as the OAEP label, so a ciphertext cannot be served under another id
     */
    public static String encrypt(String plainText, String clientPublicKey, String associatedData) {
        PublicKey publicKey = parsePublicKey(clientPublicKey);

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParameters(associatedData));
            return ENCODER.encodeToString(cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8)));
        }
        catch (Exception e) {
            throw new IllegalStateException("Token encryption failed", e);
        }
    }

    public static PublicKey parsePublicKey(String clientPublicKey) {
        byte[] encoded;
        try {
            encoded = DECODER.decode(clientPublicKey);
        }
        catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Public key must be base64url encoded");
        }

        PublicKey publicKey;
        try {
            publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        }
        catch (Exception e) {
            throw new IllegalArgumentException("Public key must be an X.509 encoded RSA key");
        }

        int keyBits = ((RSAPublicKey) publicKey).getModulus().bitLength();
        if (keyBits < MIN_KEY_BITS) {
            throw new IllegalArgumentException("RSA key must be at least " + MIN_KEY_BITS + " bits, got " + keyBits);
        }

        return publicKey;
    }

    private static OAEPParameterSpec oaepParameters(String associatedData) {
        return new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            new PSource.PSpecified(associatedData.getBytes(StandardCharsets.UTF_8))
        );
    }
}
