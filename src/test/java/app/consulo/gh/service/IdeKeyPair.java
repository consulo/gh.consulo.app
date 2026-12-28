package app.consulo.gh.service;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;

/**
 * The IDE half of the exchange, written against the wire format rather than reusing {@link TokenEncryption},
 * so the tests fail if that format changes. This is the reference for the Consulo plugin implementation.
 */
public final class IdeKeyPair {
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final PrivateKey myPrivateKey;
    private final String myPublicKey;

    private IdeKeyPair(PrivateKey privateKey, String publicKey) {
        myPrivateKey = privateKey;
        myPublicKey = publicKey;
    }

    public static IdeKeyPair generate() throws Exception {
        return generate(2048);
    }

    public static IdeKeyPair generate(int keyBits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(keyBits);
        KeyPair pair = generator.generateKeyPair();

        return new IdeKeyPair(pair.getPrivate(), ENCODER.encodeToString(pair.getPublic().getEncoded()));
    }

    public String publicKey() {
        return myPublicKey;
    }

    public String decrypt(String encryptedToken, String associatedData) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(
            Cipher.DECRYPT_MODE,
            myPrivateKey,
            new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                new PSource.PSpecified(associatedData.getBytes(StandardCharsets.UTF_8))
            )
        );

        return new String(cipher.doFinal(DECODER.decode(encryptedToken)), StandardCharsets.UTF_8);
    }
}
