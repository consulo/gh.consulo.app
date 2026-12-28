package app.consulo.gh.service;

import javax.crypto.BadPaddingException;
import java.util.Base64;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenEncryptionTest {
    private static final String TOKEN = "gho_16C7e42F292c6912E7710c838347Ae178B4a";

    @Test
    void ideDecryptsTokenWithItsPrivateKey() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();

        String encrypted = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");

        assertThat(ide.decrypt(encrypted, "request-1")).isEqualTo(TOKEN);
    }

    @Test
    void cipherTextNeverContainsPlainToken() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();

        String encrypted = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");

        assertThat(encrypted).doesNotContain(TOKEN);
        assertThat(Base64.getUrlDecoder().decode(encrypted)).hasSize(256);
    }

    @Test
    void anotherIdeKeyCannotDecrypt() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();
        IdeKeyPair attacker = IdeKeyPair.generate();

        String encrypted = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");

        assertThatThrownBy(() -> attacker.decrypt(encrypted, "request-1")).isInstanceOf(BadPaddingException.class);
    }

    @Test
    void wrongAssociatedDataFailsDecryption() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();

        String encrypted = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");

        assertThatThrownBy(() -> ide.decrypt(encrypted, "request-2")).isInstanceOf(BadPaddingException.class);
    }

    @Test
    void encryptionIsRandomised() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();

        String first = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");
        String second = TokenEncryption.encrypt(TOKEN, ide.publicKey(), "request-1");

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void rejectsKeyThatIsNotAnRsaPublicKey() {
        String garbage = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[64]);

        assertThatThrownBy(() -> TokenEncryption.encrypt(TOKEN, garbage, "request-1"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("X.509");
    }

    @Test
    void rejectsWeakKey() throws Exception {
        IdeKeyPair weak = IdeKeyPair.generate(1024);

        assertThatThrownBy(() -> TokenEncryption.encrypt(TOKEN, weak.publicKey(), "request-1"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("2048 bits");
    }

    @Test
    void tokenLongerThanOaepCapacityIsRejected() throws Exception {
        IdeKeyPair ide = IdeKeyPair.generate();

        assertThatThrownBy(() -> TokenEncryption.encrypt("x".repeat(191), ide.publicKey(), "request-1"))
            .isInstanceOf(IllegalStateException.class);
    }
}
