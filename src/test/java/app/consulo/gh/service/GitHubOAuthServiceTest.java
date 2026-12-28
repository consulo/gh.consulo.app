package app.consulo.gh.service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GitHubOAuthServiceTest {
    private static final String CALLBACK_URL = "http://localhost:63342/api/github/authFinished?ideRequestId=42";
    private static final String TOKEN = "gho_16C7e42F292c6912E7710c838347Ae178B4a";

    private GitHubOAuthService myService;
    private IdeKeyPair myIde;

    @BeforeEach
    void setUp() throws Exception {
        myService = new GitHubOAuthService(
            "client-id",
            "client-secret",
            "https://gh.consulo.app/auth/github/callback",
            "repo,read:user",
            "test-state-secret",
            RestClient.builder()
        );
        myIde = IdeKeyPair.generate();
    }

    @Test
    void stateRoundTripsCallbackUrlAndPublicKey() {
        AuthRequest request = myService.extractAuthRequestFromState(currentState());

        assertThat(request.callbackUrl()).isEqualTo(CALLBACK_URL);
        assertThat(request.clientPublicKey()).isEqualTo(myIde.publicKey());
    }

    @Test
    void tamperedCallbackUrlIsRejected() {
        String state = currentState();
        String forgedPayload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("nonce".getBytes(StandardCharsets.UTF_8))
            + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(myIde.publicKey().getBytes(StandardCharsets.UTF_8))
            + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString("http://evil.example".getBytes(StandardCharsets.UTF_8));
        String forged = forgedPayload + state.substring(state.lastIndexOf('.'));

        assertThatThrownBy(() -> myService.extractAuthRequestFromState(forged))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("signature");
    }

    @Test
    void stateSignedWithDifferentSecretIsRejected() {
        GitHubOAuthService other = new GitHubOAuthService(
            "client-id", "client-secret", "https://gh.consulo.app/auth/github/callback", "repo", "other-secret",
            RestClient.builder()
        );
        String foreignState = extractState(other.buildAuthorizationUrl(CALLBACK_URL, myIde.publicKey()));

        assertThatThrownBy(() -> myService.extractAuthRequestFromState(foreignState))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("signature");
    }

    @Test
    void callbackUrlContainingColonsSurvivesRoundTrip() {
        String awkward = "http://localhost:63342/api/github/authFinished?ideRequestId=42&extra=a:b:c";
        String state = extractState(myService.buildAuthorizationUrl(awkward, myIde.publicKey()));

        assertThat(myService.extractAuthRequestFromState(state).callbackUrl()).isEqualTo(awkward);
    }

    @Test
    void authorizationUrlRejectsMalformedPublicKey() {
        assertThatThrownBy(() -> myService.buildAuthorizationUrl(CALLBACK_URL, "not-a-key!!"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void storedTokenIsRetrievableOnceAndDecryptsToOriginal() throws Exception {
        String tokenRequestId = myService.storeToken(TOKEN, myIde.publicKey());

        String encrypted = myService.retrieveToken(tokenRequestId);
        assertThat(encrypted).isNotNull();
        assertThat(myIde.decrypt(encrypted, tokenRequestId)).isEqualTo(TOKEN);

        assertThat(myService.retrieveToken(tokenRequestId)).isNull();
    }

    @Test
    void unknownTokenRequestIdReturnsNull() {
        assertThat(myService.retrieveToken("does-not-exist")).isNull();
    }

    private String currentState() {
        return extractState(myService.buildAuthorizationUrl(CALLBACK_URL, myIde.publicKey()));
    }

    private static String extractState(String authorizationUrl) {
        int index = authorizationUrl.indexOf("&state=");
        return URLDecoder.decode(authorizationUrl.substring(index + "&state=".length()), StandardCharsets.UTF_8);
    }
}
