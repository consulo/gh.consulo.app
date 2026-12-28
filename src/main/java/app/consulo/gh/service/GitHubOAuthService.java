package app.consulo.gh.service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class GitHubOAuthService {
    private static final String GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
    private static final String GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
    private static final long TOKEN_TTL_MILLIS = 5 * 60 * 1000;

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final String myClientId;
    private final String myClientSecret;
    private final String myRedirectUri;
    private final String myScope;
    private final byte[] myStateSecret;
    private final SecureRandom myRandom = new SecureRandom();
    private final RestClient myRestClient;
    private final ConcurrentHashMap<String, StoredToken> myTokenStore = new ConcurrentHashMap<>();

    public GitHubOAuthService(
        @Value("${github.client-id}") String clientId,
        @Value("${github.client-secret}") String clientSecret,
        @Value("${github.redirect-uri}") String redirectUri,
        @Value("${github.scope}") String scope,
        @Value("${github.state-secret}") String stateSecret,
        RestClient.Builder restClientBuilder
    ) {
        myClientId = clientId;
        myClientSecret = clientSecret;
        myRedirectUri = redirectUri;
        myScope = scope;
        myStateSecret = stateSecret.getBytes(StandardCharsets.UTF_8);
        myRestClient = restClientBuilder.build();
    }

    /**
     * Runs the whole GitHub callback: verifies the state, trades the code for a token, encrypts it to the IDE's
     * public key and returns the IDE redirect carrying the {@code tokenRequestId}.
     */
    public String completeCallback(String code, String state) {
        AuthRequest authRequest;
        try {
            authRequest = extractAuthRequestFromState(state);
        }
        catch (IllegalArgumentException e) {
            throw new AuthException("Invalid state parameter. Please try again from the IDE.", e);
        }

        GitHubTokenResponse tokenResponse;
        try {
            tokenResponse = exchangeCodeForToken(code);
        }
        catch (Exception e) {
            throw new AuthException("Failed to exchange authorization code. Please try again.", e);
        }

        if (tokenResponse == null) {
            throw new AuthException("Empty response from GitHub.");
        }

        if (tokenResponse.error() != null) {
            throw new AuthException("GitHub authorization failed: " + tokenResponse.errorDescription());
        }

        String accessToken = tokenResponse.accessToken();
        if (accessToken == null || accessToken.isBlank()) {
            throw new AuthException("No access token received from GitHub.");
        }

        String tokenRequestId = storeToken(accessToken, authRequest.clientPublicKey());

        return UriComponentsBuilder.fromUriString(authRequest.callbackUrl())
            .queryParam("tokenRequestId", tokenRequestId)
            .build()
            .toUriString();
    }

    public String buildAuthorizationUrl(String callbackUrl, String clientPublicKey) {
        TokenEncryption.parsePublicKey(clientPublicKey);

        String state = createSignedState(callbackUrl, clientPublicKey);
        return GITHUB_AUTHORIZE_URL
            + "?client_id=" + encode(myClientId)
            + "&redirect_uri=" + encode(myRedirectUri)
            + "&scope=" + encode(myScope)
            + "&state=" + encode(state);
    }

    public AuthRequest extractAuthRequestFromState(String state) {
        int separatorIndex = state.lastIndexOf('.');
        if (separatorIndex < 0) {
            throw new IllegalArgumentException("Invalid state format");
        }

        String payload = state.substring(0, separatorIndex);
        String signature = state.substring(separatorIndex + 1);

        if (!MessageDigest.isEqual(hmac(payload).getBytes(StandardCharsets.UTF_8), signature.getBytes(StandardCharsets.UTF_8))) {
            throw new IllegalArgumentException("Invalid state signature");
        }

        // payload = base64url(nonce):base64url(clientPublicKey):base64url(callbackUrl)
        String[] parts = payload.split(":");
        if (parts.length != 3) {
            throw new IllegalArgumentException("Invalid state payload");
        }

        return new AuthRequest(decodeField(parts[2]), decodeField(parts[1]));
    }

    public GitHubTokenResponse exchangeCodeForToken(String code) {
        Map<String, String> body = Map.of(
            "client_id", myClientId,
            "client_secret", myClientSecret,
            "code", code
        );

        return myRestClient.post()
            .uri(GITHUB_TOKEN_URL)
            .contentType(MediaType.APPLICATION_JSON)
            .accept(MediaType.APPLICATION_JSON)
            .body(body)
            .retrieve()
            .body(GitHubTokenResponse.class);
    }

    public String storeToken(String accessToken, String clientPublicKey) {
        String tokenRequestId = UUID.randomUUID().toString();
        String encrypted = TokenEncryption.encrypt(accessToken, clientPublicKey, tokenRequestId);
        myTokenStore.put(tokenRequestId, new StoredToken(encrypted, Instant.now()));
        return tokenRequestId;
    }

    public @Nullable String retrieveToken(String tokenRequestId) {
        StoredToken stored = myTokenStore.remove(tokenRequestId);
        if (stored == null) {
            return null;
        }

        if (stored.isExpired()) {
            return null;
        }

        return stored.myEncryptedToken;
    }

    @Scheduled(fixedRate = 60_000)
    public void cleanupExpiredTokens() {
        Iterator<Map.Entry<String, StoredToken>> iterator = myTokenStore.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<String, StoredToken> entry = iterator.next();
            if (entry.getValue().isExpired()) {
                iterator.remove();
            }
        }
    }

    private String createSignedState(String callbackUrl, String clientPublicKey) {
        byte[] nonceBytes = new byte[16];
        myRandom.nextBytes(nonceBytes);
        String nonce = HexFormat.of().formatHex(nonceBytes);

        String payload = encodeField(nonce) + ":" + encodeField(clientPublicKey) + ":" + encodeField(callbackUrl);
        return payload + "." + hmac(payload);
    }

    private String hmac(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(myStateSecret, "HmacSHA256"));
            byte[] hash = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return ENCODER.encodeToString(hash);
        }
        catch (Exception e) {
            throw new IllegalStateException("HMAC computation failed", e);
        }
    }

    private static String encodeField(String value) {
        return ENCODER.encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeField(String value) {
        try {
            return new String(DECODER.decode(value), StandardCharsets.UTF_8);
        }
        catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid state payload encoding");
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private record StoredToken(String myEncryptedToken, Instant myCreatedAt) {
        boolean isExpired() {
            return Instant.now().toEpochMilli() - myCreatedAt.toEpochMilli() > TOKEN_TTL_MILLIS;
        }
    }
}
