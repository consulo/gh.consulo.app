package app.consulo.gh.controller;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import app.consulo.gh.service.GitHubOAuthService;
import app.consulo.gh.service.IdeKeyPair;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Walks the flow the IDE actually performs, over HTTP, with only GitHub itself stubbed.
 */
class GitHubAuthFlowTest {
    private static final String CALLBACK_URL = "http://localhost:63342/api/github/authFinished?ideRequestId=42";
    private static final String ACCESS_TOKEN = "gho_16C7e42F292c6912E7710c838347Ae178B4a";
    private static final String GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";

    private MockMvc myMockMvc;
    private MockRestServiceServer myGitHub;
    private IdeKeyPair myIde;
    private final ObjectMapper myObjectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() throws Exception {
        RestClient.Builder builder = RestClient.builder();
        myGitHub = MockRestServiceServer.bindTo(builder).build();

        GitHubOAuthService service = new GitHubOAuthService(
            "client-id",
            "client-secret",
            "https://gh.consulo.app/auth/github/callback",
            "repo,read:user",
            "test-state-secret",
            builder
        );

        myMockMvc = MockMvcBuilders.standaloneSetup(new GitHubAuthController(service)).build();
        myIde = IdeKeyPair.generate();
    }

    @Test
    void fullFlowDeliversTokenOnlyTheIdeCanRead() throws Exception {
        String state = startAuthorizationAndCaptureState();

        myGitHub.expect(requestTo(GITHUB_TOKEN_URL))
            .andRespond(withSuccess(githubTokenBody(), MediaType.APPLICATION_JSON));

        String tokenRequestId = followGitHubCallback(state);

        MvcResult tokenResult = myMockMvc.perform(get("/auth/github/token").param("tokenRequestId", tokenRequestId))
            .andExpect(status().isOk())
            .andReturn();

        Map<?, ?> body = myObjectMapper.readValue(tokenResult.getResponse().getContentAsString(), Map.class);
        String encrypted = (String) body.get("encrypted_token");

        assertThat(tokenResult.getResponse().getContentAsString()).doesNotContain(ACCESS_TOKEN);
        assertThat(myIde.decrypt(encrypted, tokenRequestId)).isEqualTo(ACCESS_TOKEN);

        myMockMvc.perform(get("/auth/github/token").param("tokenRequestId", tokenRequestId))
            .andExpect(status().isNotFound());

        myGitHub.verify();
    }

    @Test
    void authorizeRedirectsToGitHubWithConfiguredParameters() throws Exception {
        String location = myMockMvc.perform(authorizeRequest())
            .andExpect(status().is3xxRedirection())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();

        assertThat(location).startsWith("https://github.com/login/oauth/authorize");
        assertThat(location).contains("client_id=client-id");
        assertThat(location).contains("redirect_uri=https%3A%2F%2Fgh.consulo.app%2Fauth%2Fgithub%2Fcallback");
        assertThat(location).doesNotContain("client-secret");
    }

    @Test
    void authorizeRejectsMalformedPublicKey() throws Exception {
        myMockMvc.perform(get("/auth/github")
                .param("callbackUrl", CALLBACK_URL)
                .param("publicKey", "clearly-not-a-key"))
            .andExpect(status().isOk())
            .andExpect(view().name("auth-error"));
    }

    @Test
    void forgedStateNeverReachesGitHub() throws Exception {
        myMockMvc.perform(get("/auth/github/callback")
                .param("code", "abc")
                .param("state", "forged.signature"))
            .andExpect(view().name("auth-error"))
            .andExpect(model().attributeExists("error"));

        myGitHub.verify();
    }

    @Test
    void gitHubErrorResponseRendersErrorPage() throws Exception {
        String state = startAuthorizationAndCaptureState();

        myGitHub.expect(requestTo(GITHUB_TOKEN_URL))
            .andRespond(withSuccess("{\"error\":\"bad_verification_code\",\"error_description\":\"code expired\"}",
                MediaType.APPLICATION_JSON));

        myMockMvc.perform(get("/auth/github/callback").param("code", "expired").param("state", state))
            .andExpect(view().name("auth-error"))
            .andExpect(model().attribute("error", "GitHub authorization failed: code expired"));
    }

    @Test
    void gitHubTransportFailureRendersErrorPage() throws Exception {
        String state = startAuthorizationAndCaptureState();

        myGitHub.expect(requestTo(GITHUB_TOKEN_URL)).andRespond(withServerError());

        myMockMvc.perform(get("/auth/github/callback").param("code", "abc").param("state", state))
            .andExpect(view().name("auth-error"))
            .andExpect(model().attributeExists("error"));
    }

    private String startAuthorizationAndCaptureState() throws Exception {
        String location = myMockMvc.perform(authorizeRequest())
            .andExpect(status().is3xxRedirection())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();

        String rawState = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("state");
        return URLDecoder.decode(rawState, StandardCharsets.UTF_8);
    }

    private String followGitHubCallback(String state) throws Exception {
        String redirect = myMockMvc.perform(get("/auth/github/callback").param("code", "the-code").param("state", state))
            .andExpect(status().is3xxRedirection())
            .andReturn()
            .getResponse()
            .getRedirectedUrl();

        assertThat(redirect).startsWith(CALLBACK_URL);

        return UriComponentsBuilder.fromUriString(redirect).build().getQueryParams().getFirst("tokenRequestId");
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder authorizeRequest() {
        return get("/auth/github")
            .param("callbackUrl", CALLBACK_URL)
            .param("publicKey", myIde.publicKey());
    }

    private String githubTokenBody() {
        return "{\"access_token\":\"" + ACCESS_TOKEN + "\",\"token_type\":\"bearer\",\"scope\":\"repo\"}";
    }
}
