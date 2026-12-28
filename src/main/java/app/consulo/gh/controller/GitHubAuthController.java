package app.consulo.gh.controller;

import java.util.Map;

import app.consulo.gh.service.AuthException;
import app.consulo.gh.service.GitHubOAuthService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
@RequestMapping("/auth/github")
public class GitHubAuthController {
    private static final Logger LOG = LoggerFactory.getLogger(GitHubAuthController.class);

    private final GitHubOAuthService myOAuthService;

    public GitHubAuthController(GitHubOAuthService oAuthService) {
        myOAuthService = oAuthService;
    }

    /**
     * IDE opens this URL in the browser to start the OAuth flow.
     * callbackUrl = the IDE's local callback, e.g. http://localhost:63342/api/github/authFinished?ideRequestId=UUID
     * publicKey = base64url of an X.509 encoded RSA public key whose private half never leaves the IDE
     */
    @GetMapping
    public String authorize(
        @RequestParam("callbackUrl") String callbackUrl,
        @RequestParam("publicKey") String publicKey,
        Model model
    ) {
        String authorizationUrl;
        try {
            authorizationUrl = myOAuthService.buildAuthorizationUrl(callbackUrl, publicKey);
        }
        catch (IllegalArgumentException e) {
            LOG.warn("Rejected authorize request: {}", e.getMessage());
            model.addAttribute("error", "Invalid request from the IDE: " + e.getMessage());
            return "auth-error";
        }

        return "redirect:" + authorizationUrl;
    }

    /**
     * GitHub redirects here after the user authorizes. Redirects on to the IDE callback with a tokenRequestId.
     */
    @GetMapping("/callback")
    public String callback(
        @RequestParam("code") String code,
        @RequestParam("state") String state,
        Model model
    ) {
        try {
            return "redirect:" + myOAuthService.completeCallback(code, state);
        }
        catch (AuthException e) {
            LOG.warn("Callback failed: {}", e.getMessage(), e.getCause());
            model.addAttribute("error", e.getMessage());
            return "auth-error";
        }
    }

    /**
     * IDE calls this endpoint to retrieve the encrypted token by tokenRequestId. Single use.
     */
    @GetMapping("/token")
    @ResponseBody
    public ResponseEntity<?> getToken(@RequestParam("tokenRequestId") String tokenRequestId) {
        String encryptedToken = myOAuthService.retrieveToken(tokenRequestId);
        if (encryptedToken == null) {
            return ResponseEntity.notFound().build();
        }

        return ResponseEntity.ok(Map.of("encrypted_token", encryptedToken));
    }
}
