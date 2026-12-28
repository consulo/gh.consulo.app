package app.consulo.gh.controller;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class WelcomeController {

    @GetMapping("/")
    public String welcome(
        @RequestParam(value = "callbackUrl", required = false) String callbackUrl,
        Model model
    ) {
        if (callbackUrl != null && !callbackUrl.isBlank()) {
            String authUrl = "/auth/github?callbackUrl=" + URLEncoder.encode(callbackUrl, StandardCharsets.UTF_8);
            model.addAttribute("authUrl", authUrl);
        }

        return "welcome";
    }
}
