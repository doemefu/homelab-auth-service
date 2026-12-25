package ch.furchert.homelab.auth.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

@Controller
public class LoginController {

    /** With {@code ?signed-in}, the target of a sign-in that no request waited for, a signed-in user sees a confirmation. */
    @GetMapping("/login")
    public String loginPage(@RequestParam(name = "signed-in", required = false) String signedIn, Principal user, Model model) {
        model.addAttribute("signedIn", signedIn != null && user != null);
        return "login";
    }
}
