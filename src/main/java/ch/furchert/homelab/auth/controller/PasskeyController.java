package ch.furchert.homelab.auth.controller;

import ch.furchert.homelab.auth.config.PasskeyEnabledCondition;
import ch.furchert.homelab.auth.exception.InvalidInputException;
import ch.furchert.homelab.auth.service.PasskeyService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import org.springframework.security.web.webauthn.registration.HttpSessionPublicKeyCredentialCreationOptionsRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.util.Map;

/**
 * Pages, registration and removal of passkeys (#108, docs/SPEC-passkey-second-factor.md §4.1, §5). The access rules are in
 * {@code PasskeySecurityConfig}; the assertion itself is handled by the framework's filters.
 */
@Controller
@Conditional(PasskeyEnabledCondition.class)
@RequiredArgsConstructor
public class PasskeyController {

    /** As the framework's own filters build it; the application's mapper stays without the WebAuthn module. */
    private static final JsonMapper JSON = JsonMapper.builder().addModule(new WebauthnJacksonModule()).build();

    private final PasskeyService passkeys;
    private final HttpSessionPublicKeyCredentialCreationOptionsRepository creationOptions =
            new HttpSessionPublicKeyCredentialCreationOptionsRepository();

    private final RequestCache requestCache = new HttpSessionRequestCache();

    record OptionsRequest(String code) {
    }

    record RegistrationRequest(String code, String name,
                               PublicKeyCredential<AuthenticatorAttestationResponse> credential) {
    }

    @GetMapping("/login/passkey")
    public String stepUpPage(Authentication user, HttpServletRequest request, HttpServletResponse response, Model model) {
        model.addAttribute("registered", !passkeys.list(user.getName()).isEmpty());
        model.addAttribute("waiting", requestCache.getRequest(request, response) != null);
        return "passkey-step-up";
    }

    @GetMapping("/account/passkeys")
    public String accountPage(Authentication user, Model model) {
        model.addAttribute("passkeys", passkeys.list(user.getName()));
        return "passkeys";
    }

    @PostMapping(value = "/account/passkeys/options", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> options(@RequestBody String body, Authentication user, HttpServletRequest request,
                                          HttpServletResponse response) {
        PublicKeyCredentialCreationOptions options =
                passkeys.creationOptions(user, read(body, OptionsRequest.class).code());
        creationOptions.save(request, response, options);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(JSON.writeValueAsString(options));
    }

    @PostMapping(value = "/account/passkeys", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Void> register(@RequestBody String body, Authentication user, HttpServletRequest request,
                                         HttpServletResponse response) {
        // Removed before anything is checked, so each challenge gets one attempt.
        PublicKeyCredentialCreationOptions options = creationOptions.load(request);
        creationOptions.save(request, response, null);

        RegistrationRequest registration = read(body, RegistrationRequest.class);
        passkeys.register(user, options, registration.code(), registration.name(), registration.credential());
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/account/passkeys/{id}")
    public ResponseEntity<Void> remove(@PathVariable String id, Authentication user) {
        passkeys.remove(user.getName(), Bytes.fromBase64(id));
        return ResponseEntity.noContent().build();
    }

    private static <T> T read(String body, Class<T> type) {
        try {
            T value = JSON.readValue(body, type);
            if (value != null) {
                return value;
            }
        } catch (JacksonException | IllegalArgumentException e) {
            // Falls through: the message may echo the request.
        }
        throw new InvalidInputException("Invalid request body", Map.of());
    }
}
