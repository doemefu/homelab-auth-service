package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.PasskeyEnabledCondition;
import ch.furchert.homelab.auth.exception.InvalidInputException;
import ch.furchert.homelab.auth.exception.ResourceNotFoundException;
import ch.furchert.homelab.auth.repository.PasskeyEnrolmentCodeRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Conditional;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Registers and removes passkeys (#108, docs/SPEC-passkey-second-factor.md §5). Every registration needs a one-time
 * enrolment code. Log lines carry no usernames, passkey names, credential ids or codes (§10).
 */
@Service
@Conditional(PasskeyEnabledCondition.class)
@RequiredArgsConstructor
@Slf4j
public class PasskeyService {

    static final int MAX_NAME_LENGTH = 64;
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    private final PasskeyEnrolmentCodeRepository enrolmentCodes;
    private final PublicKeyCredentialUserEntityRepository userEntities;
    private final UserCredentialRepository credentials;
    private final WebAuthnRelyingPartyOperations relyingParty;

    /** What the page shows; {@code id} is for the remove button only. */
    public record PasskeyView(String id, String name, boolean synchronised, String created, String lastUsed) {
    }

    public List<PasskeyView> list(String username) {
        PublicKeyCredentialUserEntity own = userEntities.findByUsername(username);
        if (own == null) {
            return List.of();
        }
        return credentials.findByUserId(own.getId()).stream()
                .sorted(Comparator.comparing(CredentialRecord::getCreated))
                .map(passkey -> new PasskeyView(passkey.getCredentialId().toBase64UrlString(), passkey.getLabel(),
                        passkey.isBackupEligible(), TIME.format(passkey.getCreated()), TIME.format(passkey.getLastUsed())))
                .toList();
    }

    /** The code is checked but not used up, so a cancelled browser dialog can be repeated. */
    public PublicKeyCredentialCreationOptions creationOptions(Authentication user, String code) {
        if (code == null || !enrolmentCodes.isOpen(user.getName(), code)) {
            throw codeRefused();
        }
        var request = new ImmutablePublicKeyCredentialCreationOptionsRequest(user);
        try {
            return relyingParty.createPublicKeyCredentialCreationOptions(request);
        } catch (DataIntegrityViolationException e) {
            // The first request of a user inserts the user entity, and a simultaneous one was faster: it exists now.
            try {
                return relyingParty.createPublicKeyCredentialCreationOptions(request);
            } catch (DataIntegrityViolationException again) {
                // For example a user deleted meanwhile. Not passed on: the database message contains the username.
                throw registrationRefused("user-entity-conflict");
            }
        }
    }

    /**
     * Uses the code and saves the passkey in one transaction: a failed verification leaves the code usable, and
     * parallel requests with one code register one passkey.
     *
     * @param options the options this session was given, already removed from it; null when there are none
     */
    @Transactional
    public void register(Authentication user, PublicKeyCredentialCreationOptions options, String code, String name,
                         PublicKeyCredential<AuthenticatorAttestationResponse> credential) {
        String label = name == null ? "" : name.strip();
        if (label.isEmpty() || label.length() > MAX_NAME_LENGTH) {
            throw new InvalidInputException("invalid passkey name",
                    Map.of("name", "must have 1 to " + MAX_NAME_LENGTH + " characters"));
        }
        // The session may have changed hands since the options were created.
        if (options == null || credential == null || !user.getName().equals(options.getUser().getName())) {
            throw registrationRefused("no-matching-options");
        }
        if (code == null || !enrolmentCodes.use(user.getName(), code)) {
            throw codeRefused();
        }
        try {
            relyingParty.registerCredential(new ImmutableRelyingPartyRegistrationRequest(options,
                    new RelyingPartyPublicKey(credential, label)));
        } catch (RuntimeException e) {
            if (e instanceof DataAccessException && !(e instanceof DataIntegrityViolationException)) {
                throw e;
            }
            // Class name only: framework messages contain the credential id.
            throw registrationRefused("verification-failed " + e.getClass().getSimpleName());
        }
        log.info("enrolment code used");
        log.info("passkey registered");
    }

    /** An unknown passkey and one of another user get the same answer. */
    public void remove(String username, Bytes credentialId) {
        PublicKeyCredentialUserEntity own = userEntities.findByUsername(username);
        CredentialRecord passkey = credentials.findByCredentialId(credentialId);
        if (own == null || passkey == null || !own.getId().equals(passkey.getUserEntityUserId())) {
            throw new ResourceNotFoundException("unknown passkey");
        }
        credentials.delete(credentialId);
        log.info("passkey removed");
    }

    /** Wrong, expired, used and foreign codes get the same answer. */
    private static InvalidInputException codeRefused() {
        log.warn("enrolment code refused");
        return new InvalidInputException("enrolment code not accepted",
                Map.of("code", "is wrong, expired or already used"));
    }

    private static InvalidInputException registrationRefused(String reason) {
        log.warn("passkey registration refused: {}", reason);
        return new InvalidInputException("passkey not accepted", Map.of("credential", "could not be verified"));
    }
}
