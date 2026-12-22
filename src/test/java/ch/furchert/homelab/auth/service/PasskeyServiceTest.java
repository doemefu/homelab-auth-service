package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.exception.InvalidInputException;
import ch.furchert.homelab.auth.repository.PasskeyEnrolmentCodeRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** #108: two simultaneous first requests of one user, where the database refuses the second user entity. */
@ExtendWith(OutputCaptureExtension.class)
class PasskeyServiceTest {

    private static final Authentication ALICE =
            UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of());
    private static final DuplicateKeyException CONFLICT = new DuplicateKeyException("Key (name)=(alice) already exists");

    private final PasskeyEnrolmentCodeRepository codes = mock(PasskeyEnrolmentCodeRepository.class);
    private final WebAuthnRelyingPartyOperations relyingParty = mock(WebAuthnRelyingPartyOperations.class);
    private final PasskeyService service = new PasskeyService(codes, null, null, relyingParty);

    @BeforeEach
    void openCode() {
        when(codes.isOpen("alice", "code")).thenReturn(true);
    }

    @Test
    void theSlowerRequestUsesTheEntityOfTheFasterOne() {
        PublicKeyCredentialCreationOptions options = mock(PublicKeyCredentialCreationOptions.class);
        when(relyingParty.createPublicKeyCredentialCreationOptions(any())).thenThrow(CONFLICT).thenReturn(options);

        assertThat(service.creationOptions(ALICE, "code")).isSameAs(options);
    }

    @Test
    void aLastingConflictIsRefusedWithoutTheDatabaseMessage(CapturedOutput output) {
        when(relyingParty.createPublicKeyCredentialCreationOptions(any())).thenThrow(CONFLICT);

        assertThatThrownBy(() -> service.creationOptions(ALICE, "code"))
                .isInstanceOf(InvalidInputException.class).hasNoCause().hasMessage("passkey not accepted");
        assertThat(output).contains("user-entity-conflict").doesNotContain("alice");
    }
}
