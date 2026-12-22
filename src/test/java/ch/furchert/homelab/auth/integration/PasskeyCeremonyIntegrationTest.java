package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import com.webauthn4j.verifier.exception.BadChallengeException;
import com.webauthn4j.verifier.exception.BadOriginException;
import com.webauthn4j.verifier.exception.BadRpIdException;
import com.webauthn4j.verifier.exception.BadSignatureException;
import com.webauthn4j.verifier.exception.MaliciousCounterValueException;
import com.webauthn4j.verifier.exception.UserNotVerifiedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * #108, docs/SPEC-passkey-second-factor.md §12: webauthn4j is built against a newer Jackson than Spring Boot manages.
 * Real registrations and assertions prove the pair on the managed version: options and answers as JSON, CBOR
 * attestation and keys, storage in PostgreSQL. {@code @Transactional} rolls every change back.
 */
@Transactional
class PasskeyCeremonyIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "passkey-user";
    private static final String RP_ID = "auth.test.local";
    private static final String ORIGIN = "https://auth.test.local";

    /** As the framework's own filters build it. */
    private static final JsonMapper JSON = JsonMapper.builder().addModule(new WebauthnJacksonModule()).build();

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    PublicKeyCredentialUserEntityRepository userEntities;
    @Autowired
    UserCredentialRepository credentials;

    private Webauthn4JRelyingPartyOperations relyingParty;

    @BeforeEach
    void setUp() {
        jdbc.update("INSERT INTO users (username, email, password_hash, role, status, created_at, updated_at) "
                + "VALUES (?, 'passkey-user@test.local', 'x', 'USER', 'ACTIVE', now(), now())", USER);
        relyingParty = new Webauthn4JRelyingPartyOperations(userEntities, credentials,
                PublicKeyCredentialRpEntity.builder().id(RP_ID).name("test").build(), Set.of(ORIGIN));
        // User verification "required" (spec §4.2); the framework default is "preferred".
        relyingParty.setCustomizeCreationOptions(options -> options.authenticatorSelection(
                AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED).build()));
        relyingParty.setCustomizeRequestOptions(
                options -> options.userVerification(UserVerificationRequirement.REQUIRED));
    }

    @Test
    void jacksonCoreModulesComeFromOneManagedVersion() {
        String databind = tools.jackson.databind.cfg.PackageVersion.VERSION.toString();
        String cbor = tools.jackson.dataformat.cbor.PackageVersion.VERSION.toString();
        System.out.println("Passkey ceremonies run on jackson-databind " + databind + ", jackson-dataformat-cbor " + cbor);

        assertThat(cbor).isEqualTo(databind);
    }

    @ParameterizedTest
    @EnumSource(Algorithm.class)
    void registersAndConfirmsWithEveryOfferedAlgorithm(Algorithm algorithm) {
        SoftwareAuthenticator authenticator = new SoftwareAuthenticator(algorithm, ORIGIN);

        CredentialRecord registered = register(authenticator, creationOptions());

        CredentialRecord stored = credentials.findByCredentialId(registered.getCredentialId());
        assertThat(stored.getLabel()).isEqualTo("Test key");
        assertThat(stored.getPublicKey().getBytes()).isEqualTo(registered.getPublicKey().getBytes());
        assertThat(stored.getAttestationObject()).isEqualTo(registered.getAttestationObject());
        assertThat(stored.isUvInitialized()).isTrue();
        assertThat(stored.isBackupEligible()).isFalse();
        assertThat(stored.getSignatureCount()).isEqualTo(1);
        assertThat(stored.getCreated()).isNotNull();

        assertThat(confirm(authenticator, requestOptions())).isEqualTo(USER);
        assertThat(credentials.findByCredentialId(registered.getCredentialId()).getSignatureCount()).isEqualTo(2);
    }

    @Test
    void optionsAreLimitedToTheUsersOwnPasskeysAndRequireUserVerification() {
        CredentialRecord registered = register(new SoftwareAuthenticator(Algorithm.ES256, ORIGIN), creationOptions());

        PublicKeyCredentialRequestOptions request = requestOptions();
        assertThat(request.getUserVerification()).isEqualTo(UserVerificationRequirement.REQUIRED);
        assertThat(request.getAllowCredentials()).singleElement()
                .satisfies(allowed -> assertThat(allowed.getId()).isEqualTo(registered.getCredentialId()));
        assertThat(creationOptions().getExcludeCredentials()).singleElement()
                .satisfies(excluded -> assertThat(excluded.getId()).isEqualTo(registered.getCredentialId()));
    }

    @Test
    void refusesARegistrationThatDoesNotMatchTheRequest() {
        SoftwareAuthenticator wrongOrigin = new SoftwareAuthenticator(Algorithm.ES256, "https://other.test.local");
        assertThatThrownBy(() -> register(wrongOrigin, creationOptions())).isInstanceOf(BadOriginException.class);

        SoftwareAuthenticator wrongRpId = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        wrongRpId.rpIdOverride = "other.test.local";
        assertThatThrownBy(() -> register(wrongRpId, creationOptions())).isInstanceOf(BadRpIdException.class);

        SoftwareAuthenticator notVerified = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        notVerified.userVerified = false;
        assertThatThrownBy(() -> register(notVerified, creationOptions())).isInstanceOf(UserNotVerifiedException.class);

        SoftwareAuthenticator otherChallenge = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        String answer = otherChallenge.create(JSON.valueToTree(creationOptions()));
        assertThatThrownBy(() -> register(answer, creationOptions())).isInstanceOf(BadChallengeException.class);

        assertThat(jdbc.queryForObject("SELECT count(*) FROM user_credentials c JOIN user_entities e "
                + "ON e.id = c.user_entity_user_id WHERE e.name = ?", Integer.class, USER)).isZero();
    }

    @Test
    void refusesAnAssertionThatDoesNotMatchTheRequest() {
        SoftwareAuthenticator authenticator = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        register(authenticator, creationOptions());

        assertThatThrownBy(() -> confirm(authenticator.withOtherKey(), requestOptions()))
                .isInstanceOf(BadSignatureException.class);

        PublicKeyCredentialRequestOptions first = requestOptions();
        String answer = authenticator.get(JSON.valueToTree(first));
        assertThatThrownBy(() -> confirm(answer, requestOptions())).isInstanceOf(BadChallengeException.class);
        assertThat(confirm(answer, first)).isEqualTo(USER);
        assertThatThrownBy(() -> confirm(answer, first)).isInstanceOf(MaliciousCounterValueException.class);

        authenticator.userVerified = false;
        assertThatThrownBy(() -> confirm(authenticator, requestOptions())).isInstanceOf(UserNotVerifiedException.class);
        authenticator.userVerified = true;

        authenticator.rpIdOverride = "other.test.local";
        assertThatThrownBy(() -> confirm(authenticator, requestOptions())).isInstanceOf(BadRpIdException.class);
        authenticator.rpIdOverride = null;

        authenticator.origin = "https://other.test.local";
        assertThatThrownBy(() -> confirm(authenticator, requestOptions())).isInstanceOf(BadOriginException.class);
    }

    private static Authentication user() {
        return UsernamePasswordAuthenticationToken.authenticated(USER, null, List.of());
    }

    private PublicKeyCredentialCreationOptions creationOptions() {
        return relyingParty.createPublicKeyCredentialCreationOptions(
                new ImmutablePublicKeyCredentialCreationOptionsRequest(user()));
    }

    private PublicKeyCredentialRequestOptions requestOptions() {
        return relyingParty.createCredentialRequestOptions(
                new ImmutablePublicKeyCredentialRequestOptionsRequest(user()));
    }

    private CredentialRecord register(SoftwareAuthenticator authenticator, PublicKeyCredentialCreationOptions options) {
        return register(authenticator.create(JSON.valueToTree(options)), options);
    }

    private CredentialRecord register(String answer, PublicKeyCredentialCreationOptions options) {
        PublicKeyCredential<AuthenticatorAttestationResponse> credential =
                JSON.readValue(answer, new TypeReference<PublicKeyCredential<AuthenticatorAttestationResponse>>() { });
        return relyingParty.registerCredential(new ImmutableRelyingPartyRegistrationRequest(options,
                new RelyingPartyPublicKey(credential, "Test key")));
    }

    private String confirm(SoftwareAuthenticator authenticator, PublicKeyCredentialRequestOptions options) {
        return confirm(authenticator.get(JSON.valueToTree(options)), options);
    }

    private String confirm(String answer, PublicKeyCredentialRequestOptions options) {
        PublicKeyCredential<AuthenticatorAssertionResponse> credential =
                JSON.readValue(answer, new TypeReference<PublicKeyCredential<AuthenticatorAssertionResponse>>() { });
        return relyingParty.authenticate(new RelyingPartyAuthenticationRequest(options, credential)).getName();
    }
}
