package ch.furchert.homelab.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.converter.HttpMessageConverters;
import org.springframework.http.converter.cbor.JacksonCborHttpMessageConverter;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.web.webauthn.management.JdbcPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.JdbcUserCredentialRepository;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Passkey storage (#108, tables from V13). No endpoint uses it yet. */
@Configuration
public class PasskeyConfig {

    @Bean
    PublicKeyCredentialUserEntityRepository passkeyUserEntityRepository(JdbcOperations jdbcOperations) {
        return new JdbcPublicKeyCredentialUserEntityRepository(jdbcOperations);
    }

    @Bean
    UserCredentialRepository passkeyCredentialRepository(JdbcOperations jdbcOperations) {
        return new JdbcUserCredentialRepository(jdbcOperations);
    }

    /**
     * The WebAuthn library brings jackson-dataformat-cbor, and Spring MVC then offers application/cbor on every
     * endpoint. The API stays without it.
     */
    @Bean
    WebMvcConfigurer withoutCborMessageConverter() {
        return new WebMvcConfigurer() {
            @Override
            public void configureMessageConverters(HttpMessageConverters.ServerBuilder builder) {
                builder.configureMessageConvertersList(
                        converters -> converters.removeIf(JacksonCborHttpMessageConverter.class::isInstance));
            }
        };
    }
}
