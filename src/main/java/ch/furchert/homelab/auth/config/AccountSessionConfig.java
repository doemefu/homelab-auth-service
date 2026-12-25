package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.security.AccountSessionFilter;
import ch.furchert.homelab.auth.security.AccountSignIn;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.context.SecurityContextHolderFilter;

/** Adds {@link AccountSessionFilter} to every security chain, so no chain can accept a login session without it. */
@Configuration
public class AccountSessionConfig {

    /** Spring Security applies a bean of this type to each {@link HttpSecurity} before the chain's own settings. */
    @Bean
    Customizer<HttpSecurity> accountSessionCheck(AccountSignIn accountSignIn) {
        return http -> http.addFilterAfter(new AccountSessionFilter(accountSignIn), SecurityContextHolderFilter.class);
    }
}
