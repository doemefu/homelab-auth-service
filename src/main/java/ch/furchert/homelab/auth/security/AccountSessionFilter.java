package ch.furchert.homelab.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;

/**
 * Ends a login session whose sign-in no longer stands for the account ({@link AccountSignIn}) or is older than
 * {@link #MAX_AGE}. The request goes on without a user, so {@code /oauth2/authorize} leads to the login page and is
 * saved like the request of any signed-out user. Runs right after the security context is loaded, before any filter
 * that uses it.
 * <p>
 * Never a Spring bean: Boot would register it as a servlet filter for every request.
 */
@RequiredArgsConstructor
@Slf4j
public class AccountSessionFilter extends OncePerRequestFilter {

    /** Counted from the password, not from the last request; a passkey confirmation does not extend it. */
    static final Duration MAX_AGE = Duration.ofHours(12);

    private final AccountSignIn accountSignIn;
    private final SecurityContextLogoutHandler logout = new SecurityContextLogoutHandler();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        if (current instanceof UsernamePasswordAuthenticationToken
                && (isTooOld(current) || accountSignIn.accountOf(current).isEmpty())) {
            log.info("login session ended: the sign-in is no longer valid");
            logout.logout(request, response, current);
        }
        chain.doFilter(request, response);
    }

    private static boolean isTooOld(Authentication signIn) {
        Instant oldest = Instant.now().minus(MAX_AGE);
        return AccountSignIn.passwordConfirmedAt(signIn).filter(confirmed -> confirmed.isBefore(oldest)).isPresent();
    }
}
