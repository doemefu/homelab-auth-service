package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Form-login half of the throttle (#104). Sits in the login chain directly before
 * {@code UsernamePasswordAuthenticationFilter} (so after CSRF) and reads the username exactly as that
 * filter does. A throttled attempt is redirected to {@code /login?throttled} before any credential
 * check, the same way for existing and unknown usernames; so is one that got no permit in time from the
 * {@link HashingGate}, whose lane is chosen here. The outcome of an admitted attempt comes from
 * {@link LoginThrottle}'s authentication-event listener via a request attribute.
 * <p>
 * Never a Spring bean: Boot would register it as a servlet filter for every request.
 */
public class LoginThrottleFilter extends OncePerRequestFilter {

    private final LoginThrottle throttle;
    private final KnownDevices knownDevices;
    private final HashingGate hashingGate;
    private final RequestMatcher loginPost;

    public LoginThrottleFilter(LoginThrottle throttle, KnownDevices knownDevices, HashingGate hashingGate,
                               String loginUrl) {
        this.throttle = throttle;
        this.knownDevices = knownDevices;
        this.hashingGate = hashingGate;
        this.loginPost = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, loginUrl);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!loginPost.matches(request)) {
            chain.doFilter(request, response);
            return;
        }
        // Same parameter and trimming as UsernamePasswordAuthenticationFilter (query string or body).
        String submitted = request.getParameter("username");
        String username = submitted == null ? "" : submitted.trim();
        KnownDevices.KnownDevice device = knownDevices.recognise(request, username);
        LoginThrottle.Admission admission =
                throttle.acquireLogin(username, ClientIpResolver.resolve(request).ip(), device);
        if (!admission.admitted()) {
            refuse(request, response);
            return;
        }
        try (HashingGate.Scope _ = admission.known()
                ? hashingGate.use(HashingGate.Lane.RESERVED, waitingKey(device))
                : hashingGate.use(HashingGate.Lane.LOGIN, null)) {
            chain.doFilter(request, response);
        } catch (TooManyRequestsException e) {
            refuse(request, response);   // no permit for the hash: nothing was checked, so nothing is counted
        } finally {
            Object outcome = request.getAttribute(LoginThrottle.OUTCOME_ATTRIBUTE);
            throttle.complete(admission.ticket(),
                    outcome instanceof LoginThrottle.Outcome o ? o : LoginThrottle.Outcome.NONE);
        }
    }

    /** Devices from before a change of the account have waiting places of their own, apart from the newer ones. */
    private static String waitingKey(KnownDevices.KnownDevice device) {
        return (device.beforeAccountChange() ? "login-before-change:" : "login:") + device.userId();
    }

    private static void refuse(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getContextPath() + "/login?throttled");
    }
}
