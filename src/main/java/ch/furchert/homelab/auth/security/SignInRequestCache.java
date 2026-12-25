package ch.furchert.homelab.auth.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.security.web.savedrequest.SimpleSavedRequest;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Remembers where to continue after the sign-in, for every security chain (Spring Security takes the only
 * {@code RequestCache} bean). Saved are the authorization request, with a query of at most {@value #MAX_QUERY_LENGTH}
 * characters, and the paths of the pages a user opens directly. Every other request is answered without a session.
 * <p>
 * Only the relative URL is stored, not the headers and parameters: the browser sends them again when it follows the
 * redirect. The session attribute is the framework's own, so {@link PasskeyStepUp} and the step-up page read it too.
 */
@Component
public class SignInRequestCache extends HttpSessionRequestCache {

    /**
     * Same value as in {@link ClientAuthorizationRequestValidator}, but counted on the query as the browser sent it; the
     * validator counts the decoded names and values, encoded again. Close to the limit a request can therefore pass there
     * and not be saved here; the user then ends on {@code /login?signed-in} and starts again from the application.
     */
    static final int MAX_QUERY_LENGTH = 4096;

    private static final String SAVED_REQUEST = "SPRING_SECURITY_SAVED_REQUEST";
    private static final String AUTHORIZE = "/oauth2/authorize";

    private static final RequestMatcher AUTHORIZATION_REQUEST = get(AUTHORIZE);
    private static final Map<String, RequestMatcher> PAGES = Map.of(
            "/account/passkeys", get("/account/passkeys"),
            "/swagger-ui.html", get("/swagger-ui.html"),
            "/swagger-ui/index.html", get("/swagger-ui/index.html"));

    public SignInRequestCache() {
        setSessionAttrName(SAVED_REQUEST);
    }

    @Override
    public void saveRequest(HttpServletRequest request, HttpServletResponse response) {
        String url = urlToSave(request);
        if (url != null) {
            request.getSession().setAttribute(SAVED_REQUEST, new SimpleSavedRequest(url));
        }
    }

    /** Forgets the saved URL once the browser requests it again. The request itself runs unchanged. */
    @Override
    public @Nullable HttpServletRequest getMatchingRequest(HttpServletRequest request, HttpServletResponse response) {
        SavedRequest saved = getRequest(request, response);
        if (saved != null && saved.getRedirectUrl().equals(urlToSave(request))) {
            removeRequest(request, response);
        }
        return null;
    }

    private static @Nullable String urlToSave(HttpServletRequest request) {
        if (AUTHORIZATION_REQUEST.matches(request)) {
            String query = request.getQueryString();
            return query != null && query.length() <= MAX_QUERY_LENGTH ? AUTHORIZE + "?" + query : null;
        }
        return PAGES.entrySet().stream().filter(page -> page.getValue().matches(request))
                .map(Map.Entry::getKey).findFirst().orElse(null);
    }

    private static RequestMatcher get(String path) {
        return PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, path);
    }
}
