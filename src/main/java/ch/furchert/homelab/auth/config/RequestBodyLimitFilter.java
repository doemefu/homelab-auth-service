package ch.furchert.homelab.auth.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Answers 413 for a request body above {@value #MAX_BODY_BYTES} bytes, on every path and before anything reads it. A
 * body with a {@code Content-Length} is judged by that header, because the container delivers no more than it says. A
 * chunked body is read up to the limit first and then passed on, whatever its type and method.
 * <p>
 * Tomcat fills the parameters of a posted form from its own stream, so it parses a chunked one here, before the count:
 * {@code server.tomcat.max-http-form-post-size} has the same value and also ends in 413. What it leaves is counted.
 * <p>
 * A body of unknown length without {@code Transfer-Encoding} exists only in HTTP/2, which is off
 * ({@code server.http2.enabled}). Never a Spring bean itself (see {@link RequestBodyLimitConfig}).
 */
public class RequestBodyLimitFilter extends OncePerRequestFilter {

    static final int MAX_BODY_BYTES = 64 * 1024;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            tooLarge(response);
            return;
        }
        if (request.getHeader(HttpHeaders.TRANSFER_ENCODING) == null) {
            chain.doFilter(request, response);
            return;
        }
        if (isPostedForm(request)) {
            request.getParameterMap();
        }
        byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            tooLarge(response);
            return;
        }
        chain.doFilter(new BufferedBodyRequest(request, body), response);
    }

    private static void tooLarge(HttpServletResponse response) throws IOException {
        response.sendError(HttpStatus.CONTENT_TOO_LARGE.value(), HttpStatus.CONTENT_TOO_LARGE.getReasonPhrase());
    }

    /** The condition of Tomcat's {@code Request.doParseParameters}: only POST, the type without its parameters. */
    private static boolean isPostedForm(HttpServletRequest request) {
        String type = request.getContentType();
        return HttpMethod.POST.matches(request.getMethod()) && type != null
                && MediaType.APPLICATION_FORM_URLENCODED_VALUE.equalsIgnoreCase(type.split(";", 2)[0].trim());
    }

    private static final class BufferedBodyRequest extends HttpServletRequestWrapper {

        private final ServletInputStream stream;
        private BufferedReader reader;

        private BufferedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.stream = new BufferedBody(body);
        }

        @Override
        public ServletInputStream getInputStream() {
            return stream;
        }

        @Override
        public BufferedReader getReader() {
            if (reader == null) {
                String encoding = getCharacterEncoding();
                reader = new BufferedReader(new InputStreamReader(stream,
                        encoding != null ? Charset.forName(encoding) : StandardCharsets.ISO_8859_1));
            }
            return reader;
        }
    }

    private static final class BufferedBody extends ServletInputStream {

        private final ByteArrayInputStream body;

        private BufferedBody(byte[] body) {
            this.body = new ByteArrayInputStream(body);
        }

        @Override
        public int read() {
            return body.read();
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            return body.read(target, offset, length);
        }

        @Override
        public boolean isFinished() {
            return body.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener listener) {
            throw new UnsupportedOperationException("non-blocking read");
        }
    }
}
