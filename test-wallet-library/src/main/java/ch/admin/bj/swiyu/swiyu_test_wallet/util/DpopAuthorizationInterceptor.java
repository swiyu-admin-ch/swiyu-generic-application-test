package ch.admin.bj.swiyu.swiyu_test_wallet.util;

import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.DpopProof;
import com.nimbusds.jose.jwk.JWK;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.net.URI;

/** Authorizes every request of a Business System with its access token and a fresh DPoP proof (RFC 9449 §7.1). */
public final class DpopAuthorizationInterceptor implements ClientHttpRequestInterceptor {

    private final String accessToken;
    private final JWK dpopKey;

    public DpopAuthorizationInterceptor(final String accessToken, final JWK dpopKey) {
        this.accessToken = accessToken;
        this.dpopKey = dpopKey;
    }

    @Override
    public ClientHttpResponse intercept(
            final HttpRequest request,
            final byte[] body,
            final ClientHttpRequestExecution execution) throws IOException {
        request.getHeaders().set(HttpHeaders.AUTHORIZATION, "DPoP " + accessToken);
        request.getHeaders().set("DPoP", DpopProof.forRequest(request.getMethod().name(), withoutQuery(request.getURI()))
                .accessToken(accessToken)
                .signedWith(dpopKey)
                .build());
        return execution.execute(request, body);
    }

    /** The {@code htu} claim is the request URI without query and fragment (RFC 9449 §4.2). */
    private static String withoutQuery(final URI uri) {
        return "%s://%s%s".formatted(uri.getScheme(), uri.getRawAuthority(), uri.getRawPath());
    }
}
