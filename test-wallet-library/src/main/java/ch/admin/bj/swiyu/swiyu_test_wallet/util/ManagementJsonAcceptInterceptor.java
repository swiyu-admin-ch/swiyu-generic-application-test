package ch.admin.bj.swiyu.swiyu_test_wallet.util;

import org.springframework.http.HttpRequest;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.util.List;

/**
 * Temporary compatibility workaround for EIDOMNI-1658: generated management clients send a wildcard Accept
 * header but depend on structured JSON errors. Request JSON explicitly until the error response contract
 * and backward compatibility are clarified in Issuer and Verifier. Explicit media types remain untouched.
 * TODO(EIDOMNI-1658): Remove this interceptor once the component contract and generated clients are aligned.
 */
public final class ManagementJsonAcceptInterceptor implements ClientHttpRequestInterceptor {

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        final var accepted = request.getHeaders().getAccept();
        if (accepted.isEmpty() || accepted.equals(List.of(MediaType.ALL))) {
            request.getHeaders().setAccept(List.of(MediaType.APPLICATION_JSON));
        }
        return execution.execute(request, body);
    }
}
