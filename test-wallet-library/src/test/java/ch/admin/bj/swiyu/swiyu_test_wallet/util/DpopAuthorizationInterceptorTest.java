package ch.admin.bj.swiyu.swiyu_test_wallet.util;

import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;

import java.io.IOException;
import java.net.URI;
import java.text.ParseException;

import static org.assertj.core.api.Assertions.assertThat;

class DpopAuthorizationInterceptorTest {

    private static final String ACCESS_TOKEN = "management-access-token";

    private final DpopAuthorizationInterceptor interceptor =
            new DpopAuthorizationInterceptor(ACCESS_TOKEN, DPoPSupport.generateKey(JWSAlgorithm.ES256));

    private SignedJWT proofFor(final HttpMethod method, final String uri) throws ParseException, IOException {
        final var request = new MockClientHttpRequest(method, URI.create(uri));
        interceptor.intercept(request, new byte[0], (sent, body) -> new MockClientHttpResponse());

        assertThat(request.getHeaders().get(HttpHeaders.AUTHORIZATION))
                .containsExactly("DPoP " + ACCESS_TOKEN);
        return SignedJWT.parse(request.getHeaders().getFirst("DPoP"));
    }

    @Test
    void request_whenItHasAQuery_thenTheProofCoversTheUriWithoutIt() throws Exception {
        final var claims = proofFor(HttpMethod.PATCH,
                "http://localhost:8080/management/api/credentials/1/status?credentialStatus=REVOKED").getJWTClaimsSet();

        assertThat(claims.getStringClaim("htm"))
                .isEqualTo("PATCH");
        assertThat(claims.getStringClaim("htu"))
                .isEqualTo("http://localhost:8080/management/api/credentials/1/status");
    }

    @Test
    void requests_whenSentInARow_thenEachHasItsOwnProof() throws Exception {
        final String uri = "http://localhost:8080/management/api/credentials/1";

        assertThat(proofFor(HttpMethod.GET, uri).getJWTClaimsSet().getJWTID())
                .isNotEqualTo(proofFor(HttpMethod.GET, uri).getJWTClaimsSet().getJWTID());
    }
}
