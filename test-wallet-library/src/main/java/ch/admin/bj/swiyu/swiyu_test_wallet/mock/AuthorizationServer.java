package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.mockserver.client.MockServerClient;
import org.mockserver.model.MediaType;

import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

/**
 * The OAuth Authorization Server a Business System trusts to protect the Management APIs, simulated so that a test can also
 * obtain access tokens a real one would never issue.
 *
 * <p>The Credential Issuer and Verifier find its keys through its metadata (RFC 8414 §3). The Business Systems do not call
 * it: {@link #accessToken} hands them their token directly, so issuing a DPoP-bound token is not under test here.
 */
public final class AuthorizationServer {

    public static final String ISSUER = "https://" + MockServices.MOCKSERVER_HOST + "/authorization-server";

    @SuppressWarnings("java:S1075") // Constant URI is intentional: used only in test/support context
    private static final String METADATA_PATH = "/.well-known/oauth-authorization-server/authorization-server";
    @SuppressWarnings("java:S1075") // Constant URI is intentional: used only in test/support context
    private static final String JWKS_PATH = "/authorization-server/jwks";

    private final ECKey signingKey = generateKey();

    /** A valid access token for the Management API identified by this audience. */
    public ManagementAccessToken.Builder accessToken(final String audience) {
        return new ManagementAccessToken.Builder(signingKey, audience);
    }

    ECKey publishedKey() {
        return signingKey.toPublicJWK();
    }

    void registerRoutes(final MockServerClient mockServerClient) {
        mockServerClient.when(request().withMethod("GET").withPath(METADATA_PATH))
                .respond(response().withStatusCode(200).withContentType(MediaType.APPLICATION_JSON)
                        .withBody("{\"issuer\": \"%s\", \"jwks_uri\": \"%s/jwks\"}".formatted(ISSUER, ISSUER)));
        mockServerClient.when(request().withMethod("GET").withPath(JWKS_PATH))
                .respond(response().withStatusCode(200).withContentType(MediaType.APPLICATION_JSON)
                        .withBody(new JWKSet(publishedKey()).toString()));
    }

    static ECKey generateKey() {
        try {
            return new ECKeyGenerator(Curve.P_256)
                    .keyID("authorization-server-key")
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256)
                    .generate();
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot generate the key of the Authorization Server", e);
        }
    }
}
