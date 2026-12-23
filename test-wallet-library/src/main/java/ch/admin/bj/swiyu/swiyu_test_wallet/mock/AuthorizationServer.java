package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.mockserver.client.MockServerClient;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.MediaType;

import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

/**
 * The OAuth Authorization Server a Business System trusts to protect the Management APIs and its webhook, simulated so that
 * a test can also obtain access tokens a real one would never issue.
 *
 * <p>The Credential Issuer and Verifier find its keys through its metadata (RFC 8414 §3). The Business Systems do not call
 * it: {@link #accessToken} hands them their token directly, so issuing a DPoP-bound token is not under test here.
 *
 * <p>For the webhook the roles are reversed: the Credential Issuer and the Verifier are the clients and request a token with
 * the client credentials grant (RFC 6749 §4.4). An unknown client gets {@code invalid_client}.
 */
public final class AuthorizationServer {

    public static final String ISSUER = "https://" + MockServices.MOCKSERVER_HOST + "/authorization-server";

    @SuppressWarnings("java:S1075") // Constant URI is intentional: used only in test/support context
    private static final String METADATA_PATH = "/.well-known/oauth-authorization-server/authorization-server";
    @SuppressWarnings("java:S1075") // Constant URI is intentional: used only in test/support context
    private static final String JWKS_PATH = "/authorization-server/jwks";
    @SuppressWarnings("java:S1075") // Constant URI is intentional: used only in test/support context
    public static final String TOKEN_PATH = "/authorization-server/token";
    public static final String TOKEN_URI = "https://" + MockServices.MOCKSERVER_HOST + TOKEN_PATH;

    /**
     * The components renew a token 60 seconds before it expires, so this lifetime makes them request a new one for every
     * callback: the token endpoint is part of every delivery.
     */
    private static final int WEBHOOK_TOKEN_LIFETIME_SECONDS = 60;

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
        for (final WebhookClient client : WebhookClient.values()) {
            mockServerClient.when(client.tokenRequest())
                    .respond(response().withStatusCode(200).withContentType(MediaType.APPLICATION_JSON)
                            .withBody("{\"access_token\": \"%s\", \"token_type\": \"Bearer\", \"expires_in\": %d}"
                                    .formatted(client.accessToken(), WEBHOOK_TOKEN_LIFETIME_SECONDS)));
        }
        mockServerClient.when(request().withMethod("POST").withPath(TOKEN_PATH), Times.unlimited(), TimeToLive.unlimited(), -1)
                .respond(response().withStatusCode(401).withContentType(MediaType.APPLICATION_JSON)
                        .withBody("{\"error\": \"invalid_client\"}"));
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
