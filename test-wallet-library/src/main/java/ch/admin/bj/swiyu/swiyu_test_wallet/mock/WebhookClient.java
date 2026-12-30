package ch.admin.bj.swiyu.swiyu_test_wallet.mock;

import org.mockserver.model.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.Parameter.param;
import static org.mockserver.model.ParameterBody.params;

/** The components as OAuth clients of the {@link AuthorizationServer}: each has its own credentials and access token. */
public enum WebhookClient {
    ISSUER("issuer-webhook", "issuer-webhook-secret", "issuer-webhook-access-token"),
    VERIFIER("verifier-webhook", "verifier-webhook-secret", "verifier-webhook-access-token");

    private final String webhookClientId;
    private final String webhookClientSecret;
    private final String webhookAccessToken;

    WebhookClient(final String clientId, final String clientSecret, final String accessToken) {
        this.webhookClientId = clientId;
        this.webhookClientSecret = clientSecret;
        this.webhookAccessToken = accessToken;
    }

    public String clientId() {
        return webhookClientId;
    }

    public String clientSecret() {
        return webhookClientSecret;
    }

    public String accessToken() {
        return webhookAccessToken;
    }

    /** The token request of this client, authenticated with {@code client_secret_basic} (RFC 6749 §2.3.1, §4.4.2). */
    public HttpRequest tokenRequest() {
        final String credentials = Base64.getEncoder()
                .encodeToString((webhookClientId + ":" + webhookClientSecret).getBytes(StandardCharsets.UTF_8));
        return request()
                .withMethod("POST")
                .withPath(AuthorizationServer.TOKEN_PATH)
                .withHeader("Authorization", "Basic " + credentials)
                .withBody(params(param("grant_type", "client_credentials")));
    }
}
