package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import ch.admin.bj.swiyu.swiyu_test_wallet.mock.AuthorizationServer;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.WebhookClient;
import lombok.experimental.UtilityClass;
import org.testcontainers.containers.GenericContainer;

/** The OAuth settings the Credential Issuer and Verifier containers have in common. */
@UtilityClass
public class OAuthContainerConfig {

    public static final String MANAGEMENT_OAUTH_ENABLED = "OAUTH_RESOURCE_SERVER_ENABLED";
    public static final String MONITORING_OAUTH_ENABLED = "MONITORING_OAUTH_RESOURCE_SERVER_ENABLED";

    /** The audience of the access tokens for the Management API of the Credential Issuer. */
    public static final String ISSUER_AUDIENCE = "https://issuer.example.com/management";
    /** The audience of the access tokens for the Management API of the Verifier. */
    public static final String VERIFIER_AUDIENCE = "https://verifier.example.com/management";

    /**
     * Protects the container with the simulated {@link AuthorizationServer}, known only by its issuer identifier: its keys
     * come from its metadata and the accepted algorithms are the ones of the product.
     */
    public static void trustAuthorizationServer(final GenericContainer<?> container, final String audience) {
        container.withEnv("SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUERURI", AuthorizationServer.ISSUER)
                .withEnv("SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_AUDIENCES", audience);
    }

    /** Makes the container authenticate its webhook callbacks as this client of the simulated {@link AuthorizationServer}. */
    public static void authenticateWebhook(final GenericContainer<?> container, final WebhookClient client) {
        container.withEnv("WEBHOOK_AUTH_TYPE", "OAUTH2")
                .withEnv("SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_WEBHOOK_CLIENTID", client.clientId())
                .withEnv("SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_WEBHOOK_CLIENTSECRET", client.clientSecret())
                .withEnv("SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_WEBHOOK_AUTHORIZATIONGRANTTYPE", "client_credentials")
                .withEnv("SPRING_SECURITY_OAUTH2_CLIENT_PROVIDER_WEBHOOK_TOKENURI", AuthorizationServer.TOKEN_URI);
    }

    /**
     * Applies the opt-out of the OAuth protection of the Management API and of the monitoring endpoints.
     *
     * <p>Images older than the opt-out ignore both variables. A {@code null} leaves a variable unset, so the container runs
     * with the default of the product, which is to require OAuth.
     */
    static void configureOptOut(
            final GenericContainer<?> container,
            final Boolean managementOauthEnabled,
            final Boolean monitoringOauthEnabled) {
        if (managementOauthEnabled != null) {
            container.withEnv(MANAGEMENT_OAUTH_ENABLED, managementOauthEnabled.toString());
        }
        if (monitoringOauthEnabled != null) {
            container.withEnv(MONITORING_OAUTH_ENABLED, monitoringOauthEnabled.toString());
        }
    }
}
