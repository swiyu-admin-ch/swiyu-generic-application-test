package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import lombok.experimental.UtilityClass;
import org.testcontainers.containers.GenericContainer;

/** The OAuth settings the Credential Issuer and Verifier containers have in common. */
@UtilityClass
public class OAuthContainerConfig {

    public static final String MANAGEMENT_OAUTH_ENABLED = "OAUTH_RESOURCE_SERVER_ENABLED";
    public static final String MONITORING_OAUTH_ENABLED = "MONITORING_OAUTH_RESOURCE_SERVER_ENABLED";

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
