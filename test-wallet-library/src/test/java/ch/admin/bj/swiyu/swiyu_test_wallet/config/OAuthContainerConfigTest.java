package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;

import static ch.admin.bj.swiyu.swiyu_test_wallet.config.OAuthContainerConfig.MANAGEMENT_OAUTH_ENABLED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.config.OAuthContainerConfig.MONITORING_OAUTH_ENABLED;
import static org.assertj.core.api.Assertions.assertThat;

/** The containers are built, never started. */
class OAuthContainerConfigTest {

    @Test
    void optOut_whenBothAreFalse_thenBothVariablesAreSet() {
        try (var container = new GenericContainer<>("swiyu-issuer:opt-out-test")) {
            OAuthContainerConfig.configureOptOut(container, false, false);

            assertThat(container.getEnvMap())
                    .containsEntry(MANAGEMENT_OAUTH_ENABLED, "false")
                    .containsEntry(MONITORING_OAUTH_ENABLED, "false");
        }
    }

    @Test
    void optOut_whenUnset_thenTheProductDefaultApplies() {
        try (var container = new GenericContainer<>("swiyu-issuer:opt-out-test")) {
            OAuthContainerConfig.configureOptOut(container, null, null);

            assertThat(container.getEnvMap())
                    .doesNotContainKeys(MANAGEMENT_OAUTH_ENABLED, MONITORING_OAUTH_ENABLED);
        }
    }

    @Test
    void optOut_whenOnlyMonitoringIsDisabled_thenManagementKeepsTheProductDefault() {
        try (var container = new GenericContainer<>("swiyu-issuer:opt-out-test")) {
            OAuthContainerConfig.configureOptOut(container, null, false);

            assertThat(container.getEnvMap())
                    .doesNotContainKey(MANAGEMENT_OAUTH_ENABLED)
                    .containsEntry(MONITORING_OAUTH_ENABLED, "false");
        }
    }
}
