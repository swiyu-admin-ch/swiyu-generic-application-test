package ch.admin.bj.swiyu.swiyu_test_wallet.security;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ContainerLogConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.AbstractWaitStrategy;

import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

class SecurityStartupConfigurationE2ETest extends BaseTest {

    private static final String STARTED = "Started Application";
    private static final String UNKNOWN_ID = "00000000-0000-0000-0000-000000000000";

    @Autowired
    private ContainerLogConfig containerLogConfig;

    @ParameterizedTest(name = "{0}, monitoring opted out: {1}")
    @CsvSource({
            "ISSUER, false",
            "ISSUER, true",
            "VERIFIER, false",
            "VERIFIER, true"
    })
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Component does not start when OAuth is enabled but not configured",
            description = """
                    Given a Credential Issuer or a Verifier whose Management API is protected by OAuth, the product default, but for
                    which no Authorization Server is configured.
                    When it starts with every security default, or with the OAuth protection opted out for monitoring only.
                    Then it refuses to start and names the missing configuration, instead of serving an open Management API.
                    Spec: Unknown. Product README, Security, "If not providing any of the
                    SPRING_SECURITY_OAUTH2_RESOURCESERVER_... configurations the service will not start".
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    void startup_whenOAuthIsEnabledButNotConfigured_thenServiceDoesNotStart(
            final Component component,
            final boolean monitoringOptedOut) {
        // Given
        try (var service = unconfiguredService(component, monitoringOptedOut ? Boolean.FALSE : null)) {
            // When
            service.start();

            // Then
            assertThat(accessWithoutToken(service, component))
                    .as("Management API of the %s, which requires OAuth but has no Authorization Server", component)
                    .isEqualTo("service not started");
            assertThat(service.getLogs())
                    .contains("OAuth2 resource server is enabled")
                    .contains("no resource server configuration was found");
        }
    }

    private enum Component {
        ISSUER("/management/api/credentials/"),
        VERIFIER("/management/api/verifications/");

        private final String managementPath;

        Component(final String managementPath) {
            this.managementPath = managementPath;
        }
    }

    /** What a caller without any token gets from the Management API; an unknown resource is a 404 only once access is granted. */
    private String accessWithoutToken(final GenericContainer<?> service, final Component component) {
        if (!service.isRunning()) {
            return "service not started";
        }
        final int status = restClient.get()
                .uri("http://%s:%d%s%s".formatted(
                        service.getHost(), service.getMappedPort(8080), component.managementPath, UNKNOWN_ID))
                .exchange((request, response) -> response.getStatusCode().value());
        return "service started, GET %s without a token answers HTTP %d".formatted(component.managementPath, status);
    }

    private GenericContainer<?> unconfiguredService(final Component component, final Boolean monitoringOauthEnabled) {
        final String surname = "startup_" + UUID.randomUUID().toString().substring(0, 8);
        final GenericContainer<?> service = component == Component.ISSUER
                ? unconfiguredIssuer(surname, monitoringOauthEnabled)
                : unconfiguredVerifier(surname, monitoringOauthEnabled);
        return service.waitingFor(new StartedOrStopped().withStartupTimeout(Duration.ofMinutes(2)));
    }

    private GenericContainer<?> unconfiguredIssuer(final String surname, final Boolean monitoringOauthEnabled) {
        final var image = IssuerVariant.DEFAULT.imageConfig(issuerImageConfig);
        image.setSurname(surname);
        image.setManagementOauthEnabled(null);
        image.setMonitoringOauthEnabled(monitoringOauthEnabled);
        return IssuerContainerConfig.createIssuerContainer(issuerContainer.getNetwork(), dbTestContainer, issuerConfig,
                mockServerContainer, issuerContainer.getDockerImageName(), image, managementAuthConfig,
                containerLogConfig, null, mockAttestationAuthority);
    }

    private GenericContainer<?> unconfiguredVerifier(final String surname, final Boolean monitoringOauthEnabled) {
        final var image = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
        image.setSurname(surname);
        image.setManagementOauthEnabled(null);
        image.setMonitoringOauthEnabled(monitoringOauthEnabled);
        return VerifierContainerConfig.createVerifierContainer(verifierContainer.getNetwork(), dbTestContainer,
                verifierConfig, verifierContainer.getDockerImageName(), image, managementAuthConfig, null,
                containerLogConfig);
    }

    /** Both outcomes end the wait: a service that refuses to start must not cost the whole startup timeout. */
    private static final class StartedOrStopped extends AbstractWaitStrategy {

        @Override
        protected void waitUntilReady() {
            await().atMost(startupTimeout)
                    .pollInterval(Duration.ofMillis(500))
                    .until(() -> !waitStrategyTarget.isRunning() || waitStrategyTarget.getLogs().contains(STARTED));
        }
    }
}
