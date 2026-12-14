package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ContainerLogConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.ResponseEntity;
import org.testcontainers.containers.GenericContainer;
import tools.jackson.databind.JsonNode;

import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.awaitility.Awaitility.await;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@Disabled("DID signing health checks are temporarily disabled")
class DidSigningHealthTest extends BaseTest {

    @Autowired
    private ContainerLogConfig containerLogConfig;

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Credential Issuer verifies its own SD-JWT and status signing keys against its DID",
            description = """
                    Given an Issuer with registry health checks enabled and two distinct signing keys.
                    When the scheduled checks sign and verify their test JWTs.
                    Then both checks report the expected DID key without a signing or resolution error.
                    Spec: Unknown. Product health check.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    void issuerHealth_whenSigningKeysMatchDid_thenBothSigningChecksSucceed() throws NoSuchAlgorithmException {
        assertIssuerSigningChecks("ES256");
    }

    @Test
    @XrayTest(key = "EIDOMNI-XXX",
            summary = "Credential Issuer verifies its Ed25519 credential and status signing keys",
            description = """
                    Given an Issuer with two Ed25519 keys published in its DID.
                    When the scheduled signing checks run.
                    Then both checks report the expected key IDs without errors.
                    Spec: Unknown. Product health check.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    void issuerHealth_whenEd25519KeysMatchDid_thenBothSigningChecksSucceed() throws NoSuchAlgorithmException {
        assertIssuerSigningChecks("Ed25519");
    }

    private void assertIssuerSigningChecks(final String algorithm) throws NoSuchAlgorithmException {
        // Given
        final var identity = DidSigningFixtures.issuerIdentity(algorithm, algorithm);
        mockServices.registerIssuer(identity);
        final var image = IssuerVariant.SIGNED_METADATA.imageConfig(issuerImageConfig);
        image.setSurname("did_health_" + UUID.randomUUID().toString().substring(0, 8));
        try (var issuer = IssuerContainerConfig.createIssuerContainer(issuerContainer.getNetwork(), dbTestContainer,
                identity, mockServerContainer, issuerContainer.getDockerImageName(), image, managementAuthConfig,
                containerLogConfig, null, mockAttestationAuthority)
                .withEnv("REGISTRY_HEALTH_CHECKS_ENABLED", "true")) {
            issuer.start();

            // When the scheduled checks run, the Issuer health endpoint reports both keys and the aggregate status.
            await().alias("Issuer " + algorithm + " health").atMost(Duration.ofSeconds(20)).untilAsserted(() -> {
                final var response = readHealth(issuer, "issuer");
                final var health = response.getBody();
                assertThat(health).isNotNull();
                final var sdJwt = health.path("details").path("sdJwtSigningKey");
                final var status = health.path("details").path("statusListSigningKey");

                // Then
                assertSoftly(softly -> {
                    softly.assertThat(response.getStatusCode().value()).isEqualTo(200);
                    softly.assertThat(health.path("status").asString("")).isEqualTo("UP");
                    softly.assertThat(sdJwt.path("signingKeyVerificationMethod").asString(""))
                            .isEqualTo(identity.getIssuerAssertKeyId());
                    softly.assertThat(sdJwt.has("error") || sdJwt.has("failedDids"))
                            .as("Issuer %s SD-JWT signing key check %s", algorithm, sdJwt)
                            .isFalse();
                    softly.assertThat(status.path("signingKeyVerificationMethod").asString(""))
                            .isEqualTo(identity.getIssuerAuthKeyId());
                    softly.assertThat(status.has("error") || status.has("failedDids"))
                            .as("Issuer %s status list signing key check %s", algorithm, status)
                            .isFalse();
                });
            });
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Verifier verifies its own Request Object signing key against its DID",
            description = """
                    Given a Verifier with a signing key published under authentication.
                    When the scheduled signing check signs and verifies a test JWT.
                    Then it reports the expected DID key without a signing error.
                    Spec: Unknown. Product health check.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    void verifierHealth_whenSigningKeyMatchesDid_thenSigningCheckSucceeds() throws NoSuchAlgorithmException {
        assertVerifierSigningCheck("ES256");
    }

    @Test
    @XrayTest(key = "EIDOMNI-XXX",
            summary = "Verifier verifies its Ed25519 Request Object signing key",
            description = """
                    Given a Verifier with an Ed25519 authentication key published in its DID.
                    When the scheduled signing check runs.
                    Then the check reports the expected key ID without errors.
                    Spec: Unknown. Product health check.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    void verifierHealth_whenEd25519KeyMatchesDid_thenSigningCheckSucceeds() throws NoSuchAlgorithmException {
        assertVerifierSigningCheck("Ed25519");
    }

    private void assertVerifierSigningCheck(final String algorithm) throws NoSuchAlgorithmException {
        // Given
        final var identity = DidSigningFixtures.verifierIdentity(algorithm);
        mockServices.registerVerifier(identity);
        final var image = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
        image.setSurname("did_health_" + UUID.randomUUID().toString().substring(0, 8));
        try (var verifier = VerifierContainerConfig.createVerifierContainer(verifierContainer.getNetwork(),
                dbTestContainer, identity, verifierContainer.getDockerImageName(), image, managementAuthConfig,
                null, containerLogConfig).withEnv("SIGNING_KEY_VERIFICATION_ENABLED", "true")) {
            verifier.start();

            // When
            final var signing = signingCheck(verifier, "verifier", "signingKeyVerification");

            // Then
            assertThat(signing.path("signingKeyVerificationMethod").asString(""))
                    .isEqualTo(identity.getVerifierAuthKeyId());
            assertThat(signing.has("signingError"))
                    .as("Verifier %s signing key check %s", algorithm, signing)
                    .isFalse();
        }
    }

    private JsonNode signingCheck(final GenericContainer<?> container, final String component, final String check) {
        return await().alias(component + " " + check).atMost(Duration.ofSeconds(20)).until(
                () -> readHealth(container, component).getBody().path("details").path(check),
                result -> result.has("lastExecution"));
    }

    private ResponseEntity<JsonNode> readHealth(final GenericContainer<?> container, final String component) {
        final String endpoint = "http://%s:%d/actuator/health/%s".formatted(
                container.getHost(), container.getMappedPort(8080), component);
        return restClient.get().uri(endpoint).retrieve()
                .onStatus(status -> status.value() == 503, (request, response) -> { })
                .toEntity(JsonNode.class);
    }
}
