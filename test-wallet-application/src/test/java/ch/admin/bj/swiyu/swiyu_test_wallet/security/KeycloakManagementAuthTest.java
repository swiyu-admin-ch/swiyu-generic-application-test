package ch.admin.bj.swiyu.swiyu_test_wallet.security;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.MANAGEMENT_KEYCLOAK)
@UseVerifiers(VerifierVariant.MANAGEMENT_KEYCLOAK)
class KeycloakManagementAuthTest extends BaseTest {

    private static final String INVALID_BEARER_TOKEN =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIiLCJleHAiOjQ3MjM2NDgwMDB9.invalid-signature";
    private static final String MALFORMED_BEARER_TOKEN = "not-a-jwt";

    @Test
    @XrayTest(
            key = "EIDOMNI-1056",
            summary = "Issuer management endpoints are protected by Keycloak JWT authentication",
            description = """
                    This test validates that issuer OID4VCI metadata endpoints remain public while issuer management
                    credential and status-list endpoints reject missing or invalid bearer tokens and accept a valid
                    Keycloak client-credentials token.
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_C2_GET_THE_CURRENT_STATUS_OF_AN_OFFER)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    @Tag(ReportingTags.UCI_S2_RETRIEVE_STATUS_LIST)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void issuerManagement_withKeycloakAuth_thenPublicMetadataAndProtectedManagementBehaveCorrectly() {
        // Given
        final String unknownId = UUID.randomUUID().toString();

        // Then
        assertOkGet(issuerUrl("/oid4vci/.well-known/openid-configuration"));
        assertOkGet(issuerUrl("/oid4vci/.well-known/oauth-authorization-server"));
        assertOkGet(issuerUrl("/oid4vci/.well-known/openid-credential-issuer"));

        assertUnauthorizedPost(issuerUrl("/management/api/credentials"));
        assertUnauthorizedGet(issuerUrl("/management/api/credentials/" + unknownId));
        assertUnauthorizedPost(issuerUrl("/management/api/status-list"));
        assertUnauthorizedGet(issuerUrl("/management/api/status-list/" + unknownId));

        assertUnauthorizedPostWithBearer(issuerUrl("/management/api/credentials"), INVALID_BEARER_TOKEN);
        assertUnauthorizedGetWithBearer(issuerUrl("/management/api/credentials/" + unknownId), INVALID_BEARER_TOKEN);
        assertUnauthorizedPostWithBearer(issuerUrl("/management/api/status-list"), INVALID_BEARER_TOKEN);
        assertUnauthorizedGetWithBearer(issuerUrl("/management/api/status-list/" + unknownId), INVALID_BEARER_TOKEN);

        // When
        final CredentialWithDeeplinkResponse credential = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile()
        );

        // Then
        assertThat(credential.getManagementId()).isNotNull();
        assertThat(issuerManager.getCredentialById(credential.getManagementId()).getStatus())
                .isEqualTo(CredentialStatusType.OFFERED);
        assertUnauthorizedGet(issuerUrl("/management/api/credentials/" + credential.getManagementId()));
        assertUnauthorizedGetWithBearer(
                issuerUrl("/management/api/credentials/" + credential.getManagementId()),
                INVALID_BEARER_TOKEN
        );
        assertUnauthorizedGet(issuerUrl("/management/api/status-list/" + getCurrentStatusList().getId()));
        assertUnauthorizedGetWithBearer(
                issuerUrl("/management/api/status-list/" + getCurrentStatusList().getId()),
                INVALID_BEARER_TOKEN
        );
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1094",
            summary = "Verifier management endpoints are protected by Keycloak JWT authentication",
            description = """
                    This test validates that verifier OID4VP wallet-facing metadata remains public while verifier
                    management endpoints reject missing or invalid bearer tokens and accept a valid Keycloak
                    client-credentials token.
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void verifierManagement_withKeycloakAuth_thenPublicWalletEndpointsAndProtectedManagementBehaveCorrectly() {
        // Given
        final String unknownId = UUID.randomUUID().toString();

        // Then
        assertOkGet(verifierUrl("/oid4vp/api/openid-client-metadata.json"));

        assertUnauthorizedPost(verifierUrl("/management/api/verifications"));
        assertUnauthorizedGet(verifierUrl("/management/api/verifications/" + unknownId));
        assertUnauthorizedPostWithBearer(verifierUrl("/management/api/verifications"), INVALID_BEARER_TOKEN);
        assertUnauthorizedGetWithBearer(verifierUrl("/management/api/verifications/" + unknownId), INVALID_BEARER_TOKEN);

        // When
        final ManagementResponse verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL(false)
                .createManagementResponse();

        // Then
        assertThat(verification.getId()).isNotNull();
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);
        assertUnauthorizedGet(verifierUrl("/management/api/verifications/" + verification.getId()));
        assertUnauthorizedGetWithBearer(
                verifierUrl("/management/api/verifications/" + verification.getId()),
                INVALID_BEARER_TOKEN
        );
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1095",
            summary = "Management endpoints reject malformed authorization headers",
            description = """
                    This test validates that issuer and verifier management endpoints reject malformed or unsupported
                    Authorization headers when Keycloak JWT resource-server authentication is configured.
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_S2_RETRIEVE_STATUS_LIST)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void managementEndpoints_withMalformedAuthorizationHeaders_thenIssuerAndVerifierRejectRequests() {
        // Given
        final String statusListUrl = issuerUrl("/management/api/status-list/" + getCurrentStatusList().getId());
        final ManagementResponse verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL(false)
                .createManagementResponse();
        final String verificationUrl = verifierUrl("/management/api/verifications/" + verification.getId());

        // Then
        assertAuthenticationRejectedGet(statusListUrl, "Basic dXNlcjpwYXNzd29yZA==");
        assertAuthenticationRejectedGet(statusListUrl, "Bearer");
        assertAuthenticationRejectedGet(statusListUrl, "Bearer ");
        assertAuthenticationRejectedGet(statusListUrl, "Bearer " + MALFORMED_BEARER_TOKEN);

        assertAuthenticationRejectedGet(verificationUrl, "Basic dXNlcjpwYXNzd29yZA==");
        assertAuthenticationRejectedGet(verificationUrl, "Bearer");
        assertAuthenticationRejectedGet(verificationUrl, "Bearer ");
        assertAuthenticationRejectedGet(verificationUrl, "Bearer " + MALFORMED_BEARER_TOKEN);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1096",
            summary = "Issuer and verifier workflow succeeds with Keycloak-protected management APIs",
            description = """
                    This test validates that authenticated management calls can create an issuer credential offer and a
                    verifier verification request while wallet-facing OID4VCI and OID4VP endpoints remain usable for a
                    complete issuance and presentation workflow.
                    """
    )
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void securedIssuerVerifierFlow_withKeycloakManagementAuth_thenWalletCanCompleteVerification() {
        // Given
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile()
        );
        final WalletBatchEntry batchEntry = wallet.collectOffer(toUri(offer.getOfferDeeplink()));
        final String verifiableCredential = batchEntry.getIssuedCredentials().getFirst();

        final ManagementResponse verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL(false)
                .createManagementResponse();
        final RequestObject verificationDetails = wallet.getVerificationRequestObject(
                verification.getVerificationDeeplink()
        );
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);

        // When
        wallet.setUseEncryption(false);
        wallet.respondToVerification(verificationDetails, verifiableCredential);

        // Then
        verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertUnauthorizedGet(verifierUrl("/management/api/verifications/" + verification.getId()));
        assertUnauthorizedGetWithBearer(
                verifierUrl("/management/api/verifications/" + verification.getId()),
                INVALID_BEARER_TOKEN
        );
    }

    @ParameterizedTest(name = "/actuator/{0}")
    @MethodSource("monitoringEndpoints")
    @XrayTest(
            key = "EIDOMNI-1818",
            summary = "Monitoring endpoints require a token and never disclose a secret",
            description = """
                    Given a Credential Issuer and a Verifier protected by Keycloak, with the monitoring exposure of the product.
                    When the health, info, prometheus, and env endpoints are read without a token and then with a valid one.
                    Then they answer HTTP 401 without a token and HTTP 200 with one, the values of passwords, client secrets, and
                    private keys are masked, and the Wallet-facing metadata stays public.
                    Spec: RFC 6750 §3.1 for the refusal; the masking is a product security requirement.
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    @Disabled("Story : EIDOMNI-1533")
    void actuator_whenOAuthIsEnabled_thenTokenIsRequiredAndSecretsAreMasked(
            final String endpoint,
            final List<String> issuerContent,
            final List<String> verifierContent) {
        // Given
        final String issuerActuator = issuerUrl("/actuator/" + endpoint);
        final String verifierActuator = verifierUrl("/actuator/" + endpoint);

        // Then
        assertUnauthorizedGet(issuerActuator);
        assertUnauthorizedGet(verifierActuator);

        // When
        final String issuerMonitoring = authorizedGet(issuerActuator, issuerManagementAccessToken);
        final String verifierMonitoring = authorizedGet(verifierActuator, verifierManagementAccessToken);

        // Then
        assertThat(issuerMonitoring)
                .contains(issuerContent)
                .doesNotContain(privateKeyMaterial(issuerConfig.getIssuerAssertKeyPemString()))
                .doesNotContain(privateKeyMaterial(issuerConfig.getIssuerAuthKeyPemString()));
        assertThat(verifierMonitoring)
                .contains(verifierContent)
                .doesNotContain(privateKeyMaterial(verifierConfig.getVerifierAuthKeyPemString()));
        assertOkGet(issuerUrl("/oid4vci/.well-known/openid-credential-issuer"));
        assertOkGet(verifierUrl("/oid4vp/api/openid-client-metadata.json"));
    }

    /** Content that proves the endpoint was read; for env, that the secrets are present and masked. */
    private static Stream<Arguments> monitoringEndpoints() {
        return Stream.of(
                Arguments.of("health", List.of("\"status\":"), List.of("\"status\":")),
                Arguments.of("info", List.of("{"), List.of("{")),
                Arguments.of("prometheus", List.of("jvm_memory_used_bytes"), List.of("jvm_memory_used_bytes")),
                Arguments.of("env",
                        List.of(masked("POSTGRES_PASSWORD"), masked("SDJWT_KEY"), masked("STATUS_LIST_KEY"),
                                masked("SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET")),
                        List.of(masked("POSTGRES_PASSWORD"), masked("SIGNING_KEY"),
                                masked("SWIYU_TMS_OAUTH_CLIENT_SECRET"))));
    }

    private static String masked(final String variable) {
        return """
                "%1$s":{"origin":"System Environment Property \\"%1$s\\"","value":"******"}""".formatted(variable);
    }

    /** The end of the key: the beginning is the same for every P-256 key, and the line breaks are escaped in JSON. */
    private static String privateKeyMaterial(final String pem) {
        final String key = pem.replaceAll("-----[A-Z ]+-----", "").strip();
        return key.substring(key.length() - 40);
    }

    private String authorizedGet(final String url, final String token) {
        return restClient.get()
                .uri(url)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .retrieve()
                .body(String.class);
    }

    private String issuerUrl(String path) {
        return issuerConfig.getIssuerServiceUrl() + path;
    }

    private String verifierUrl(String path) {
        return "http://%s:%d%s".formatted(
                verifierContainer.getHost(),
                verifierContainer.getMappedPort(8080),
                path
        );
    }

    private void assertOkGet(String url) {
        assertThat(restClient.get()
                .uri(url)
                .accept(MediaType.APPLICATION_JSON)
                .retrieve()
                .toBodilessEntity()
                .getStatusCode()
                .value()).isEqualTo(200);
    }

    private void assertUnauthorizedGet(String url) {
        assertUnauthorized(() -> restClient.get()
                .uri(url)
                .retrieve()
                .toBodilessEntity());
    }

    private void assertUnauthorizedGetWithBearer(String url, String token) {
        assertUnauthorized(() -> restClient.get()
                .uri(url)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .retrieve()
                .toBodilessEntity());
    }

    private void assertAuthenticationRejectedGet(String url, String authorizationHeader) {
        assertThatThrownBy(() -> restClient.get()
                .uri(url)
                .header(HttpHeaders.AUTHORIZATION, authorizationHeader)
                .retrieve()
                .toBodilessEntity())
                .isInstanceOfSatisfying(HttpClientErrorException.class, ex ->
                        assertThat(errorCode(ex)).isIn(400, 401));
    }

    private void assertUnauthorizedPost(String url) {
        assertUnauthorized(() -> restClient.post()
                .uri(url)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of())
                .retrieve()
                .toBodilessEntity());
    }

    private void assertUnauthorizedPostWithBearer(String url, String token) {
        assertUnauthorized(() -> restClient.post()
                .uri(url)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of())
                .retrieve()
                .toBodilessEntity());
    }

    private void assertUnauthorized(Runnable request) {
        assertThatThrownBy(request::run)
                .isInstanceOfSatisfying(HttpClientErrorException.class, ex ->
                        assertThat(errorCode(ex)).isEqualTo(401));
    }
}
