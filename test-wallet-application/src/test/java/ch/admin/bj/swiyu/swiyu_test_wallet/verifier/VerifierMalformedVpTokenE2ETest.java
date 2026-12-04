package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.sql.SQLException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Regression of pentest finding INF-SRC-22 "Verifier: Unhandled Null Values" on the delivered Verifier image: a Wallet
 * OID4VP presentation whose {@code vp_token} entry for the requested Credential Query id is {@code null} (example 1) or
 * {@code [null]} (example 2) answered HTTP 500 with a NullPointerException.
 *
 * <p>The invariant is that a malicious Wallet never gets a server error: the Verifier answers 4xx, never exposes claims,
 * and the verification ends FAILED. Error descriptions are the ones of the Verifier image {@code main} (EIDOMNI-1120,
 * EIDOMNI-1212). Example 4 is covered by {@code VerifierDcqlVctMismatchE2ETest}.
 *
 * <p>Example 3 (a stored verification without DCQL query) is kept here because it still fails on the Verifier image
 * {@code main} (measured 2026-12-04): HTTP 410 while the verification stays PENDING. It is a persistence risk that belongs
 * to a Verifier integration test with a real database; until one exists, this test is the evidence of the defect.
 *
 * <p>The other malformed shapes (empty array, missing id, non-JSON {@code vp_token}, non SD-JWT Presentation,
 * unsupported {@code SWIYU-API-Version}) pass on {@code main} and are Verifier-internal parsing and validation risks: they
 * belong to Verifier unit and integration tests.
 *
 * <p>The Wallet is Swiss-conformant ({@code direct_post.jwt}, Swiss verification profile §8). The {@code direct_post}
 * variant reproduces the exact pentest request on a verification created with {@code response_mode=direct_post}.
 */
@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseWallet(dpop = true, encryption = true)
@Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
@Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
class VerifierMalformedVpTokenE2ETest extends BaseTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** How the Wallet sends the Authorization Response (OID4VP 1.0 §8.2 and §8.3.1). */
    enum Transport { DIRECT_POST, DIRECT_POST_JWT }

    static Stream<Arguments> pentestNullEntries() {
        final Map<String, Object> nullEntry = new LinkedHashMap<>();
        nullEntry.put(DEFAULT_CREDENTIAL_ID, null);
        final List<Arguments> cases = List.of(
                Arguments.of("entry is null (INF-SRC-22 example 1)", nullEntry,
                        "Vp token entry for requested credential id " + DEFAULT_CREDENTIAL_ID + " must not be null"),
                Arguments.of("entry is [null] (INF-SRC-22 example 2)",
                        Map.of(DEFAULT_CREDENTIAL_ID, Arrays.asList((Object) null)),
                        "Vp token list for requested credential id " + DEFAULT_CREDENTIAL_ID
                                + " must not contain null entries"));
        return Stream.of(Transport.values())
                .flatMap(transport -> cases.stream().map(c -> Arguments.of(
                        transport, c.get()[0], c.get()[1], c.get()[2])));
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("pentestNullEntries")
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Verifier rejects a vp_token whose entry for the requested id is null and fails the verification",
            description = """
                    Given a pending DCQL verification with one Credential Query, answered with direct_post or direct_post.jwt.
                    When a malicious Wallet sends a vp_token whose entry for the query id is null or [null].
                    Then the Verifier answers HTTP 400 invalid_presentation_submission (never 500), the verification is FAILED without claims, and one callback is sent.
                    Deviation: the vp_token does not hold a non-empty array of Presentations under the requested id.
                    Spec: OID4VP 1.0 §8.1 (vp_token) and §8.6; pentest INF-SRC-22 examples 1 and 2.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2D_STORE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    void presentation_whenVpTokenEntryIsNull_thenInvalidPresentationSubmissionAndVerificationFails(
            final Transport transport, final String scenario, final Map<String, Object> vpToken,
            final String expectedDescription
    ) {
        // Given
        final ManagementResponse verification = createVerification(transport);
        final RequestObject requestObject = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final int callbacksBefore = awaitStableVerifierCallbacks();

        // When
        final HttpClientErrorException error = assertThrows(HttpClientErrorException.class,
                () -> send(transport, requestObject, vpToken),
                scenario + ": the Verifier must answer 4xx, never 5xx");
        final JsonNode result = readManagement(verification.getId());

        // Then
        ApiErrorAssert.assertThat(error)
                .hasStatus(400)
                .hasError("invalid_transaction_data")
                .hasDetail("invalid_presentation_submission")
                .hasErrorCode("invalid_presentation_submission")
                .hasErrorDescription(expectedDescription);
        assertThat(result.path("state").asText())
                .isEqualTo("FAILED");
        assertThat(result.at("/wallet_response/error_code").asText())
                .isEqualTo("invalid_presentation_submission");
        assertThat(result.at("/wallet_response/credential_subject_data").isMissingNode())
                .as("A rejected response must not expose claims")
                .isTrue();
        awaitOneVerifierCallback(callbacksBefore);
        assertThat(awaitStableVerifierCallbacks())
                .isEqualTo(callbacksBefore + 1);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Verifier rejects a presentation for a stored verification without DCQL query and fails it",
            description = """
                    Given a pending verification whose stored dcql_query is null, as a verification created before DCQL became mandatory.
                    When the Wallet sends a valid encrypted holder-bound DCQL presentation with SWIYU-API-Version 2.
                    Then the Verifier answers HTTP 400 invalid_presentation_submission (never 500), the verification is FAILED without claims, and one callback is sent.
                    Spec: OID4VP 1.0 §8.6; pentest INF-SRC-22 example 3; expected result is the Verifier's own contract (DcqlPresentationVerificationService, EIDOMNI-1120). The legacy row is simulated in the Verifier database, as migration V2.0.0 keeps pending rows without dcql_query.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    void presentation_whenStoredVerificationHasNoDcqlQuery_thenInvalidPresentationSubmissionAndVerificationFails()
            throws SQLException {
        // Given
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final WalletBatchEntry credentials = wallet.collectOffer(toUri(offer.getOfferDeeplink()));
        final ManagementResponse verification = createVerification(Transport.DIRECT_POST_JWT);
        final RequestObject requestObject = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final String presentation = credentials.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject);
        clearStoredDcqlQuery(verification.getId());
        final int callbacksBefore = awaitStableVerifierCallbacks();

        // When
        final HttpClientErrorException error = assertThrows(HttpClientErrorException.class,
                () -> wallet.respondToVerificationWithVpTokens(requestObject, List.of(presentation)),
                "The Verifier must answer 4xx, never 5xx");
        final JsonNode result = readManagement(verification.getId());

        // Then
        ApiErrorAssert.assertThat(error)
                .hasStatus(400)
                .hasError("invalid_transaction_data")
                .hasErrorCode("invalid_presentation_submission")
                .hasErrorDescription("No DCQL query configured for this verification request");
        assertThat(result.path("state").asText())
                .isEqualTo("FAILED");
        assertThat(result.at("/wallet_response/credential_subject_data").isMissingNode())
                .isTrue();
        awaitOneVerifierCallback(callbacksBefore);
        assertThat(awaitStableVerifierCallbacks())
                .isEqualTo(callbacksBefore + 1);
    }

    private ManagementResponse createVerification(final Transport transport) {
        final var request = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL();
        return (transport == Transport.DIRECT_POST_JWT ? request.encrypted() : request.unencrypted())
                .createManagementResponse();
    }

    private void send(final Transport transport, final RequestObject requestObject, final Map<String, Object> vpToken) {
        if (transport == Transport.DIRECT_POST) {
            wallet.respondToVerificationWithRawVpToken(requestObject, JSON.writeValueAsString(vpToken));
            return;
        }
        final Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("vp_token", vpToken);
        payload.put("state", requestObject.getState());
        wallet.respondToVerificationWithEncryptedPayload(requestObject, JSON.writeValueAsString(payload));
    }

    /** Simulates a verification stored before DCQL was mandatory (pentest INF-SRC-22 example 3). */
    private void clearStoredDcqlQuery(final UUID verificationId) throws SQLException {
        final String sql = "UPDATE " + currentVerifier.imageConfig().getDbSchema()
                + ".management SET dcql_query = NULL WHERE id = ?";
        try (var update = connection.prepareStatement(sql)) {
            update.setObject(1, verificationId);
            assertThat(update.executeUpdate())
                    .as("exactly the verification under test is changed")
                    .isEqualTo(1);
        }
    }

    private JsonNode readManagement(final UUID id) {
        return JSON.readTree(restClient.get()
                .uri(currentVerifier.serviceUrl() + "/management/api/verifications/" + id)
                .retrieve()
                .body(String.class));
    }
}
