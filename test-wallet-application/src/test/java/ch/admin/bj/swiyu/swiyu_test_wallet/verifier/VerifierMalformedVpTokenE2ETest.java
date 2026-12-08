package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Verifies that the encrypted response path maps malformed VP Token entries to a failed verification without claims
 * and sends a single callback. Covers INF-SRC-22 examples 1 and 2 on the Swiss-profile {@code direct_post.jwt} path.
 */
@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseWallet(dpop = true, encryption = true)
@Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
@Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
class VerifierMalformedVpTokenE2ETest extends BaseTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static Stream<Arguments> pentestNullEntries() {
        final Map<String, Object> nullEntry = new LinkedHashMap<>();
        nullEntry.put(DEFAULT_CREDENTIAL_ID, null);
        return Stream.of(
                Arguments.of("entry is null (INF-SRC-22 example 1)", nullEntry),
                Arguments.of("entry is [null] (INF-SRC-22 example 2)",
                        Map.of(DEFAULT_CREDENTIAL_ID, Arrays.asList((Object) null))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("pentestNullEntries")
    @XrayTest(
            key = "EIDOMNI-1668",
            summary = "Verifier rejects a vp_token whose entry for the requested id is null and fails the verification",
            description = """
                    Given a pending DCQL verification with one Credential Query and the direct_post.jwt response mode.
                    When a malicious Wallet sends a vp_token whose entry for the query id is null or [null].
                    Then the Verifier answers HTTP 400 invalid_presentation_submission (never 500), the verification is FAILED without claims, and one callback is sent.
                    Deviation: the vp_token does not hold a non-empty array of Presentations under the requested id.
                    Spec: OID4VP 1.0 §8.1 (vp_token) and §8.6; pentest INF-SRC-22 examples 1 and 2.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2D_STORE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    void presentation_whenVpTokenEntryIsNull_thenInvalidPresentationSubmissionAndVerificationFails(
            final String scenario, final Map<String, Object> vpToken
    ) {
        // Given
        final ManagementResponse verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .encrypted()
                .createManagementResponse();
        final RequestObject requestObject = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("vp_token", vpToken);
        payload.put("state", requestObject.getState());
        final int callbacksBefore = awaitStableVerifierCallbacks();

        // When
        final HttpClientErrorException error = assertThrows(HttpClientErrorException.class,
                () -> wallet.respondToVerificationWithEncryptedPayload(requestObject, JSON.writeValueAsString(payload)),
                scenario + ": the Verifier must answer 4xx, never 5xx");
        final JsonNode result = readManagement(verification.getId());

        // Then
        ApiErrorAssert.assertThat(error)
                .hasStatus(400)
                .hasError("invalid_transaction_data")
                .hasDetail("invalid_presentation_submission")
                .hasErrorCode("invalid_presentation_submission");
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

    private JsonNode readManagement(final UUID id) {
        return JSON.readTree(restClient.get()
                .uri(currentVerifier.serviceUrl() + "/management/api/verifications/" + id)
                .retrieve()
                .body(String.class));
    }
}
