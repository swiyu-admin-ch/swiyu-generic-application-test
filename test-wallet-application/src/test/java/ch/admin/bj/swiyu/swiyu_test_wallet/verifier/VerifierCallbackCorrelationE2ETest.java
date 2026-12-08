package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationErrorResponseCode;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.VERIFIER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockserver.model.HttpRequest.request;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierCallbackCorrelationE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1710",
            summary = "Callbacks identify independent successful and declined verifications",
            description = """
                    Given three independent Business Verifier requests with their own identifiers.
                    When the Holder consents to two legitimate selective presentations and declines a third,
                    the Business Verifier receives notifications identifying the completed requests.
                    Then reading the results using those identifiers returns the two corresponding requested
                    data sets and the declined outcome without credential data.
                    Spec: OID4VP 1.0 sections 8.1 and 8.5; Swiss verification profile section 8 and 8.5.
                    Callback payload and at-least-once delivery are Generic Verifier management API contracts.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void businessCallbacks_whenIndependentSessionsCompleteOrAreDeclined_thenEachIdentifiesItsResult() {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var nameSession = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var jobSession = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("job_title")))
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var declinedSession = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure().encrypted()
                .createManagementResponse();
        final Set<String> sessionIds = Set.of(nameSession.getId().toString(),
                jobSession.getId().toString(), declinedSession.getId().toString());
        final var nameRequest = wallet.getVerificationRequestObject(nameSession.getVerificationDeeplink());
        final var jobRequest = wallet.getVerificationRequestObject(jobSession.getVerificationDeeplink());
        final var declinedRequest = wallet.getVerificationRequestObject(declinedSession.getVerificationDeeplink());

        // When each response follows its own ordinary consent decision
        wallet.respondToVerification(jobRequest, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, jobRequest));
        final String errorDescription = "Holder declined to share the requested credential";
        final var redirect = wallet.respondToVerificationWithError(declinedRequest, "access_denied", errorDescription);
        assertThat(redirect)
                .isEmpty();
        wallet.respondToVerification(nameRequest, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, nameRequest));

        // Then the successful callback sink receives notifications for all three requests.
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() ->
                assertThat(callbacksFor(sessionIds))
                        .extracting(callback -> callback.path("verification_id").asString())
                        .contains(nameSession.getId().toString(), jobSession.getId().toString(), declinedSession.getId().toString()));

        final var callbacks = callbacksFor(sessionIds);
        assertThat(callbacks)
                .allSatisfy(callback -> {
                    assertThat(callback.properties())
                            .extracting(Map.Entry::getKey)
                            .containsExactlyInAnyOrder("verification_id", "timestamp");
                    assertThat(Instant.parse(callback.path("timestamp").asString()))
                            .isNotNull();
                });
        for (final var callback : callbacks) {
            final UUID callbackId = UUID.fromString(callback.path("verification_id").asString());
            final var result = verifierManager.getVerificationById(callbackId);
            assertThat(result.getId())
                    .isEqualTo(callbackId);
            if (callbackId.equals(declinedSession.getId())) {
                assertThat(result.getState())
                        .isEqualTo(VerificationStatus.FAILED);
                assertThat(result.getWalletResponse().getErrorCode())
                        .isEqualTo(VerificationErrorResponseCode.ACCESS_DENIED);
                assertThat(result.getWalletResponse().getErrorDescription())
                        .isEqualTo(errorDescription);
                assertThat(result.getWalletResponse().getDcqlResponse())
                        .isNullOrEmpty();
            } else {
                assertThat(result.getState())
                        .isEqualTo(VerificationStatus.SUCCESS);
                final String requestedClaim = callbackId.equals(nameSession.getId()) ? "name" : "job_title";
                assertThat(result.getWalletResponse().getDcqlResponse())
                        .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(requestedClaim, List.of(claims.get(requestedClaim)))));
            }
        }
    }

    private List<JsonNode> callbacksFor(final Set<String> sessionIds) {
        return Arrays.stream(mockServerClient.retrieveRecordedRequests(request().withPath(VERIFIER_CALLBACK_PATH)))
                .map(callback -> JsonConverter.toJsonNode(callback.getBodyAsString()))
                .filter(callback -> sessionIds.contains(callback.path("verification_id").asString()))
                .toList();
    }
}
