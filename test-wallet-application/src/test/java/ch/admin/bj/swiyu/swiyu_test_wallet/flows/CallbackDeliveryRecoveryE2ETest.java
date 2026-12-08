package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.WebhookCallback;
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
import org.mockserver.matchers.MatchType;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.LogEventRequestAndResponse;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.ISSUER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.VERIFIER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.JsonBody.json;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
@Tag(ReportingTags.EDGE_CASE)
class CallbackDeliveryRecoveryE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1687",
            summary = "Credential Issuer redelivers an issued notification after a temporary business callback outage",
            description = """
                    Given a Business Issuer with a callback sink that returns HTTP 503 once for one management event.
                    When the Wallet legitimately collects the Credential.
                    Then issuance completes and the Issuer automatically delivers the same ISSUED notification
                    after the sink recovers, allowing the Business Issuer to read the correct state.
                    Spec: Generic Issuer README Webhook Callbacks, at-least-once delivery;
                    RFC 9110 section 15.6.4 (503 Service Unavailable).
                    """)
    @Tag(ReportingTags.UCI_I1D_CREATE_WEBHOOK_STATUS_CHANGE)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always restore the scoped MockServer expectation.
    void issuerCallback_whenBusinessSinkFailsOnce_thenIssuedEventIsDeliveredAfterRecovery() {
        // Given: fail only the notification of this management entity, not other events.
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final HttpRequest notification = request().withMethod("POST").withPath(ISSUER_CALLBACK_PATH)
                .withBody(json("""
                        {"subject_id":"%s","event_type":"VC_STATUS_CHANGED","event":"ISSUED",
                         "event_trigger":"CREDENTIAL_MANAGEMENT"}
                        """.formatted(offer.getManagementId()), MatchType.ONLY_MATCHING_FIELDS));
        final String outageId = failOnce(notification);
        try {
            // When
            final var credential = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            assertThat(credential.getIssuedCredentials()).hasSize(1);
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

            // Then
            assertRedelivery(notification);
            assertThat(issuerCallbacks()).anySatisfy(callback -> {
                assertThat(callback.getSubjectId()).isEqualTo(offer.getManagementId());
                assertThat(callback.getEvent()).isEqualTo("ISSUED");
                assertThat(callback.getEventTrigger()).isEqualTo(WebhookCallback.EventTriggerEnum.CREDENTIAL_MANAGEMENT);
            });
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        } finally {
            mockServerClient.clear(outageId, ClearType.EXPECTATIONS);
        }
    }

    @Test
    @XrayTest(key = "EIDOMNI-1688",
            summary = "Verifier redelivers a verification notification after a temporary business callback outage",
            description = """
                    Given a legitimate issued Credential and a Business Verifier callback sink that returns HTTP 503 once.
                    When the Wallet completes its authorized presentation.
                    Then the Verifier automatically delivers the same notification after recovery and the Business Verifier
                    can retrieve the unchanged successful result with the expected business data.
                    Spec: Generic Verifier README Webhook Callbacks, at-least-once delivery;
                    RFC 9110 section 15.6.4 (503 Service Unavailable).
                    """)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always restore the scoped MockServer expectation.
    void verifierCallback_whenBusinessSinkFailsOnce_thenVerificationEventIsDeliveredAfterRecovery() {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var presentationRequest = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final HttpRequest notification = request().withMethod("POST").withPath(VERIFIER_CALLBACK_PATH)
                .withBody(json("{\"verification_id\":\"" + verification.getId() + "\"}", MatchType.ONLY_MATCHING_FIELDS));
        final String outageId = failOnce(notification);
        try {
            // When
            wallet.respondToVerification(presentationRequest,
                    entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, presentationRequest));
            final var completed = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(completed, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(completed.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));

            // Then
            assertRedelivery(notification);
            assertThat(verifierManager.getVerificationById(verification.getId()))
                    .usingRecursiveComparison().isEqualTo(completed);
        } finally {
            mockServerClient.clear(outageId, ClearType.EXPECTATIONS);
        }
    }

    private String failOnce(final HttpRequest notification) {
        return mockServerClient.when(notification, Times.exactly(1), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(503))[0].getId();
    }

    private void assertRedelivery(final HttpRequest notification) {
        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            final var deliveries = Arrays.asList(mockServerClient.retrieveRecordedRequestsAndResponses(notification));
            assertThat(deliveries).extracting(delivery -> delivery.getHttpResponse().getStatusCode())
                    .contains(503, 204);
            final var failed = deliveries.stream().filter(delivery -> delivery.getHttpResponse().getStatusCode() == 503)
                    .findFirst().orElseThrow();
            final var originalEvent = JsonConverter.toJsonNode(failed.getHttpRequest().getBodyAsString());
            assertThat(Instant.parse(originalEvent.path("timestamp").asString())).isNotNull();
            assertThat(deliveries.stream().filter(delivery -> delivery.getHttpResponse().getStatusCode() == 204)
                    .map(LogEventRequestAndResponse::getHttpRequest)
                    .map(delivery -> JsonConverter.toJsonNode(delivery.getBodyAsString())).toList())
                    .contains(originalEvent);
        });
    }
}
