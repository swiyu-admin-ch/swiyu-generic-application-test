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
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.VERIFIER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockserver.model.HttpRequest.request;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class DeferredBusinessNotificationJourneyE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1689",
            summary = "Business follows deferred and issued notifications through to the verified result",
            description = """
                    Given an independent deferred credential offer and a Wallet collecting it normally.
                    When the Business Issuer receives the deferred offer notification, reads its state and
                    supplies the final data, then the Wallet collects the issued credential after the interval.
                    The Business Issuer receives an ISSUED management notification; a subsequent encrypted
                    presentation triggers a Verifier notification, from which the Business Verifier retrieves
                    the corresponding successful result containing the final data.
                    Spec: OID4VCI sections 8.3 and 9.1-9.2; OID4VP section 8.3.1;
                    issuer/verifier WebhookCallback schemas and documented at-least-once delivery.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void businessNotifications_whenDeferredOfferBecomesReadyAndIsPresented_thenBothBusinessesRetrieveCorrectStates()
            throws InterruptedException {
        // Given
        final var initialClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        final var finalClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        finalClaims.put("job_title", "Synthetic final approved role");
        final var offer = issuerManager.createDeferredCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, initialClaims);

        // When the Wallet requests the deferred credential.
        final var entry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        final var pending = entry.getCredentialResponse();
        CredentialResponseAssert.assertThat(pending)
                .hasCode(202)
                .hasInterval()
                .isResponseEncrypted();

        // Then: the business observes the notification before it takes the next management action.
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() ->
                assertThat(issuerCallbacks())
                        .anySatisfy(callback -> {
                            assertThat(callback.getSubjectId())
                                    .isEqualTo(offer.getOfferId());
                            assertThat(callback.getEventType())
                                    .isEqualTo(WebhookCallback.EventTypeEnum.VC_DEFERRED);
                            assertThat(callback.getEventTrigger())
                                    .isEqualTo(WebhookCallback.EventTriggerEnum.CREDENTIAL_OFFER);
                            assertThat(callback.getTimestamp())
                                    .isNotNull();
                        }));
        final var deferredNotice = issuerCallbacks().stream()
                .filter(callback -> offer.getOfferId().equals(callback.getSubjectId()))
                .filter(callback -> callback.getEventType() == WebhookCallback.EventTypeEnum.VC_DEFERRED)
                .findFirst().orElseThrow();
        assertThat(issuerManager.getCredentialOfferStatusById(offer.getManagementId(), deferredNotice.getSubjectId()).getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);

        // When
        issuerManager.updateCredentialForDeferredFlowRequestCreation(offer.getManagementId(), finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.READY);
        TimeUnit.SECONDS.sleep(pending.getBody().get("interval").getAsLong());
        final var issued = wallet.getCredentialFromTransactionId(entry);

        // Then
        CredentialResponseAssert.assertThat(issued)
                .hasCode(200)
                .isResponseEncrypted();
        assertThat(entry.getIssuedCredentials())
                .isNotEmpty();
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() ->
                assertThat(issuerCallbacks())
                        .anySatisfy(callback -> {
                            assertThat(callback.getSubjectId())
                                    .isEqualTo(offer.getManagementId());
                            assertThat(callback.getEventType())
                                    .isEqualTo(WebhookCallback.EventTypeEnum.VC_STATUS_CHANGED);
                            assertThat(callback.getEventTrigger())
                                    .isEqualTo(WebhookCallback.EventTriggerEnum.CREDENTIAL_MANAGEMENT);
                            assertThat(callback.getEvent())
                                    .isEqualTo(CredentialStatusType.ISSUED.getValue());
                            assertThat(callback.getTimestamp())
                                    .isNotNull();
                        }));
        final var issuedNotice = issuerCallbacks().stream()
                .filter(callback -> offer.getManagementId().equals(callback.getSubjectId()))
                .filter(callback -> callback.getEventType() == WebhookCallback.EventTypeEnum.VC_STATUS_CHANGED)
                .filter(callback -> CredentialStatusType.ISSUED.getValue().equals(callback.getEvent()))
                .findFirst().orElseThrow();
        issuerManager.verifyStatus(issuedNotice.getSubjectId(), CredentialStatusType.ISSUED);

        // When the final issued data is presented in a separate verifier session.
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("name"), dcqlClaim("job_title")))
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var verificationRequest = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(verificationRequest,
                entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, verificationRequest));

        // Then: the receiving business uses the actual callback ID to fetch its result.
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() ->
                assertThat(Arrays.stream(mockServerClient.retrieveRecordedRequests(request().withPath(VERIFIER_CALLBACK_PATH)))
                        .map(callback -> JsonConverter.toJsonNode(callback.getBodyAsString()))
                        .filter(callback -> verification.getId().toString().equals(callback.path("verification_id").asString()))
                        .toList())
                        .isNotEmpty());
        final var verifierNotice = Arrays.stream(mockServerClient.retrieveRecordedRequests(request().withPath(VERIFIER_CALLBACK_PATH)))
                .map(callback -> JsonConverter.toJsonNode(callback.getBodyAsString()))
                .filter(callback -> verification.getId().toString().equals(callback.path("verification_id").asString()))
                .findFirst().orElseThrow();
        final var result = verifierManager.verifyState(
                UUID.fromString(verifierNotice.path("verification_id").asString()), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(
                        "name", List.of(finalClaims.get("name")),
                        "job_title", List.of(finalClaims.get("job_title")))));
    }
}
