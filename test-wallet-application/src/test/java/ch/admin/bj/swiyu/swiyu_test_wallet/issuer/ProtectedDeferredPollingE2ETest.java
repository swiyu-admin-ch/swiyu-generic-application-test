package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class ProtectedDeferredPollingE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1705",
            summary = "Protected deferred polling preserves the transaction until the credential is ready",
            description = """
                    Given a protected Wallet collecting a deferred offer that is not ready.
                    When the Wallet waits for the advertised interval and polls the Deferred Credential Endpoint,
                    then the encrypted 202 response retains the transaction identifier and no credential is issued.
                    After the Business Issuer marks the offer ready, the Wallet waits for the next advertised
                    interval and receives the encrypted 200 response containing the final credentials, without
                    a transaction identifier or interval. A returned credential can be verified successfully.
                    Spec: OID4VCI 1.0 sections 8.3, 9.1 and 9.2; Swiss issuance profile section 9; RFC 9110 section 15.3.3.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void deferredCredential_whenWalletPollsAtAdvertisedInterval_thenPendingAndReadyResponsesAreCorrect()
            throws InterruptedException {
        // Given
        final var initialClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        final var finalClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createDeferredCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, initialClaims);
        final var entry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        final var transactionId = entry.getTransactionId();
        assertThat(transactionId)
                .isNotNull();
        final var initialResponse = entry.getCredentialResponse();
        CredentialResponseAssert.assertThat(initialResponse)
                .hasCode(202)
                .hasTransactionId(transactionId)
                .hasInterval()
                .isResponseEncrypted();
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);

        // When the Wallet respects the advertised interval before its first poll
        TimeUnit.SECONDS.sleep(initialResponse.getBody().get("interval").getAsLong());
        final var pendingResponse = wallet.getCredentialFromTransactionId(entry);

        // Then
        CredentialResponseAssert.assertThat(pendingResponse)
                .hasCode(202)
                .hasTransactionId(transactionId)
                .hasInterval()
                .isResponseEncrypted();
        assertThat(entry.getTransactionId())
                .isEqualTo(transactionId);
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);

        // When
        issuerManager.updateCredentialForDeferredFlowRequestCreation(offer.getManagementId(), finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.READY);
        TimeUnit.SECONDS.sleep(pendingResponse.getBody().get("interval").getAsLong());
        final var issuedResponse = wallet.getCredentialFromTransactionId(entry);

        // Then
        CredentialResponseAssert.assertThat(issuedResponse)
                .hasCode(200)
                .hasNotTransactionId()
                .hasNotInterval()
                .isResponseEncrypted();
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(entry.getProofs().size())
                .areUnique()
                .allHaveExactlyInAnyOrderDisclosures(finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
    }
}
