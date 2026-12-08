package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class PartialBatchIssuanceE2ETest extends BaseTest {

    @ParameterizedTest(name = "Wallet requests {0} credentials")
    @ValueSource(ints = {1, 3})
    @XrayTest(key = "EIDOMNI-1694",
            summary = "Protected partial batch issuance returns exactly the requested credentials",
            description = """
                    Given an Issuer offering batch issuance and a Wallet choosing fewer proofs than the advertised maximum.
                    When the Wallet collects the offer through the protected issuance flow.
                    Then the Issuer returns exactly one credential per proof, with the expected claims, distinct holder keys
                    and status-list indexes, and all returned credentials satisfy independent encrypted verification requests.
                    Spec: OID4VCI 1.0 sections 8.2 and 8.3; Swiss issuance profile sections 8.3, 12.2.4 and 14.6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void credentialBatch_whenWalletRequestsFewerProofs_thenEachReturnedCredentialCanBeVerified(final int count) {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);

        // When
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), count);

        // Then
        assertThat(entry.getIssuerMetadata().getBatchCredentialIssuance().getBatchSize())
                .isGreaterThan(count);
        assertThat(entry.getProofs())
                .hasSize(count);
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(count)
                .areUnique()
                .haveUniqueHolderBindingKeys()
                .haveUniqueStatusListIndexes()
                .allHaveExactlyInAnyOrderDisclosures(claims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        for (int index = 0; index < count; index++) {
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withUniversityDCQL()
                    .encrypted()
                    .createManagementResponse();
            final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
            final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(index, request);
            wallet.respondToVerification(request, presentation);
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        }
    }

    @Test
    @XrayTest(key = "EIDOMNI-1695",
            summary = "Deferred partial batch retains the requested proof count and final credential data",
            description = """
                    Given an Issuer deferring a batch of three requested credentials and a protected Wallet.
                    When the Business Issuer supplies final claims and marks the offer ready, and the Wallet collects it.
                    Then the encrypted deferred response contains exactly three credentials with the updated claims
                    and distinct holder keys; each credential satisfies an independent encrypted verification request.
                    Spec: OID4VCI 1.0 sections 8.3, 9.1 and 9.2; Swiss issuance profile sections 8.3, 9 and 14.6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void deferredBatch_whenReadyWithUpdatedClaims_thenRequestedCredentialsCanBeVerified() {
        // Given
        final int count = 3;
        final var initialClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        final var finalClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        finalClaims.put(CredentialSubjectFixtures.NUMBER_MANDATORY_CLAIM_KEY, 15.0);
        final var offer = issuerManager.createDeferredCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, initialClaims);
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), count);
        entry.setCNonce(wallet.collectCNonce(entry));
        entry.createProofs();

        // When
        final var pending = wallet.postCredentialRequest(entry);

        // Then
        assertThat(entry.getIssuerMetadata().getBatchCredentialIssuance().getBatchSize())
                .isGreaterThan(count);
        assertThat(entry.getProofs())
                .hasSize(count);
        assertThat(entry.getTransactionId())
                .isNotNull();
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
        CredentialResponseAssert.assertThat(pending)
                .hasCode(202)
                .hasTransactionId(entry.getTransactionId())
                .hasInterval()
                .isResponseEncrypted();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);

        // When
        issuerManager.updateCredentialForDeferredFlowRequestCreation(offer.getManagementId(), finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.READY);
        final var issued = wallet.getCredentialFromTransactionId(entry);

        // Then
        CredentialResponseAssert.assertThat(issued)
                .hasCode(200)
                .hasNotTransactionId()
                .hasNotInterval()
                .isResponseEncrypted();
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(count)
                .areUnique()
                .haveUniqueHolderBindingKeys()
                .haveUniqueStatusListIndexes()
                .allHaveExactlyInAnyOrderDisclosures(finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        for (int index = 0; index < count; index++) {
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withUniversityDCQL()
                    .encrypted()
                    .createManagementResponse();
            final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
            final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(index, request);
            wallet.respondToVerification(request, presentation);
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        }
    }
}
