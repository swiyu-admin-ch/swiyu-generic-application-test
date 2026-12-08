package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class SharedStatusListLifecycleE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1698",
            summary = "An independent credential on the same status list remains valid during batch suspension",
            description = """
                    Given a three-credential batch and a separate Wallet's credential on the same fresh status list.
                    When the Business Issuer suspends the batch, the independent Wallet completes a normal verification.
                    Then its credential remains valid. When the Business Issuer restores the batch, all its members
                    are valid again in new verifications and the independent offer is still issued.
                    Spec: Token Status List draft 20 section 4.2, Swiss VC profile section 7.1;
                    management transitions and independent offer state are business API invariants.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void sharedStatusList_whenBatchSuspendedAndRestored_thenIndependentCredentialStaysValid() {
        // Given
        final var statusList = issuerManager.createStatusList(100000, 2);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var batchOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var independentOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var independentWallet = newWallet();
        final var batch = wallet.collectOffer(toUri(batchOffer.getOfferDeeplink()), 3);
        final var independentEntry = independentWallet.collectOffer(toUri(independentOffer.getOfferDeeplink()), 1);
        final var batchStatusReferences = batch.getIssuedCredentials().stream()
                .map(credential -> JwtSupport.decodePayloadToJsonNode(credential.split("~", 2)[0])
                        .path("status").path("status_list"))
                .toList();
        final var independentStatusReference = JwtSupport.decodePayloadToJsonNode(
                        independentEntry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");

        assertThat(batchStatusReferences)
                .hasSize(3)
                .allSatisfy(reference -> {
                    assertThat(reference.path("uri").asString())
                            .isEqualTo(statusList.getStatusRegistryUrl());
                    assertThat(reference.path("idx").asInt())
                            .isNotEqualTo(independentStatusReference.path("idx").asInt());
                });
        assertThat(independentStatusReference.path("uri").asString())
                .isEqualTo(statusList.getStatusRegistryUrl());
        issuerManager.verifyStatus(batchOffer.getManagementId(), CredentialStatusType.ISSUED);
        issuerManager.verifyStatus(independentOffer.getManagementId(), CredentialStatusType.ISSUED);

        // When
        issuerManager.updateState(batchOffer.getManagementId(), UpdateCredentialStatusRequestType.SUSPENDED);

        // Then
        issuerManager.verifyStatus(batchOffer.getManagementId(), CredentialStatusType.SUSPENDED);
        issuerManager.verifyStatus(independentOffer.getManagementId(), CredentialStatusType.ISSUED);
        final var independentVerification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL()
                .encrypted()
                .createManagementResponse();
        final var independentRequest = independentWallet.getVerificationRequestObject(independentVerification.getVerificationDeeplink());
        final var independentPresentation = independentEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, independentRequest);
        independentWallet.respondToVerification(independentRequest, independentPresentation);
        final var independentResult = verifierManager.verifyState(independentVerification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(independentResult, DEFAULT_CREDENTIAL_ID, true, VALID);

        // When
        issuerManager.updateState(batchOffer.getManagementId(), UpdateCredentialStatusRequestType.ISSUED);

        // Then
        issuerManager.verifyStatus(batchOffer.getManagementId(), CredentialStatusType.ISSUED);
        issuerManager.verifyStatus(independentOffer.getManagementId(), CredentialStatusType.ISSUED);
        for (int index = 0; index < batch.getIssuedCredentials().size(); index++) {
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withUniversityDCQL()
                    .encrypted()
                    .createManagementResponse();
            final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
            final var presentation = batch.createSelectiveDisclosurePresentationForSdJwtIndex(index, request);
            wallet.respondToVerification(request, presentation);
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        }
    }
}
