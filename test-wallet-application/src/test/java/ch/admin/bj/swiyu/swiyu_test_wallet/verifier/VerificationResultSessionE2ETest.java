package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerificationResultSessionE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1709",
            summary = "Interleaved ordinary verifications return their own DCQL business data",
            description = """
                    Given two independent Wallets holding credentials with different synthetic names and two pending
                    encrypted verification requests created by the Business Verifier.
                    When both Wallets complete their own valid verification in reverse creation order.
                    Then the first completion does not change the other pending verification, both results show
                    SUCCESS with their own requested DCQL value, and repeated business reads preserve each result.
                    Spec: OID4VP 1.0 sections 6.3, 8.1 and 8.3.1; Swiss verification profile section 8.
                    The management result's DCQL response shape and lifecycle are product API contracts.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void verificationResults_whenIndependentWalletsCompleteInReverseOrder_thenEachReturnsItsOwnDcqlData() {
        // Given
        final String firstName = "Synthetic Holder One";
        final String secondName = "Synthetic Holder Two";
        final var firstClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        firstClaims.put(CredentialSubjectFixtures.TEXT_MANDATORY_CLAIM_KEY, firstName);
        final var secondClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        secondClaims.put(CredentialSubjectFixtures.TEXT_MANDATORY_CLAIM_KEY, secondName);
        final var firstOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, firstClaims);
        final var secondOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, secondClaims);
        final var secondWallet = newWallet();
        final var firstEntry = wallet.collectOffer(toUri(firstOffer.getOfferDeeplink()), 1);
        final var secondEntry = secondWallet.collectOffer(toUri(secondOffer.getOfferDeeplink()), 1);
        issuerManager.verifyStatus(firstOffer.getManagementId(), CredentialStatusType.ISSUED);
        issuerManager.verifyStatus(secondOffer.getManagementId(), CredentialStatusType.ISSUED);

        final var firstVerification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .encrypted()
                .createManagementResponse();
        final var secondVerification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .encrypted()
                .createManagementResponse();
        assertThat(firstVerification.getId())
                .isNotEqualTo(secondVerification.getId());
        final var firstRequest = wallet.getVerificationRequestObject(firstVerification.getVerificationDeeplink());
        final var secondRequest = secondWallet.getVerificationRequestObject(secondVerification.getVerificationDeeplink());
        verifierManager.verifyState(firstVerification.getId(), VerificationStatus.PENDING);
        verifierManager.verifyState(secondVerification.getId(), VerificationStatus.PENDING);

        // When the second Wallet completes its own request first
        final var secondPresentation = secondEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, secondRequest);
        secondWallet.respondToVerification(secondRequest, secondPresentation);

        // Then
        final var secondResult = verifierManager.verifyState(secondVerification.getId(), VerificationStatus.SUCCESS);
        assertThat(secondResult.getId())
                .isEqualTo(secondVerification.getId());
        assertThat(secondResult.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(secondName))));
        assertEvaluation(secondResult, DEFAULT_CREDENTIAL_ID, true, VALID);
        verifierManager.verifyState(firstVerification.getId(), VerificationStatus.PENDING);

        // When the first Wallet also completes its own request
        final var firstPresentation = firstEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, firstRequest);
        wallet.respondToVerification(firstRequest, firstPresentation);

        // Then
        final var firstResult = verifierManager.verifyState(firstVerification.getId(), VerificationStatus.SUCCESS);
        assertThat(firstResult.getId())
                .isEqualTo(firstVerification.getId());
        assertThat(firstResult.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(firstName))));
        assertEvaluation(firstResult, DEFAULT_CREDENTIAL_ID, true, VALID);

        assertThat(verifierManager.getVerificationById(firstVerification.getId()))
                .usingRecursiveComparison()
                .isEqualTo(firstResult);
        assertThat(verifierManager.getVerificationById(secondVerification.getId()))
                .usingRecursiveComparison()
                .isEqualTo(secondResult);
    }
}
