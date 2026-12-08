package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.MANAGEMENT_KEYCLOAK)
@UseVerifiers(VerifierVariant.MANAGEMENT_KEYCLOAK)
@UseWallet(dpop = true, encryption = true)
class KeycloakProtectedDeferredInteroperabilityE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1692",
            summary = "Authenticated businesses complete protected deferred issuance and verification",
            description = """
                    Given both Generic Issuer and Verifier use Keycloak for their Business Management APIs,
                    while the Wallet uses DPoP and encrypted protocol messages.
                    When the authenticated Business Issuer creates a deferred offer, observes the pending step,
                    supplies the final claims and the Wallet collects after the advertised interval.
                    Then the authenticated Business Verifier creates a signed encrypted request and retrieves
                    the successful result with the actual final data, without using a business token in the Wallet flow.
                    Spec: OID4VCI 1.0 sections 8.2, 8.3, 9.1 and 9.2; Swiss issuance profile sections 8.2 and 9;
                    OID4VP 1.0 section 8.3.1; Swiss verification profile section 8; product OAuth2 management configuration.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void keycloakManagement_whenBothBusinessesUseProtectedDeferredJourney_thenFinalDataIsVerified()
            throws InterruptedException {
        // Given: both management clients use the real local Keycloak-issued tokens.
        assertThat(managementAuthConfig.isEnabled()).isTrue();
        assertThat(issuerManagementAccessToken != null && !issuerManagementAccessToken.isBlank()).isTrue();
        assertThat(verifierManagementAccessToken != null && !verifierManagementAccessToken.isBlank()).isTrue();
        final var initialClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        final var finalClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        finalClaims.put("job_title", "Synthetic role approved through authenticated management");
        final var offer = issuerManager.createDeferredCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                initialClaims);

        // When: the Wallet uses its own OID4VCI proof and encryption, not the Business Issuer token.
        final var entry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        final var pending = entry.getCredentialResponse();
        CredentialResponseAssert.assertThat(pending).hasCode(202).hasInterval().isResponseEncrypted();
        assertThat(issuerManager.getCredentialOfferStatusById(offer.getManagementId(), offer.getOfferId()).getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);
        issuerManager.updateCredentialForDeferredFlowRequestCreation(offer.getManagementId(), finalClaims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.READY);
        TimeUnit.SECONDS.sleep(pending.getBody().get("interval").getAsLong());
        CredentialResponseAssert.assertThat(wallet.getCredentialFromTransactionId(entry)).hasCode(200).isResponseEncrypted();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("name"), dcqlClaim("job_title")))
                .jwtSecure().encrypted().createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);
        wallet.respondToVerification(request, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request));

        // Then: retrieve the exact persisted result over the authenticated management client.
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse()).isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(
                "name", List.of(finalClaims.get("name")), "job_title", List.of(finalClaims.get("job_title")))));
    }
}
