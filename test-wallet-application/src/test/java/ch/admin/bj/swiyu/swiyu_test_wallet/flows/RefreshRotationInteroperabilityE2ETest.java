package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ImageTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.junit.DisableIfImageTag;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers({IssuerVariant.COMPLETE, IssuerVariant.NO_REFRESH_TOKEN_ROTATION})
@UseWallet(dpop = true, encryption = true)
@DisableIfImageTag(issuer = {ImageTags.STABLE}, reason = "Requires the supported credential-renewal product images")
class RefreshRotationInteroperabilityE2ETest extends BaseTest {

    @ParameterizedTest(name = "{0}: legitimate protected renewal and verification")
    @EnumSource(value = IssuerVariant.class, names = {"COMPLETE", "NO_REFRESH_TOKEN_ROTATION"})
    @XrayTest(key = "EIDOMNI-1697",
            summary = "Wallet completes legitimate renewal and verification under both supported refresh-token policies",
            description = """
                    Given an Issuer with refresh-token rotation enabled or disabled and a protected Wallet using
                    the metadata representation supported by that deployment.
                    When the Wallet legitimately refreshes its access token once and uses the returned token
                    to renew the issued credential through the real Business Issuer renewal service.
                    Then the response follows the configured refresh-token policy, returns encrypted renewed
                    credentials, and the Verifier accepts a genuinely renewed credential with the fresh business data.
                    Spec: RFC 6749 section 6; Swiss issuance profile sections 8.2 and 14.5;
                    Generic Issuer ALLOW_REFRESH_TOKEN_ROTATION configuration; Swiss verification profile section 8.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1E_RENEW_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void refreshPolicy_whenRotationIsEnabledOrDisabled_thenRenewedCredentialCanBeVerified(final IssuerVariant variant) {
        // Given: select only supported metadata/protection combinations for each existing runtime.
        useIssuer(issuer(variant));
        final boolean rotationEnabled = variant == IssuerVariant.COMPLETE;
        assertThat(issuerImageConfig.isAllowRefreshTokenRotation()).isEqualTo(rotationEnabled);
        wallet.setSignedMetadataPreferred(issuerImageConfig.isSignedMetadata());
        final var initialClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        initialClaims.put("name", "Synthetic initial name before renewal");
        final Object renewedName = CredentialSubjectFixtures.completeEmployeeProfile().get("name");
        final var initialOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                initialClaims);
        final var initial = wallet.collectOffer(toUri(initialOffer.getOfferDeeplink()), 1);
        issuerManager.verifyStatus(initialOffer.getManagementId(), CredentialStatusType.ISSUED);
        final String originalRefreshToken = initial.getToken().getRefreshToken();
        final String originalAccessToken = initial.getToken().getAccessToken();
        assertThat(originalRefreshToken != null && !originalRefreshToken.isBlank()).isTrue();

        // When: use the current refresh token with a fresh, legitimate DPoP proof; never replay old tokens.
        final String refreshProof = DPoPSupport.createDpopProofForToken(initial.getIssuerTokenUri().toString(),
                wallet.collectDPoPNonce(initial), wallet.getDpopKeyPair(), wallet.getDpopPublicKey(), originalRefreshToken);
        final var refreshed = wallet.collectRefreshTokenWithDPoP(initial, refreshProof);
        assertThat(refreshed.getRefreshToken() != null && !refreshed.getRefreshToken().isBlank()).isTrue();
        assertThat(originalRefreshToken.equals(refreshed.getRefreshToken()))
                .as("Refresh-token retention matches the configured policy without logging token values")
                .isEqualTo(!rotationEnabled);
        assertThat(originalAccessToken.equals(refreshed.getAccessToken())).isFalse();
        final var initiallyHeldCredential = initial.heldCredential(0);
        final int initialCount = initial.getIssuedCredentials().size();
        final var renewal = initial;
        renewal.setToken(refreshed);
        CredentialResponseAssert.assertThat(wallet.renewedCredentials(renewal)).hasCode(200).isResponseEncrypted();

        // Then: use only the actual renewed credential with its newly generated holder key.
        final var management = issuerManager.getCredentialById(initialOffer.getManagementId());
        assertThat(management.getStatus()).isEqualTo(CredentialStatusType.ISSUED);
        assertThat(management.getCredentialOffers()).hasSize(2);
        assertThat(management.getRenewalResponseCount()).isEqualTo(1);
        assertThat(renewal.getIssuedCredentials())
                .hasSize(initialCount + initial.getIssuerMetadata().getBatchCredentialIssuance().getBatchSize());
        assertThat(renewal.heldCredential(0))
                .isEqualTo(initiallyHeldCredential);
        assertThat(renewal.heldCredential(initialCount).holderPublicKey())
                .isNotEqualTo(initiallyHeldCredential.holderPublicKey());
        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(request, renewal.createSelectiveDisclosurePresentationForSdJwtIndex(initialCount, request));
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(renewedName))));
    }
}
