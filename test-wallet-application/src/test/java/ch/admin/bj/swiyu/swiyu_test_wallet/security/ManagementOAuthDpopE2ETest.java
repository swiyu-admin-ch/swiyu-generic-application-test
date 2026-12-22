package ch.admin.bj.swiyu.swiyu_test_wallet.security;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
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

@UseIssuers(IssuerVariant.MANAGEMENT_OAUTH)
@UseVerifiers(VerifierVariant.MANAGEMENT_OAUTH)
@UseWallet(dpop = true, encryption = true)
class ManagementOAuthDpopE2ETest extends BaseTest {

    private static final String JWS_ALGORITHMS = "SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_JWSALGORITHMS";

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Business Issuer and Business Verifier complete a journey with DPoP-bound management tokens",
            description = """
                    Given a Credential Issuer and a Verifier that know their Authorization Server only by its issuer identifier
                    and run with the default OAuth, DPoP, and algorithm settings of the product.
                    When the Business Issuer and the Business Verifier send an ES256 access token bound to their DPoP key, with a
                    fresh proof on every Management API call, and the Wallet uses its own OID4VCI DPoP key.
                    Then the Credential is issued, verified with the requested data, and revoked.
                    Spec: RFC 9449 §4.3, §6.1, §7.1; RFC 8414 §3; product OAuth2 management configuration.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_S2_RETRIEVE_STATUS_LIST)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void protectedJourney_whenBusinessesUseDpop_thenCredentialIsIssuedVerifiedAndRevoked() {
        // Given: the accepted algorithms are the ones of the product, not of the test environment.
        assertThat(issuerContainer.getEnvMap())
                .doesNotContainKey(JWS_ALGORITHMS);
        assertThat(verifierContainer.getEnvMap())
                .doesNotContainKey(JWS_ALGORITHMS);
        assertThat(issuerManager.getStatusListById(getCurrentStatusList().getId()).getStatusRegistryUrl())
                .isEqualTo(getCurrentStatusList().getStatusRegistryUrl());
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);

        // When: the Wallet collects the Credential with its own token and DPoP key.
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

        // Then
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        assertThat(entry.getToken().getAccessToken())
                .isNotIn(issuerManagementAccessToken, verifierManagementAccessToken);

        // When
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(request, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request));

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));

        // When
        issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);

        // Then
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.REVOKED);
    }
}
