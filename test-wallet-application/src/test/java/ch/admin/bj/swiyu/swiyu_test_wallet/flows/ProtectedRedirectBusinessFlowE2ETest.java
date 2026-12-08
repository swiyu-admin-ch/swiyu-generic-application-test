package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.ResponseModeType;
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
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class ProtectedRedirectBusinessFlowE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1696",
            summary = "Protected issuance and verification return the matching browser business result",
            description = """
                    Given a Business Issuer creating a credential and a Business Verifier creating a signed,
                    encrypted request with a configured browser return URI.
                    When the Wallet collects and presents the credential and receives the redirect response.
                    Then the returned redirect preserves the configured business session, provides response_code,
                    and the Business Verifier reads the corresponding SUCCESS result with the expected name.
                    Spec: OID4VCI sections 8.2 and 8.3; OID4VP sections 8.2 and 8.3.1;
                    Swiss verification profile sections 8 and 8.2.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void protectedJourney_whenBusinessVerifierUsesBrowserReturn_thenMatchingResultIsRetrieved() {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final String browserSession = UUID.randomUUID().toString();
        final URI configuredReturn = UriComponentsBuilder.fromUriString("https://business.example/return")
                .queryParam("session_nonce", browserSession)
                .queryParam("purpose", "employee")
                .build().toUri();
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .redirectUri(configuredReturn)
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        assertThat(request.getResponseMode())
                .isEqualTo(ResponseModeType.DIRECT_POST_JWT);

        // When
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        final URI returned = wallet.respondToVerification(request, presentation)
                .orElseThrow(() -> new AssertionError("Expected configured browser return URI"));

        // Then: observe the synthetic return URI rather than navigating to an external website.
        assertThat(returned.getScheme())
                .isEqualTo(configuredReturn.getScheme());
        assertThat(returned.getAuthority())
                .isEqualTo(configuredReturn.getAuthority());
        assertThat(returned.getPath())
                .isEqualTo(configuredReturn.getPath());
        final var returnedParameters = UriComponentsBuilder.fromUri(returned).build().getQueryParams();
        assertThat(returnedParameters)
                .containsAllEntriesOf(UriComponentsBuilder.fromUri(configuredReturn).build().getQueryParams());
        assertThat(returnedParameters.get("response_code"))
                .singleElement()
                .satisfies(code -> assertThat(UUID.fromString(code).version()).isEqualTo(4));
        final UUID responseCode = UUID.fromString(returnedParameters.getFirst("response_code"));

        final var result = verifierManager.getVerificationById(verification.getId(), responseCode);
        assertThat(result.getId())
                .isEqualTo(verification.getId());
        assertThat(result.getState())
                .isEqualTo(VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }
}
