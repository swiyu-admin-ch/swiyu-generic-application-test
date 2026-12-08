package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.springframework.web.client.HttpClientErrorException;

import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierStatusResolutionRecoveryE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1716",
            summary = "Verifier completes a new verification after recovering status list availability",
            description = """
                    Given a valid issued Credential on a fresh status list and an otherwise healthy registry.
                    When the status list retrieval returns HTTP 503 during the first legitimate presentation.
                    Then the Verifier reports unresolvable_status_list and records a failed session.
                    After registry recovery, a new verification fetches the actual published list and succeeds
                    with the expected data, while the earlier business result remains unchanged.
                    Spec: Token Status List draft 20 section 8.3; Swiss VC profile Token Status List sections 5.1 and 8;
                    Generic Verifier README verification error codes; RFC 9110 section 15.6.4.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always restore the scoped MockServer expectation.
    void statusResolution_whenRegistryTemporarilyUnavailable_thenFreshVerificationSucceedsAfterRecovery() {
        // Given
        final var list = issuerManager.createStatusList(10000, 2);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var reference = JwtSupport.decodePayloadToJsonNode(entry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        assertThat(reference.path("uri").asString()).isEqualTo(list.getStatusRegistryUrl());
        final var fetch = request().withMethod("GET").withPath(URI.create(list.getStatusRegistryUrl()).getPath());
        final var first = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var firstRequest = wallet.getVerificationRequestObject(first.getVerificationDeeplink());
        final String outage = mockServerClient.when(fetch, Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(503))[0].getId();
        try {
            // When: the normal presentation reaches a temporarily unavailable status registry.
            final String presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, firstRequest);
            final var refused = assertThrows(HttpClientErrorException.class,
                    () -> wallet.respondToVerification(firstRequest, presentation));
            ApiErrorAssert.assertThat(refused).hasStatus(400)
                    .hasError("invalid_transaction_data").hasErrorCode("unresolvable_status_list");
            assertThat(Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(fetch))
                    .map(pair -> pair.getHttpResponse().getStatusCode()).toList()).contains(503);
        } finally {
            mockServerClient.clear(outage, ClearType.EXPECTATIONS);
        }
        final var failed = verifierManager.verifyState(first.getId(), VerificationStatus.FAILED);
        final int requestsBeforeRecovery = mockServerClient.retrieveRecordedRequests(fetch).length;

        // When: the registry recovers and the business initiates an independent request.
        final var second = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var secondRequest = wallet.getVerificationRequestObject(second.getVerificationDeeplink());
        wallet.respondToVerification(secondRequest, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, secondRequest));

        // Then
        final var recovered = verifierManager.verifyState(second.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(recovered, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(recovered.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
        assertThat(mockServerClient.retrieveRecordedRequests(fetch)).hasSizeGreaterThan(requestsBeforeRecovery);
        assertThat(Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(fetch))
                .map(pair -> pair.getHttpResponse().getStatusCode()).toList()).contains(200);
        assertThat(verifierManager.getVerificationById(first.getId()))
                .usingRecursiveComparison().isEqualTo(failed);
    }
}
