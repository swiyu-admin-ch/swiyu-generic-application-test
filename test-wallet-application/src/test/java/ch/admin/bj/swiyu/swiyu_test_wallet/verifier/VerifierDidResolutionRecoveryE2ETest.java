package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.springframework.web.client.HttpServerErrorException;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

@UseIssuers(IssuerVariant.COMPLETE)
@UseVerifiers(VerifierVariant.CACHED)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierDidResolutionRecoveryE2ETest extends BaseTest {

    // Generic Verifier application.yml: spring.http.clients.read-timeout: 10s.
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration DELAYED_RESPONSE = READ_TIMEOUT.multipliedBy(3);

    @Test
    @XrayTest(key = "EIDOMNI-1711",
            summary = "Verifier completes a fresh verification after issuer DID resolution recovers",
            description = """
                    Given a genuinely issued valid Credential and a Verifier using its configured key cache.
                    When the cache has been cleared by its normal lifetime and the issuer DID log endpoint returns HTTP 503
                    during a legitimate presentation.
                    Then the Verifier reports the documented server error for the temporary dependency failure
                    and records the failed verification.
                    After the Base Registry recovers, a new verification resolves the genuine DID log and succeeds
                    with the expected data, without changing the earlier result.
                    Spec: Swiss anchor profile section 7.1; OID4VP 1.0 section 8.6;
                    Generic Verifier OpenAPI receiveVerificationPresentation (500), README JWK_CACHE_TTL_MILLI;
                    RFC 9110 section 15.6.4.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void didResolution_whenBaseRegistryTemporarilyUnavailable_thenFreshVerificationSucceedsAfterRecovery() {
        verifyRecovery(RegistryFault.SERVICE_UNAVAILABLE);
    }

    @Test
    @XrayTest(key = "EIDOMNI-1712",
            summary = "Verifier closes a timed-out DID resolution and completes a new verification after recovery",
            description = """
                    Given a genuine issued Credential and a Base Registry serving the correct issuer DID log.
                    When that otherwise valid response is delayed beyond the configured HTTP read timeout.
                    Then the Verifier finishes the failed session with the documented server error before the delayed
                    response arrives; a subsequent independent verification retrieves the genuine log normally
                    and succeeds with the expected business data.
                    Spec: Swiss anchor profile section 7.1; Generic Verifier application.yml HTTP read timeout
                    and OpenAPI receiveVerificationPresentation (500).
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void didResolution_whenValidResponseExceedsReadTimeout_thenFreshVerificationSucceedsAfterRecovery() {
        verifyRecovery(RegistryFault.DELAYED_VALID_LOG);
    }

    private void verifyRecovery(final RegistryFault fault) {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final String issuerDid = issuerConfig.getIssuerDid();
        final String didId = issuerDid.substring(issuerDid.lastIndexOf(':') + 1);
        final var didFetch = request().withMethod("GET").withPath("/api/v1/did/" + didId + "/did.jsonl");
        final var first = verifierManager.verificationRequest().acceptedIssuerDid(issuerDid)
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var firstRequest = wallet.getVerificationRequestObject(first.getVerificationDeeplink());
        final Duration keyCacheLifetime = Duration.ofMillis(verifierImageConfig.getJwkCacheTtlMillis());
        assertThat(keyCacheLifetime).isPositive();
        final var faultResponse = fault == RegistryFault.SERVICE_UNAVAILABLE
                ? response().withStatusCode(503)
                : response().withStatusCode(200).withHeader("Content-Type", "application/jsonl+json")
                        .withBody(issuerConfig.getIssuerDidLog())
                        .withDelay(TimeUnit.MILLISECONDS, DELAYED_RESPONSE.toMillis());
        final String outage = mockServerClient.when(didFetch, Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(faultResponse)[0].getId();
        try {
            // Wait out the actual configured key-cache lifetime, rather than restarting the Verifier or clearing caches.
            final Instant cacheBoundary = Instant.now().plus(keyCacheLifetime);
            await().atMost(keyCacheLifetime.plusSeconds(2)).until(() -> Instant.now().isAfter(cacheBoundary));
            final String presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, firstRequest);
            final int requestsBeforeFailure = mockServerClient.retrieveRecordedRequests(didFetch).length;
            final long started = System.nanoTime();
            final var failure = assertThrows(HttpServerErrorException.class,
                    () -> wallet.respondToVerification(firstRequest, presentation));
            final Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
            assertThat(failure.getStatusCode().value()).isEqualTo(500);
            assertThat(JsonConverter.toJsonNode(failure.getResponseBodyAsString()).path("error_description").asString())
                    .isEqualTo("Internal Server Error. Please check again later");
            assertThat(mockServerClient.retrieveRecordedRequests(didFetch)).hasSizeGreaterThan(requestsBeforeFailure);
            if (fault == RegistryFault.SERVICE_UNAVAILABLE) {
                assertThat(Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(didFetch))
                        .map(pair -> pair.getHttpResponse().getStatusCode()).toList()).contains(503);
            } else {
                assertThat(elapsed).as("Verifier times out before the delayed valid registry response")
                        .isGreaterThanOrEqualTo(READ_TIMEOUT).isLessThan(DELAYED_RESPONSE);
            }
        } finally {
            mockServerClient.clear(outage, ClearType.EXPECTATIONS);
        }
        final var failed = verifierManager.verifyState(first.getId(), VerificationStatus.FAILED);
        assertThat(failed.getWalletResponse().getDcqlResponse()).isNullOrEmpty();
        final int requestsBeforeRecovery = mockServerClient.retrieveRecordedRequests(didFetch).length;

        // When the original DID log is served again, a new legitimate verification resolves it.
        final var second = verifierManager.verificationRequest().acceptedIssuerDid(issuerDid)
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var secondRequest = wallet.getVerificationRequestObject(second.getVerificationDeeplink());
        wallet.respondToVerification(secondRequest, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, secondRequest));

        // Then
        final var recovered = verifierManager.verifyState(second.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(recovered, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(recovered.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
        assertThat(mockServerClient.retrieveRecordedRequests(didFetch)).hasSizeGreaterThan(requestsBeforeRecovery);
        assertThat(Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(didFetch))
                .map(pair -> pair.getHttpResponse().getStatusCode()).toList()).contains(200);
        assertThat(verifierManager.getVerificationById(first.getId()))
                .usingRecursiveComparison().isEqualTo(failed);
    }

    private enum RegistryFault {
        SERVICE_UNAVAILABLE,
        DELAYED_VALID_LOG
    }
}
