package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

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
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.WebhookClient;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockserver.matchers.MatchType;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.MediaType;

import java.time.Duration;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.AuthorizationServer.TOKEN_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.ISSUER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.VERIFIER_CALLBACK_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.JsonBody.json;

@UseIssuers(IssuerVariant.MANAGEMENT_OAUTH)
@UseVerifiers(VerifierVariant.MANAGEMENT_OAUTH)
@UseWallet(dpop = true, encryption = true)
@Disabled("Story : EIDOMNI-1533")
class WebhookOAuthE2ETest extends BaseTest {

    private static final String AUTHORIZATION = "Authorization";
    private static final Duration DELIVERY_TIMEOUT = Duration.ofSeconds(15);

    @Test
    @XrayTest(
            key = "EIDOMNI-1816",
            summary = "Business Issuer and Business Verifier receive callbacks authenticated with an OAuth access token",
            description = """
                    Given a Credential Issuer and a Verifier that are clients of the Authorization Server of their Business System,
                    configured with the documented webhook variables.
                    When a Wallet collects, renews, and presents a Credential, and the Business Issuer revokes it.
                    Then every callback carries the access token of the component that sends it and arrives at the configured
                    callback URI, and this token is sent neither to the Status Registry, nor to the renewal service, nor to any
                    other service.
                    Spec: RFC 6749 §4.4; RFC 6750 §2.1 and §5.3 (scope of a bearer token); product webhook configuration.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1D_CREATE_WEBHOOK_STATUS_CHANGE)
    @Tag(ReportingTags.UCI_I1E_RENEW_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    void callbacks_whenOAuthClientIsConfigured_thenBothBusinessesReceiveAuthenticatedEvents() {
        // Given
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure()
                .encrypted()
                .createManagementResponse();

        // When
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        entry.setToken(wallet.collectRefreshTokenWithDPoP(entry, wallet.createDpopProof(
                entry.getIssuerTokenUri().toString(), wallet.collectDPoPNonce(entry), entry.getToken().getRefreshToken())));
        assertThat(wallet.renewedCredentials(entry).getStatus())
                .isEqualTo(200);
        final var presentation = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(presentation,
                entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, presentation));
        verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);

        // Then: each callback carries the token of its sender.
        await().atMost(DELIVERY_TIMEOUT).untilAsserted(() -> {
            assertThat(mockServerClient.retrieveRecordedRequests(issuerCallback(offer.getManagementId(), "ISSUED")))
                    .isNotEmpty();
            assertThat(mockServerClient.retrieveRecordedRequests(issuerCallback(offer.getManagementId(), "REVOKED")))
                    .isNotEmpty();
            assertThat(mockServerClient.retrieveRecordedRequests(verifierCallback(verification.getId())))
                    .isNotEmpty();
        });
        assertThat(mockServerClient.retrieveRecordedRequests(request().withPath(ISSUER_CALLBACK_PATH)))
                .allSatisfy(callback -> assertThat(callback.getHeader(AUTHORIZATION))
                        .containsExactly("Bearer " + WebhookClient.ISSUER.accessToken()));
        assertThat(mockServerClient.retrieveRecordedRequests(request().withPath(VERIFIER_CALLBACK_PATH)))
                .allSatisfy(callback -> assertThat(callback.getHeader(AUTHORIZATION))
                        .containsExactly("Bearer " + WebhookClient.VERIFIER.accessToken()));

        // Then: the other services were called, and none received the token.
        assertThat(mockServerClient.retrieveRecordedRequests(request().withPath("/renewal")))
                .isNotEmpty();
        assertThat(mockServerClient.retrieveRecordedRequests(request().withMethod("PUT").withPath("/api/v2/status/.*")))
                .isNotEmpty();
        assertThat(mockServerClient.retrieveRecordedRequests(carrying(WebhookClient.ISSUER.accessToken())))
                .extracting(sent -> sent.getPath().getValue())
                .containsOnly(ISSUER_CALLBACK_PATH);
        assertThat(mockServerClient.retrieveRecordedRequests(carrying(WebhookClient.VERIFIER.accessToken())))
                .extracting(sent -> sent.getPath().getValue())
                .containsOnly(VERIFIER_CALLBACK_PATH);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(TokenEndpointFailure.class)
    @XrayTest(
            key = "EIDOMNI-1817",
            summary = "Outage of the webhook token endpoint delays the callbacks without blocking the Wallet",
            description = """
                    Given a Credential Issuer and a Verifier that authenticate their callbacks with an OAuth access token, and an
                    Authorization Server whose token endpoint is unavailable or refuses the clients.
                    When the Wallet collects and presents a Credential.
                    Then issuance and verification complete, and no callback is sent without a token during the outage.
                    When the token endpoint answers again.
                    Then both events are delivered with the access token of their sender.
                    Spec: RFC 6749 §5.2 (`invalid_client`); RFC 9110 §15.6.4; Generic Issuer README Webhook Callbacks,
                    at-least-once delivery.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1D_CREATE_WEBHOOK_STATUS_CHANGE)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always end the outage for the next test.
    void callback_whenTokenEndpointFails_thenJourneyCompletesAndEventIsDeliveredLater(
            final TokenEndpointFailure failure) {
        // Given
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure()
                .encrypted()
                .createManagementResponse();
        final HttpRequest issued = issuerCallback(offer.getManagementId(), "ISSUED");
        final HttpRequest verified = verifierCallback(verification.getId());
        mockServerClient.clear(request().withPath(TOKEN_PATH), ClearType.LOG);
        final String outage = mockServerClient
                .when(request().withPath(TOKEN_PATH), Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(failure.status).withContentType(MediaType.APPLICATION_JSON)
                        .withBody(failure.body))[0].getId();
        try {
            // When
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            final var presentation = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
            wallet.respondToVerification(presentation,
                    entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, presentation));

            // Then
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
            verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            await().atMost(DELIVERY_TIMEOUT).untilAsserted(() -> {
                assertThat(mockServerClient.retrieveRecordedRequests(WebhookClient.ISSUER.tokenRequest()))
                        .as("token requests of the Credential Issuer refused during the outage")
                        .hasSizeGreaterThan(1);
                assertThat(mockServerClient.retrieveRecordedRequests(WebhookClient.VERIFIER.tokenRequest()))
                        .as("token requests of the Verifier refused during the outage")
                        .hasSizeGreaterThan(1);
            });
            assertThat(mockServerClient.retrieveRecordedRequests(issued))
                    .isEmpty();
            assertThat(mockServerClient.retrieveRecordedRequests(verified))
                    .isEmpty();
        } finally {
            mockServerClient.clear(outage, ClearType.EXPECTATIONS);
        }

        // Then: the outage is over.
        await().atMost(DELIVERY_TIMEOUT).untilAsserted(() -> {
            assertThat(mockServerClient.retrieveRecordedRequests(issued))
                    .isNotEmpty()
                    .allSatisfy(callback -> assertThat(callback.getHeader(AUTHORIZATION))
                            .containsExactly("Bearer " + WebhookClient.ISSUER.accessToken()));
            assertThat(mockServerClient.retrieveRecordedRequests(verified))
                    .isNotEmpty()
                    .allSatisfy(callback -> assertThat(callback.getHeader(AUTHORIZATION))
                            .containsExactly("Bearer " + WebhookClient.VERIFIER.accessToken()));
        });
    }

    private enum TokenEndpointFailure {
        SERVICE_UNAVAILABLE(503, ""),
        INVALID_CLIENT(401, "{\"error\": \"invalid_client\"}");

        private final int status;
        private final String body;

        TokenEndpointFailure(final int status, final String body) {
            this.status = status;
            this.body = body;
        }
    }

    private static HttpRequest carrying(final String accessToken) {
        return request().withHeader(AUTHORIZATION, ".*" + accessToken + ".*");
    }

    private static HttpRequest issuerCallback(final UUID managementId, final String event) {
        return request().withMethod("POST").withPath(ISSUER_CALLBACK_PATH)
                .withBody(json("{\"subject_id\":\"%s\",\"event\":\"%s\"}".formatted(managementId, event),
                        MatchType.ONLY_MATCHING_FIELDS));
    }

    private static HttpRequest verifierCallback(final UUID verificationId) {
        return request().withMethod("POST").withPath(VERIFIER_CALLBACK_PATH)
                .withBody(json("{\"verification_id\":\"%s\"}".formatted(verificationId),
                        MatchType.ONLY_MATCHING_FIELDS));
    }
}
