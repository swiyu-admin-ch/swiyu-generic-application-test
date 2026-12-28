package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationPurpose;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockserver.matchers.MatchType;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.LogEventRequestAndResponse;
import org.springframework.web.client.HttpServerErrorException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.StreamSupport;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.JsonBody.json;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VqpsRegistrationRecoveryE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1718",
            summary = "Verifier completes purpose registration and presentation after a temporary Trust Registry failure",
            description = """
                    Given a legitimate issued Credential and a Business Verifier initiating a new purpose with DCQL.
                    When the Trust Management Service returns HTTP 500 for the on-the-fly vqPS submission.
                    Then management reports the failure; after the service recovers a new request with the same purpose
                    receives the published vqPS, embeds that exact statement in the signed Request Object and successfully
                    completes the authorized presentation with the requested business data.
                    Spec: Trust Protocol 2.0 Verification and Statement provisioning > Verifier > Request Object;
                    IF-014 Trust Business API createVqpsSubmission (500 and 201); product verification purpose contract.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always restore the scoped MockServer expectation.
    @Disabled("Story : EIDOMNI-1517")
    void purposeRegistration_whenTrustManagementServiceFails_thenNewRequestRegistersAndVerifiesAfterRecovery() throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var mapper = JsonMapper.builder().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
        final var registry = new Tp2TrustStatementRouteSupport(mockServerClient, issuerConfig, verifierConfig, trustConfig, mapper);
        registry.registerVerifierSuccess(Duration.ofMinutes(4));
        final String purposeId = UUID.randomUUID().toString();
        final String scope = "ch.swiyu.synthetic.recovery." + purposeId;
        // The business purpose itself must be unique, not only the scope, so the real TMS boundary is exercised.
        final var purpose = new VerificationPurpose().scope(scope)
                .purposeName(Map.of("default", "Recovery " + purposeId.substring(0, 8)))
                .purposeDescription(Map.of("default", "Verify synthetic name after recovery " + purposeId));
        final var submission = request().withMethod("POST").withPath("/api/v1/trust/vqps-submissions/?")
                .withBody(json("{\"scope\":\"" + scope + "\"}", MatchType.ONLY_MATCHING_FIELDS));
        try {
            final String outage = mockServerClient.when(submission, Times.unlimited(), TimeToLive.unlimited(), 100)
                    .respond(response().withStatusCode(500))[0].getId();
            try {
                // When: the management call cannot obtain the required statement.
                final var failure = assertThrows(HttpServerErrorException.class, () -> createVerification(purpose));
                assertThat(failure.getStatusCode().value()).isEqualTo(500);
                assertThat(submissionsFor(submission, scope))
                        .extracting(pair -> pair.getHttpResponse().getStatusCode()).contains(500);
            } finally {
                mockServerClient.clear(outage, ClearType.EXPECTATIONS);
            }

            // When: the same legitimate purpose is requested again after the service recovers.
            final var verification = createVerification(purpose);
            final var publication = submissionsFor(submission, scope).stream()
                    .filter(pair -> pair.getHttpResponse().getStatusCode() == 201).findFirst().orElseThrow();
            final var submitted = JsonConverter.toJsonNode(publication.getHttpRequest().getBodyAsString());
            assertThat(submitted.path("scope").asString()).isEqualTo(scope);
            assertThat(submitted.path("sub").asString()).isEqualTo(verifierConfig.getVerifierDid());
            assertThat(submitted.path("waitForPublication").asBoolean()).isTrue();
            final var publicationBody = JsonConverter.toJsonNode(publication.getHttpResponse().getBodyAsString());
            assertThat(publicationBody.path("status").asString()).isEqualTo("PUBLICATION_SUCCEEDED");
            final String publishedJwt = publicationBody.path("publicationResult").path("jwt").asString();
            assertThat(publishedJwt).isNotBlank();
            final SignedJWT signedRequest = SignedJWT.parse(wallet.getVerificationDetailSigned(verification.getVerificationDeeplink()));
            final var trustedVerifierKey = JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString())
                    .toECKey().toPublicJWK();
            assertThat(signedRequest.getHeader().getKeyID()).isEqualTo(verifierConfig.getVerifierAuthKeyId());
            assertThat(signedRequest.verify(new ECDSAVerifier(trustedVerifierKey))).isTrue();
            final var payload = mapper.readTree(signedRequest.getPayload().toString());
            assertThat(payload.has("scope")).isFalse();
            assertThat(payload.path("dcql_query").path("credentials").size()).isEqualTo(1);
            assertThat(payload.path("dcql_query").path("credentials").get(0).path("claims").get(0).path("path").get(0).asString())
                    .isEqualTo("name");
            assertThat(StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(info -> info.path("data").asString()).toList()).contains(publishedJwt);

            // Then the Wallet consumes the complete DCQL query while the published vqPS remains embedded in verifier_info.
            final RequestObject requestObject = mapper.readValue(signedRequest.getPayload().toString(), RequestObject.class);
            wallet.respondToVerification(requestObject, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject));
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(result.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
        } finally {
            registry.restoreDefaults(issuerConfig, verifierConfig, trustConfig, mapper);
        }
    }

    private List<LogEventRequestAndResponse> submissionsFor(final HttpRequest submission, final String scope) {
        return Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(submission))
                .filter(pair -> scope.equals(JsonConverter.toJsonNode(pair.getHttpRequest().getBodyAsString())
                        .path("scope").asString())).toList();
    }

    private ManagementResponse createVerification(final VerificationPurpose purpose) {
        return verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().verificationPurpose(purpose).jwtSecure().encrypted().createManagementResponse();
    }
}
