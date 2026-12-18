package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationPurpose;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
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
import static org.mockserver.model.HttpRequest.request;

@UseIssuers(IssuerVariant.COMPLETE)
@UseVerifiers(VerifierVariant.NO_STATIC_DID)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class NoStaticDidScopedInteroperabilityE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1707",
            summary = "Verifier without a static DID completes a scoped protected verification using its configured key",
            description = """
                    Given a Verifier deployment without a static VERIFIER_DID but with a configured signing identity
                    registered in the local DID registry, and a genuine issued Credential.
                    When the Business Verifier selects that actual DID and verification method for one purpose,
                    registers the DCQL query with the Trust Registry and signs the encrypted-verification Request Object.
                    Then the actual publication and signed Request Object identify the same Verifier, the Wallet resolves
                    the embedded vqPS and completes a valid presentation with the requested name.
                    Spec: product ConfigurationOverrideDto; Trust Protocol 2.0 Verification and Statement provisioning
                    > Verifier > Request Object; OID4VP 1.0 sections 5.5 and 8.3.1; Swiss verification sections 5.5 and 8.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @SuppressWarnings("PMD.ControlFlowInTest") // Restore the scoped TP2 fixture routes on all outcomes.
    @Disabled("Bug ticket : EIDOMNI-1791")
    void perRequestIdentity_whenStaticDidIsNotConfigured_thenRegisteredScopeCanBePresented() throws Exception {
        // Given: the real configured signing identity is used, not an invented DID.
        assertThat(verifierContainer.getEnvMap().get("VERIFIER_DID")).isEmpty();
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final String purposeId = UUID.randomUUID().toString();
        final String scope = "ch.swiyu.synthetic.no-static-did." + purposeId;
        final var purpose = new VerificationPurpose().scope(scope)
                .purposeName(Map.of("default", "Identity " + purposeId.substring(0, 8)))
                .purposeDescription(Map.of("default", "Synthetic per-request identity verification " + purposeId));
        final var mapper = JsonMapper.builder().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
        final var registry = new Tp2TrustStatementRouteSupport(mockServerClient, issuerConfig, verifierConfig, trustConfig, mapper);
        registry.registerVerifierSuccess(Duration.ofMinutes(4));
        try {
            // When
            final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withDCQL().verificationPurpose(purpose).jwtSecure().encrypted()
                    .configurationOverride(new ConfigurationOverrideDto().verifierDid(verifierConfig.getVerifierDid())
                            .verificationMethod(verifierConfig.getVerifierAuthKeyId())).createManagementResponse();
            final var publication = Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(
                            request().withMethod("POST").withPath("/api/v1/trust/vqps-submissions/?")))
                    .filter(pair -> scope.equals(JsonConverter.toJsonNode(pair.getHttpRequest().getBodyAsString())
                            .path("scope").asString())).findFirst().orElseThrow();
            assertThat(publication.getHttpResponse().getStatusCode()).isEqualTo(201);
            assertThat(JsonConverter.toJsonNode(publication.getHttpRequest().getBodyAsString()).path("sub").asString())
                    .isEqualTo(verifierConfig.getVerifierDid());
            final String publishedJwt = JsonConverter.toJsonNode(publication.getHttpResponse().getBodyAsString())
                    .path("publicationResult").path("jwt").asString();
            assertThat(publishedJwt).isNotBlank();
            assertThat(SignedJWT.parse(publishedJwt).getJWTClaimsSet().getSubject()).isEqualTo(verifierConfig.getVerifierDid());
            final var signedRequest = SignedJWT.parse(wallet.getVerificationDetailSigned(verification.getVerificationDeeplink()));
            final var trustedKey = JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString()).toECKey().toPublicJWK();
            assertThat(signedRequest.getHeader().getKeyID()).isEqualTo(verifierConfig.getVerifierAuthKeyId());
            assertThat(signedRequest.verify(new ECDSAVerifier(trustedKey))).isTrue();
            final var payload = mapper.readTree(signedRequest.getPayload().toString());
            assertThat(payload.path("client_id").asString()).isEqualTo("decentralized_identifier:" + verifierConfig.getVerifierDid());
            assertThat(payload.path("client_metadata").path("client_id").asString())
                    .as("client_metadata.client_id")
                    .isEqualTo(payload.path("client_id").asString());
            assertThat(payload.has("scope")).isFalse();
            assertThat(payload.path("dcql_query").path("credentials").size()).isEqualTo(1);
            assertThat(StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(info -> info.path("data").asString()).toList()).contains(publishedJwt);
            final RequestObject requestObject = mapper.readValue(signedRequest.getPayload().toString(), RequestObject.class);
            wallet.respondToVerification(requestObject, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject));

            // Then
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(result.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
        } finally {
            registry.restoreDefaults(issuerConfig, verifierConfig, trustConfig, mapper);
        }
    }
}
