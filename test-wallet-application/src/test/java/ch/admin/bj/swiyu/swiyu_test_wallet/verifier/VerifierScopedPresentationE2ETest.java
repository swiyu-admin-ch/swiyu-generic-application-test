package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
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
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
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
import java.util.ArrayList;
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
class VerifierScopedPresentationE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1714",
            summary = "Wallet completes a scope-based verification using the trusted embedded VQPS",
            description = """
                    Given a valid issued credential and a Verifier that registers a verification purpose
                    and its DCQL query with the synthetic Trust Registry.
                    When the Wallet validates the signed Request Object and resolves the scope through
                    the embedded Verification Query Public Statement, then sends an encrypted selective presentation.
                    Then the scoped request succeeds with precisely the name requested in the registered query.
                    Spec: OID4VP 1.0 sections 5.1, 5.5, 6.4.1 and 8.3.1; Swiss verification profile section 5.5;
                    Trust Protocol 2.0 Verification and Statement provisioning > Verifier > Request Object.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Disabled("Story : EIDOMNI-1517")
    void verificationScope_whenRegisteredVqPsCarriesDcqlQuery_thenWalletPresentsSelectedClaim() throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var mapper = JsonMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
        final var registry = new Tp2TrustStatementRouteSupport(
                mockServerClient, issuerConfig, verifierConfig, trustConfig, mapper);
        registry.registerVerifierSuccess(Duration.ofMinutes(4));

        try {
            final String scope = "ch.swiyu.synthetic.verification." + UUID.randomUUID();
            final var purpose = new VerificationPurpose()
                    .scope(scope)
                    .purposeName(Map.of("default", "Synthetic name verification"))
                    .purposeDescription(Map.of("default", "Verify the name from a synthetic employee credential"));
            final int submissionsBefore = registry.verificationQueryPublicStatementSubmissions();

            // When
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withDCQL()
                    .verificationPurpose(purpose)
                    .jwtSecure().encrypted()
                    .createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final SignedJWT requestJwt = SignedJWT.parse(signedRequest);
            final var trustedVerifierKey = JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString())
                    .toECKey().toPublicJWK();
            assertThat(requestJwt.getHeader().getKeyID())
                    .isEqualTo(verifierConfig.getVerifierAuthKeyId());
            assertThat(requestJwt.verify(new ECDSAVerifier(trustedVerifierKey)))
                    .isTrue();

            // Then the complete query is sent directly and the registered vqPS is embedded without a scope parameter.
            final var payload = JwtSupport.decodePayloadToJsonNode(signedRequest);
            assertThat(registry.verificationQueryPublicStatementSubmissions())
                    .isEqualTo(submissionsBefore + 1);
            assertThat(payload.has("scope"))
                    .isFalse();
            assertThat(payload.path("dcql_query").path("credentials").size())
                    .isEqualTo(1);
            assertThat(payload.path("dcql_query").path("credentials").get(0).path("id").asString())
                    .isEqualTo(DEFAULT_CREDENTIAL_ID);
            assertThat(payload.path("dcql_query").path("credentials").get(0).path("claims").get(0).path("path").get(0).asString())
                    .isEqualTo("name");
            final List<SignedJWT> queryStatements = new ArrayList<>();
            for (final var info : payload.path("verifier_info")) {
                final SignedJWT statement = SignedJWT.parse(info.path("data").asString());
                if ("swiyu-verification-query-public-statement+jwt".equals(statement.getHeader().getType().getType())) {
                    queryStatements.add(statement);
                }
            }
            assertThat(queryStatements)
                    .hasSize(1);
            final var registeredQuery = mapper.readTree(queryStatements.getFirst().getPayload().toString()).path("request");
            assertThat(registeredQuery.path("scope").asString())
                    .isEqualTo(scope);
            assertThat(registeredQuery.path("query").path("credentials").get(0).path("id").asString())
                    .isEqualTo(DEFAULT_CREDENTIAL_ID);
            assertThat(registeredQuery.path("query").path("credentials").get(0).path("claims").get(0).path("path").get(0).asString())
                    .isEqualTo("name");

            // When the Wallet consumes the direct DCQL query and sends its selective presentation.
            final RequestObject request = mapper.readValue(requestJwt.getPayload().toString(), RequestObject.class);
            final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
            SdJwtAssert.assertThat(presentation)
                    .hasDisclosure("name", claims.get("name"))
                    .hasNotDisclosure("job_title")
                    .hasExactlyInAnyOrderDisclosures(Map.of("name", claims.get("name")));
            wallet.respondToVerification(request, presentation);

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
