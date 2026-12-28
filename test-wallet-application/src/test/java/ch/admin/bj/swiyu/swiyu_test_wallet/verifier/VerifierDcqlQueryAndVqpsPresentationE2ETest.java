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
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.text.ParseException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.StreamSupport;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.TP2_PROFILE_VERSION;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_FORMAT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_VCT;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierDcqlQueryAndVqpsPresentationE2ETest extends BaseTest {

    private static final String VERIFICATION_QUERY_PUBLIC_STATEMENT_TYPE =
            "swiyu-verification-query-public-statement+jwt";

    @Test
    @XrayTest(key = "EIDOMNI-1618",
            summary = "Verifier completes presentation using dcql_query and a vqPS in verifier_info",
            description = """
                    Given a valid issued credential and a Verifier that registers a verification purpose
                    and its complete DCQL query with the synthetic Trust Registry.
                    When the Business Verifier creates the verification and the Wallet fetches the signed Request Object.
                    Then the Request Object contains the complete dcql_query without a scope parameter, embeds the vqPS
                    in verifier_info, and the Wallet completes an encrypted selective presentation with the requested claim.
                    Spec: OID4VP 1.0 sections 5 and 6, section 8.3.1; Trust Protocol 2.0 Verification and Statement
                    provisioning > Verifier > JWT-Secured Authorization Request (Request Object); EIDOMNI-1517 product contract.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    // Restore the scoped TP2 fixture routes on all outcomes; keep the full protocol assertions explicit.
    @SuppressWarnings({"PMD.ControlFlowInTest", "PMD.NcssCount"})
    @Disabled("Story : EIDOMNI-1517")
    void verification_whenRequestObjectCarriesDcqlQueryAndVqPs_thenWalletCompletesPresentation()
            throws ParseException {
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
        final String purposeId = UUID.randomUUID().toString();
        final String scope = "ch.swiyu.synthetic.dcql-vqps." + purposeId;
        final var purpose = new VerificationPurpose()
                .scope(scope)
                .purposeName(Map.of("default", "DCQL vqPS " + purposeId.substring(0, 8)))
                .purposeDescription(Map.of("default", "Verify a synthetic name using dcql_query and vqPS " + purposeId));
        final int submissionsBefore = registry.verificationQueryPublicStatementSubmissions();

        try {
            // When
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withDCQL()
                    .verificationPurpose(purpose)
                    .jwtSecure().encrypted()
                    .createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final JsonNode payload = JwtSupport.decodePayloadToJsonNode(signedRequest);

            // Then the Request Object always carries the complete dcql_query and never a scope parameter.
            assertThat(registry.verificationQueryPublicStatementSubmissions())
                    .isEqualTo(submissionsBefore + 1);
            assertThat(payload.has("scope"))
                    .as("Request Object must not contain a scope parameter when a vqPS is embedded")
                    .isFalse();
            final JsonNode dcqlQuery = payload.path("dcql_query");
            assertThat(dcqlQuery.isObject())
                    .as("Request Object must contain the complete dcql_query object")
                    .isTrue();
            assertThat(dcqlQuery.path("credentials").size())
                    .isEqualTo(1);
            final JsonNode credentialQuery = dcqlQuery.path("credentials").get(0);
            assertThat(credentialQuery.path("id").asString())
                    .isEqualTo(DEFAULT_CREDENTIAL_ID);
            assertThat(credentialQuery.path("format").asString())
                    .isEqualTo(DEFAULT_FORMAT);
            assertThat(credentialQuery.path("meta").path("vct_values").size())
                    .isEqualTo(1);
            assertThat(credentialQuery.path("meta").path("vct_values").get(0).asString())
                    .isEqualTo(DEFAULT_VCT);
            assertThat(credentialQuery.path("claims").size())
                    .isEqualTo(1);
            assertThat(credentialQuery.path("claims").get(0).path("path").size())
                    .isEqualTo(1);
            assertThat(credentialQuery.path("claims").get(0).path("path").get(0).asString())
                    .isEqualTo("name");
            assertThat(credentialQuery.path("trusted_authorities").size())
                    .isEqualTo(1);
            assertThat(credentialQuery.path("trusted_authorities").get(0).path("type").asString())
                    .isEqualTo("did");
            assertThat(credentialQuery.path("trusted_authorities").get(0).path("values").size())
                    .isEqualTo(1);
            assertThat(credentialQuery.path("trusted_authorities").get(0).path("values").get(0).asString())
                    .isEqualTo(issuerConfig.getIssuerDid());

            // Then verifier_info embeds the registered vqPS alongside the other TP2 statements.
            final JsonNode verifierInfo = payload.path("verifier_info");
            assertThat(verifierInfo.isArray())
                    .as("verifier_info must be an array")
                    .isTrue();
            assertThat(verifierInfo.size())
                    .isEqualTo(3);
            for (final JsonNode statementEntry : verifierInfo) {
                assertThat(statementEntry.path("format").asString())
                        .isEqualTo("jwt");
                assertThat(statementEntry.path("credential_ids").isMissingNode())
                        .isTrue();
            }
            final List<String> vqPsStatements = StreamSupport.stream(verifierInfo.spliterator(), false)
                    .map(statementEntry -> statementEntry.path("data").asString())
                    .filter(statement -> {
                        final var type = JwtSupport.parse(statement).getHeader().getType();
                        return type != null && VERIFICATION_QUERY_PUBLIC_STATEMENT_TYPE.equals(type.getType());
                    })
                    .toList();
            assertThat(vqPsStatements)
                    .hasSize(1);
            final String vqPs = vqPsStatements.getFirst();
            final SignedJWT signedVqPs = JwtSupport.parse(vqPs);
            assertThat(signedVqPs.getHeader().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.ES256);
            assertThat(signedVqPs.getHeader().getKeyID())
                    .isEqualTo(trustConfig.getTrustAssertKeyId());
            assertThat(signedVqPs.getHeader().getCustomParam("profile_version"))
                    .isEqualTo(TP2_PROFILE_VERSION);
            assertThat(JdkSignature.verifies(signedVqPs, trustConfig.assertionPublicKey()))
                    .isTrue();
            final JsonNode vqPsPayload = JwtSupport.decodePayloadToJsonNode(vqPs);
            assertThat(vqPsPayload.path("sub").asString())
                    .isEqualTo(verifierConfig.getVerifierDid());
            assertThat(vqPsPayload.path("request").path("type").asString())
                    .isEqualTo("DCQL");
            assertThat(vqPsPayload.path("request").path("scope").asString())
                    .isEqualTo(scope);
            assertThat(vqPsPayload.path("request").path("query").path("credentials").size())
                    .isEqualTo(1);
            assertThat(vqPsPayload.path("request").path("query").path("credentials").get(0).path("id").asString())
                    .isEqualTo(DEFAULT_CREDENTIAL_ID);
            assertThat(vqPsPayload.path("request").path("query").path("credentials").get(0)
                    .path("claims").get(0).path("path").get(0).asString())
                    .isEqualTo("name");

            // When the Wallet consumes the direct DCQL query and sends an encrypted selective presentation.
            final RequestObject requestObject = mapper.readValue(
                    JwtSupport.decodePayload(signedRequest),
                    RequestObject.class
            );
            final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject);
            SdJwtAssert.assertThat(presentation)
                    .hasDisclosure("name", claims.get("name"))
                    .hasNotDisclosure("job_title")
                    .hasExactlyInAnyOrderDisclosures(Map.of("name", claims.get("name")));
            wallet.respondToVerification(requestObject, presentation);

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
