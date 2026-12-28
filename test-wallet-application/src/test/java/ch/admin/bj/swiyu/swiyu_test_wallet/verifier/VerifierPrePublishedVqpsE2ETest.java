package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlQueryDto;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationPurpose;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.sql.SQLException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.VERIFICATION_QUERY_PUBLIC_STATEMENT_PATH;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_FORMAT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_VCT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.defaultDcqlQuery;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierPrePublishedVqpsE2ETest extends BaseTest {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();
    private static final String VQPS_TYPE = "swiyu-verification-query-public-statement+jwt";
    private static final String TP2_PROFILE_VERSION = "swiss-profile-trust:1.0.0";
    private static final Duration VQPS_LIFETIME = Duration.ofHours(1);
    private static final Duration EXPIRING_VQPS_LIFETIME = Duration.ofSeconds(3);
    private static final String VQPS_SUBMISSION_PATH = "/api/v1/trust/vqps-submissions";

    @ParameterizedTest(name = "[{index}] reject {0}")
    @EnumSource(InvalidPrePublishedVqpsCase.class)
    @XrayTest(
            key = "EIDOMNI-1810",
            summary = "Verifier rejects an unusable pre-published vqPS without creating a verification",
            description = """
                    Given a pre-published vqPS referenced by vqps_jti that is missing, subject-mismatched, expired before the session, queried with a different DCQL query, or combined with verification_purpose.
                    When the Business Verifier creates the verification.
                    Then the Verifier answers HTTP 400, explains the rejection, makes no verification available, and stores no session.
                    Spec: OID4VP 1.0 §5.5 and §6.1; Swiss verification profile §5.5; Trust Protocol 2.0 Verification and Statement provisioning > Verifier > Request Object.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    void managementCreate_whenPrePublishedVqpsIsUnusable_thenRejectedWithoutPersistence(
            final InvalidPrePublishedVqpsCase testCase
    ) throws Exception {
        // Given
        final UUID jti = UUID.randomUUID();
        final String scope = "ch.swiyu.tp2.prepublished." + UUID.randomUUID();
        final long storedBefore = countStoredVerifications();
        if (testCase.servesPublishedStatement()) {
            final String jwt = signedVqPs(
                    verifierConfig.getVerifierDid(),
                    jti,
                    scope,
                    publishedQueryMap("name"),
                    testCase == InvalidPrePublishedVqpsCase.EXPIRES_BEFORE_SESSION
                            ? EXPIRING_VQPS_LIFETIME : VQPS_LIFETIME
            );
            serveVqps(jti, jwt);
        }

        final BusinessVerifier.VerificationRequestBuilder requestBuilder = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .dcqlQuery(testCase == InvalidPrePublishedVqpsCase.DCQL_MISMATCH
                        ? defaultDcqlQuery(List.of(dcqlClaim("job_title")), true)
                        : matchingRequestQuery())
                .jwtSecure()
                .encrypted();
        requestBuilder.getRequest().vqpsJti(jti);
        if (testCase == InvalidPrePublishedVqpsCase.SUBJECT_MISMATCH) {
            requestBuilder.configurationOverride(
                    new ConfigurationOverrideDto().verifierDid(swiyuDidVariant(verifierConfig.getVerifierDid())));
        }
        if (testCase == InvalidPrePublishedVqpsCase.MUTUALLY_EXCLUSIVE_WITH_PURPOSE) {
            requestBuilder.verificationPurpose(verificationPurpose(scope));
        }
        final int getRequestsBefore = vqpsGetRequests(jti);

        try {
            // When
            final HttpClientErrorException error = assertThrows(HttpClientErrorException.class,
                    requestBuilder::createManagementResponse);

            // Then
            ApiErrorAssert.assertThat(error)
                    .hasStatus(400)
                    .hasErrorDescription(testCase.expectedErrorDescription(jti));
            assertThat(countStoredVerifications())
                    .isEqualTo(storedBefore);
            if (testCase == InvalidPrePublishedVqpsCase.MUTUALLY_EXCLUSIVE_WITH_PURPOSE) {
                assertThat(vqpsGetRequests(jti))
                        .as("Validation must reject the request before consulting the Trust Registry")
                        .isEqualTo(getRequestsBefore);
            }
        } finally {
            mockServices.registerTp2Routes(mockServerClient, issuerConfig, verifierConfig, trustConfig);
        }
    }

    @ParameterizedTest(name = "[{index}] requested claim: {0}")
    @ValueSource(strings = {"name", "job_title"})
    @XrayTest(
            key = "EIDOMNI-1811",
            summary = "Wallet completes a verification using a pre-published vqPS referenced by JTI",
            description = """
                    Given a Trust Registry-pre-published vqPS whose subject is the configured Verifier DID and whose DCQL query requests one claim.
                    When the Business Verifier creates a verification with vqps_jti and no verification_purpose, and the Wallet validates the signed Request Object.
                    Then the Request Object embeds that vqPS, replaces dcql_query with its scope, the Wallet presents only the requested claim, and the Verifier reaches SUCCESS.
                    Spec: OID4VP 1.0 §5.1, §5.5, §6.4.1 and §8.3.1; Swiss verification profile §5.5; Trust Protocol 2.0 Verification and Statement provisioning > Verifier > Request Object.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_M1C_REGISTER_VQPS_ON_THE_FLY)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void verification_whenPrePublishedVqpsJtiProvided_thenWalletUsesEmbeddedVqps(
            final String requestedClaim
    ) throws Exception {
        // Given
        final UUID jti = UUID.randomUUID();
        final String scope = "ch.swiyu.tp2.prepublished." + UUID.randomUUID();
        final String subject = verifierConfig.getVerifierDid();
        final Map<String, Object> publishedQuery = publishedQueryMap(requestedClaim);
        serveVqps(jti, signedVqPs(subject, jti, scope, publishedQuery, VQPS_LIFETIME));

        final Map<String, Object> claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final int submissionsBefore = vqpsSubmissionRequests();

        try {
            // When
            final BusinessVerifier.VerificationRequestBuilder requestBuilder = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .dcqlQuery(defaultDcqlQuery(List.of(dcqlClaim(requestedClaim)), true))
                    .jwtSecure()
                    .encrypted();
            requestBuilder.getRequest().vqpsJti(jti);
            final ManagementResponse verification = requestBuilder.createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final JsonNode payload = JwtSupport.decodePayloadToJsonNode(signedRequest);

            // Then the pre-published vqPS replaces dcql_query and is embedded in verifier_info.
            assertThat(payload.path("client_id").asString())
                    .isEqualTo("decentralized_identifier:" + subject);
            assertThat(payload.path("scope").asString())
                    .isEqualTo(scope);
            assertThat(payload.has("dcql_query"))
                    .isFalse();
            final String embeddedVqps = firstVqpsEntry(payload.path("verifier_info"));
            assertThat(embeddedVqps)
                    .isNotBlank();
            final JsonNode publishedStatement = JwtSupport.decodePayloadToJsonNode(embeddedVqps);
            assertThat(publishedStatement.path("jti").asString())
                    .isEqualTo(jti.toString());
            assertThat(publishedStatement.path("sub").asString())
                    .isEqualTo(subject);
            assertThat(publishedStatement.path("request").path("scope").asString())
                    .isEqualTo(scope);
            final JsonNode expectedPublishedQuery = OBJECT_MAPPER.valueToTree(publishedQuery);
            assertThat(publishedStatement.path("request").path("query"))
                    .isEqualTo(expectedPublishedQuery);
            assertThat(vqpsSubmissionRequests())
                    .as("A pre-published vqPS must not trigger on-the-fly vqPS registration")
                    .isEqualTo(submissionsBefore);
            assertThat(vqpsGetRequests(jti))
                    .isPositive();

            // When the Wallet resolves the embedded vqPS and presents only the requested claim.
            final RequestObject request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
            final String presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
            final String otherClaim = "name".equals(requestedClaim) ? "job_title" : "name";
            SdJwtAssert.assertThat(presentation)
                    .hasDisclosure(requestedClaim, claims.get(requestedClaim))
                    .hasNotDisclosure(otherClaim)
                    .hasExactlyInAnyOrderDisclosures(Map.of(requestedClaim, claims.get(requestedClaim)));
            wallet.respondToVerification(request, presentation);

            // Then
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(result.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID,
                            Map.of(requestedClaim, List.of(claims.get(requestedClaim)))));
        } finally {
            mockServices.registerTp2Routes(mockServerClient, issuerConfig, verifierConfig, trustConfig);
        }
    }

    private DcqlQueryDto matchingRequestQuery() {
        return defaultDcqlQuery(List.of(dcqlClaim("name")), true);
    }

    private Map<String, Object> publishedQueryMap(final String claimName) {
        final Map<String, Object> query = new LinkedHashMap<>();
        query.put("credentials", List.of(Map.of(
                "id", DEFAULT_CREDENTIAL_ID,
                "format", DEFAULT_FORMAT,
                "meta", Map.of("vct_values", List.of(DEFAULT_VCT)),
                "claims", List.of(Map.of("path", List.of(claimName))),
                "require_cryptographic_holder_binding", true
        )));
        query.put("credential_sets", List.of());
        return query;
    }

    private VerificationPurpose verificationPurpose(final String scope) {
        return new VerificationPurpose()
                .scope(scope)
                .purposeName(Map.of("default", "Pre-published vqPS test"))
                .purposeDescription(Map.of("default", "Pre-published vqPS validation test"));
    }

    private String signedVqPs(final String subject,
                              final UUID jti,
                              final String scope,
                              final Map<String, Object> query,
                              final Duration lifetime) throws ParseException, JOSEException {
        final Instant issuedAt = Instant.now().minus(Duration.ofMinutes(30)).truncatedTo(ChronoUnit.SECONDS);
        final Instant expiresAt = Instant.now().plus(lifetime).truncatedTo(ChronoUnit.SECONDS);
        final Map<String, Object> request = new LinkedHashMap<>();
        request.put("type", "DCQL");
        request.put("scope", scope);
        request.put("query", query);
        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .jwtID(jti.toString())
                .issueTime(java.util.Date.from(issuedAt))
                .expirationTime(java.util.Date.from(expiresAt))
                .claim("purpose_name", "Pre-published vqPS test")
                .claim("purpose_name#en", "Pre-published vqPS test")
                .claim("purpose_description", "Pre-published vqPS used by application tests.")
                .claim("purpose_description#en", "Pre-published vqPS used by application tests.")
                .claim("request", request)
                .build();
        final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType(VQPS_TYPE))
                .keyID(trustConfig.getTrustAssertKeyId())
                .customParam("profile_version", TP2_PROFILE_VERSION)
                .build();
        final SignedJWT jwt = new SignedJWT(header, claims);
        final JWK trustKey = JWK.parseFromPEMEncodedObjects(trustConfig.getTrustAssertKeyPemString());
        jwt.sign(new ECDSASigner(trustKey.toECKey()));
        return jwt.serialize();
    }

    private void serveVqps(final UUID jti, final String jwt) {
        mockServerClient.clear(
                request().withMethod("GET").withPath(VERIFICATION_QUERY_PUBLIC_STATEMENT_PATH + "/.+"),
                ClearType.EXPECTATIONS
        );
        mockServerClient.when(
                        request().withMethod("GET")
                                .withPath(VERIFICATION_QUERY_PUBLIC_STATEMENT_PATH + "/" + jti),
                        Times.unlimited(),
                        TimeToLive.unlimited(),
                        100
                )
                .respond(response()
                        .withStatusCode(200)
                        .withHeader("Content-Type", "application/jwt")
                        .withBody(jwt));
    }

    private int vqpsGetRequests(final UUID jti) {
        return mockServerClient.retrieveRecordedRequests(
                request().withMethod("GET")
                        .withPath(VERIFICATION_QUERY_PUBLIC_STATEMENT_PATH + "/" + jti)
        ).length;
    }

    private int vqpsSubmissionRequests() {
        return mockServerClient.retrieveRecordedRequests(
                request().withMethod("POST").withPath(VQPS_SUBMISSION_PATH + "/?")
        ).length;
    }

    private String firstVqpsEntry(final JsonNode verifierInfo) {
        for (final JsonNode entry : verifierInfo) {
            final String jwt = entry.path("data").asString();
            if (jwt.isBlank()) {
                continue;
            }
            try {
                final SignedJWT parsed = SignedJWT.parse(jwt);
                if (parsed.getHeader().getType() != null
                        && VQPS_TYPE.equals(parsed.getHeader().getType().getType())) {
                    return jwt;
                }
            } catch (ParseException ignored) {
                // Ignore unrelated verifier_info entries; the caller asserts the vqPS entry exists.
            }
        }
        return "";
    }

    private long countStoredVerifications() throws SQLException {
        final String sql = "SELECT count(*) FROM " + currentVerifier.imageConfig().getDbSchema() + ".management";
        try (var statement = connection.prepareStatement(sql); var row = statement.executeQuery()) {
            row.next();
            return row.getLong(1);
        }
    }

    private enum InvalidPrePublishedVqpsCase {
        UNKNOWN_JTI(false, "No valid published vqPS found for JTI %s"),
        SUBJECT_MISMATCH(true, "The vqPS subject does not match the effective verifier DID"),
        DCQL_MISMATCH(true, "The published vqPS DCQL query does not match dcql_query"),
        EXPIRES_BEFORE_SESSION(true, "The vqPS expires before the verification session"),
        MUTUALLY_EXCLUSIVE_WITH_PURPOSE(false, "verification_purpose and vqps_jti are mutually exclusive");

        private final boolean servesPublishedStatement;
        private final String expectedDescription;

        InvalidPrePublishedVqpsCase(final boolean servesPublishedStatement, final String expectedDescription) {
            this.servesPublishedStatement = servesPublishedStatement;
            this.expectedDescription = expectedDescription;
        }

        boolean servesPublishedStatement() {
            return servesPublishedStatement;
        }

        String expectedErrorDescription(final UUID jti) {
            return expectedDescription.formatted(jti);
        }
    }
}
