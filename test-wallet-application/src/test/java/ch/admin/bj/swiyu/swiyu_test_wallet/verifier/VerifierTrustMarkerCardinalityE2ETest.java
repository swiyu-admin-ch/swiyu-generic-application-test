package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.TrustMethod;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ContainerLogConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.testcontainers.containers.GenericContainer;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.stream.StreamSupport;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.VerificationFailureAssert.assertRejected;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_VCT;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierTrustMarkerCardinalityE2ETest extends BaseTest {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();
    private static final Duration TRUST_STATEMENT_LIFETIME = Duration.ofMinutes(4);
    private static final String IDENTITY_TRUST_STATEMENT_TYPE = "swiyu-identity-trust-statement+jwt";
    private static final String PROTECTED_VERIFICATION_AUTHORIZATION_TRUST_STATEMENT_TYPE =
            "swiyu-protected-verification-authorization-trust-statement+jwt";
    private static final String OTHER_VCT = "urn:example:protected-issuance:other-vct";

    private enum TrustStatementScenario {
        MULTIPLE_VALID_STATEMENTS,
        MULTIPLE_PIA_TS_WITHOUT_VALID_AUTHORIZATION,
        INVALID_ID_TS,
        NCTLS_LISTS_ISSUER,
        PITLS_EXCLUDES_ISSUED_VCT
    }

    @Autowired
    private ContainerLogConfig containerLogConfig;

    @ParameterizedTest(name = "[{index}] {0}")
    @EnumSource(TrustStatementScenario.class)
    @XrayTest(key = "EIDOMNI-1617",
            summary = "Verifier derives Trust Markers from trust statements with the required cardinality",
            description = """
                    Given a Verifier trusting the mock TP2 Trust Registry anchor and a Wallet holding a valid issued Credential.
                    When the registry serves all verifier pvaTS plus idTS, ncTLS, piTLS and multiple piaTS whose validity and VCT
                    coverage match the scenario, and the Business Verifier evaluates the presented Credential.
                    Then the signed Request Object embeds every issued pvaTS and the Verifier sets viTM, caTM, gucTM and gucaTM
                    only from the valid Trust Statements with the required cardinality.
                    Spec: Trust Protocol 2.0 Verification > Verifier and Statement provisioning > Verifier > JWT-Secured
                    Authorization Request (Request Object); OID4VP 1.0 §6.1, §8.3.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    @Tag(ReportingTags.UCV_O2F_VALIDATE_ISSUER_VIA_TRUST_REGISTRY_TP2_VERIFIER_VIEW)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @SuppressWarnings({"PMD.ControlFlowInTest", "PMD.NcssCount", "PMD.CyclomaticComplexity"})
    void verification_whenTrustStatementsHaveRequiredCardinality_thenVerifierDerivesExpectedTrustMarkers(
            TrustStatementScenario scenario) throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var tp2Routes = new Tp2TrustStatementRouteSupport(
                mockServerClient, issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        final String otherActorDid = swiyuDidVariant(verifierConfig.getVerifierDid());
        final List<String> issuedPvaTs = switch (scenario) {
            case MULTIPLE_VALID_STATEMENTS -> {
                final List<String> pvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 2);
                tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(DEFAULT_VCT, OTHER_VCT)
                );
                tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(DEFAULT_VCT));
                tp2Routes.registerNonComplianceTrustList(TRUST_STATEMENT_LIFETIME, List.of(otherActorDid));
                yield pvaTs;
            }
            case MULTIPLE_PIA_TS_WITHOUT_VALID_AUTHORIZATION -> {
                final List<String> pvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 1);
                tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(OTHER_VCT)
                );
                tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(DEFAULT_VCT));
                tp2Routes.registerNonComplianceTrustList(TRUST_STATEMENT_LIFETIME, List.of(otherActorDid));
                yield pvaTs;
            }
            case INVALID_ID_TS -> {
                final List<String> pvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 1);
                tp2Routes.registerInvalidIdentityTrustStatement(TRUST_STATEMENT_LIFETIME);
                tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(DEFAULT_VCT)
                );
                tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(DEFAULT_VCT));
                tp2Routes.registerNonComplianceTrustList(TRUST_STATEMENT_LIFETIME, List.of(otherActorDid));
                yield pvaTs;
            }
            case NCTLS_LISTS_ISSUER -> {
                final List<String> pvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 1);
                tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(DEFAULT_VCT)
                );
                tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(DEFAULT_VCT));
                tp2Routes.registerNonComplianceTrustList(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(issuerConfig.getIssuerDid())
                );
                yield pvaTs;
            }
            case PITLS_EXCLUDES_ISSUED_VCT -> {
                final List<String> pvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 1);
                tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                        TRUST_STATEMENT_LIFETIME,
                        List.of(DEFAULT_VCT)
                );
                tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(OTHER_VCT));
                tp2Routes.registerNonComplianceTrustList(TRUST_STATEMENT_LIFETIME, List.of(otherActorDid));
                yield pvaTs;
            }
        };

        try (final GenericContainer<?> tp2VerifierContainer = createTp2Verifier()) {
            tp2VerifierContainer.start();
            final BusinessVerifier tp2Verifier = new BusinessVerifier("http://%s:%d".formatted(
                    tp2VerifierContainer.getHost(), tp2VerifierContainer.getMappedPort(8080)));
            wallet.useVerifier(new ServiceLocationContext(
                    tp2VerifierContainer.getHost(),
                    String.valueOf(tp2VerifierContainer.getMappedPort(8080))
            ));

            // When
            final var verification = tp2Verifier.verificationRequest()
                    .withDCQL()
                    .encrypted()
                    .createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final JsonNode payload = JwtSupport.decodePayloadToJsonNode(signedRequest);

            // Then every pvaTS issued by the registry is provided to the Wallet in verifier_info.
            final List<String> embeddedPvaTs = StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(statementEntry -> statementEntry.path("data").asString())
                    .filter(jwt -> {
                        final var type = JwtSupport.parse(jwt).getHeader().getType();
                        return type != null && PROTECTED_VERIFICATION_AUTHORIZATION_TRUST_STATEMENT_TYPE.equals(type.getType());
                    })
                    .toList();
            assertThat(embeddedPvaTs)
                    .containsExactlyInAnyOrderElementsOf(issuedPvaTs);
            if (scenario == TrustStatementScenario.INVALID_ID_TS) {
                final List<String> embeddedIdTs = StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                        .map(statementEntry -> statementEntry.path("data").asString())
                        .filter(jwt -> {
                            final var type = JwtSupport.parse(jwt).getHeader().getType();
                            return type != null && IDENTITY_TRUST_STATEMENT_TYPE.equals(type.getType());
                        })
                        .toList();
                assertThat(embeddedIdTs)
                        .as("An invalid idTS must not be embedded in verifier_info")
                        .isEmpty();
            }

            final RequestObject requestObject = OBJECT_MAPPER.readValue(
                    JwtSupport.decodePayload(signedRequest),
                    RequestObject.class
            );
            final String presentation = entry.createPresentationForSdJwtIndex(0, requestObject);

            switch (scenario) {
                case MULTIPLE_VALID_STATEMENTS -> {
                    wallet.respondToVerification(requestObject, presentation);
                    final var result = tp2Verifier.verifyState(verification.getId(), VerificationStatus.SUCCESS);
                    final var markers = result.getCredentialEvaluation()
                            .get(DEFAULT_CREDENTIAL_ID)
                            .getFirst()
                            .getTrustMarkers();
                    assertThat(markers).isNotNull();
                    assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
                    assertThat(markers.getIsTrusted()).isTrue();
                    assertThat(markers.getViTM()).isTrue();
                    assertThat(markers.getCaTM()).isTrue();
                    assertThat(markers.getGucTM()).isTrue();
                    assertThat(markers.getGucaTM()).isTrue();
                }
                case MULTIPLE_PIA_TS_WITHOUT_VALID_AUTHORIZATION -> assertRejected(
                        () -> wallet.respondToVerification(requestObject, presentation),
                        tp2Verifier,
                        verification.getId(),
                        exception -> ApiErrorAssert.assertThat(exception)
                                .hasStatus(400)
                                .hasError("invalid_transaction_data"),
                        evaluation -> {
                            final var markers = evaluation.getTrustMarkers();
                            assertThat(markers).isNotNull();
                            assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
                            assertThat(markers.getIsTrusted()).isFalse();
                            assertThat(markers.getViTM()).isTrue();
                            assertThat(markers.getCaTM()).isTrue();
                            assertThat(markers.getGucTM()).isTrue();
                            assertThat(markers.getGucaTM()).isFalse();
                        }
                );
                case INVALID_ID_TS -> assertRejected(
                        () -> wallet.respondToVerification(requestObject, presentation),
                        tp2Verifier,
                        verification.getId(),
                        exception -> ApiErrorAssert.assertThat(exception)
                                .hasStatus(400)
                                .hasError("invalid_transaction_data"),
                        evaluation -> {
                            final var markers = evaluation.getTrustMarkers();
                            assertThat(markers).isNotNull();
                            assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
                            assertThat(markers.getIsTrusted()).isFalse();
                            assertThat(markers.getViTM()).isFalse();
                            assertThat(markers.getCaTM()).isTrue();
                            assertThat(markers.getGucTM()).isTrue();
                            assertThat(markers.getGucaTM()).isTrue();
                        }
                );
                case NCTLS_LISTS_ISSUER -> assertRejected(
                        () -> wallet.respondToVerification(requestObject, presentation),
                        tp2Verifier,
                        verification.getId(),
                        exception -> ApiErrorAssert.assertThat(exception)
                                .hasStatus(400)
                                .hasError("invalid_transaction_data"),
                        evaluation -> {
                            final var markers = evaluation.getTrustMarkers();
                            assertThat(markers).isNotNull();
                            assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
                            assertThat(markers.getIsTrusted()).isFalse();
                            assertThat(markers.getViTM()).isTrue();
                            assertThat(markers.getCaTM()).isFalse();
                            assertThat(markers.getGucTM()).isTrue();
                            assertThat(markers.getGucaTM()).isTrue();
                        }
                );
                case PITLS_EXCLUDES_ISSUED_VCT -> {
                    wallet.respondToVerification(requestObject, presentation);
                    final var result = tp2Verifier.verifyState(verification.getId(), VerificationStatus.SUCCESS);
                    final var markers = result.getCredentialEvaluation()
                            .get(DEFAULT_CREDENTIAL_ID)
                            .getFirst()
                            .getTrustMarkers();
                    assertThat(markers).isNotNull();
                    assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
                    assertThat(markers.getIsTrusted()).isTrue();
                    assertThat(markers.getViTM()).isTrue();
                    assertThat(markers.getCaTM()).isTrue();
                    assertThat(markers.getGucTM()).isFalse();
                    assertThat(markers.getGucaTM()).isTrue();
                }
            }
        } finally {
            wallet.useVerifier(currentVerifier);
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @Disabled("Bug ticket : EIDOMNI-1800")
    @XrayTest(key = "EIDOMNI-1802",
            summary = "Verifier keeps valid piaTS when another piaTS has an invalid signature",
            description = """
                    Given a Verifier trusting the mock TP2 Trust Registry anchor and a Wallet holding a valid issued Credential.
                    When the registry returns one valid piaTS for the issued VCT and one piaTS with a tampered signature.
                    Then the invalid piaTS is skipped, the valid piaTS sets gucaTM and the verification succeeds.
                    Spec: Trust Protocol 2.0 Verification > Verifier and Statement provisioning > Verifier > JWT-Secured
                    Authorization Request (Request Object).
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    @Tag(ReportingTags.UCV_O2F_VALIDATE_ISSUER_VIA_TRUST_REGISTRY_TP2_VERIFIER_VIEW)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void verification_whenMultiplePiaTsContainInvalidSignature_thenValidPiaTsStillSetGucaTm() throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var tp2Routes = new Tp2TrustStatementRouteSupport(
                mockServerClient, issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        final String otherActorDid = swiyuDidVariant(verifierConfig.getVerifierDid());
        final List<String> issuedPvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(TRUST_STATEMENT_LIFETIME, 1);
        tp2Routes.registerProtectedIssuanceAuthorizationStatements(
                TRUST_STATEMENT_LIFETIME,
                List.of(DEFAULT_VCT),
                List.of(OTHER_VCT)
        );
        tp2Routes.registerProtectedIssuanceTrustList(TRUST_STATEMENT_LIFETIME, List.of(DEFAULT_VCT));
        tp2Routes.registerNonComplianceTrustList(TRUST_STATEMENT_LIFETIME, List.of(otherActorDid));

        try (final GenericContainer<?> tp2VerifierContainer = createTp2Verifier()) {
            tp2VerifierContainer.start();
            final BusinessVerifier tp2Verifier = new BusinessVerifier("http://%s:%d".formatted(
                    tp2VerifierContainer.getHost(), tp2VerifierContainer.getMappedPort(8080)));
            wallet.useVerifier(new ServiceLocationContext(
                    tp2VerifierContainer.getHost(),
                    String.valueOf(tp2VerifierContainer.getMappedPort(8080))
            ));

            // When
            final var verification = tp2Verifier.verificationRequest()
                    .withDCQL()
                    .encrypted()
                    .createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final JsonNode payload = JwtSupport.decodePayloadToJsonNode(signedRequest);
            final List<String> embeddedPvaTs = StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(statementEntry -> statementEntry.path("data").asString())
                    .filter(jwt -> {
                        final var type = JwtSupport.parse(jwt).getHeader().getType();
                        return type != null && PROTECTED_VERIFICATION_AUTHORIZATION_TRUST_STATEMENT_TYPE.equals(type.getType());
                    })
                    .toList();
            assertThat(embeddedPvaTs)
                    .containsExactlyInAnyOrderElementsOf(issuedPvaTs);

            final RequestObject requestObject = OBJECT_MAPPER.readValue(
                    JwtSupport.decodePayload(signedRequest),
                    RequestObject.class
            );
            final String presentation = entry.createPresentationForSdJwtIndex(0, requestObject);
            wallet.respondToVerification(requestObject, presentation);

            // Then
            final var result = tp2Verifier.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            final var markers = result.getCredentialEvaluation()
                    .get(DEFAULT_CREDENTIAL_ID)
                    .getFirst()
                    .getTrustMarkers();
            assertThat(markers).isNotNull();
            assertThat(markers.getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
            assertThat(markers.getIsTrusted()).isTrue();
            assertThat(markers.getViTM()).isTrue();
            assertThat(markers.getCaTM()).isTrue();
            assertThat(markers.getGucTM()).isTrue();
            assertThat(markers.getGucaTM()).isTrue();
        } finally {
            wallet.useVerifier(currentVerifier);
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @Disabled("Bug ticket : EIDOMNI-1800")
    @XrayTest(key = "EIDOMNI-1803",
            summary = "Verifier keeps valid pvaTS when another pvaTS has an invalid signature",
            description = """
                    Given a Verifier whose TP2 registry returns one valid pvaTS and one pvaTS with a tampered signature.
                    When the Wallet fetches the signed Request Object.
                    Then the invalid pvaTS is skipped and the valid pvaTS remains embedded in verifier_info.
                    Spec: Trust Protocol 2.0 Statement provisioning > Verifier > JWT-Secured Authorization Request
                    (Request Object); OID4VP 1.0 §5.11.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O1C_EMBED_TRUST_STATEMENTS_IN_VERIFIER_INFO)
    void requestObject_whenMultiplePvaTsContainInvalidSignature_thenValidPvaTsStillEmbedded() throws Exception {
        // Given
        final var tp2Routes = new Tp2TrustStatementRouteSupport(
                mockServerClient, issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        final List<String> issuedPvaTs = tp2Routes.registerVerifierSuccessWithPvaTs(
                TRUST_STATEMENT_LIFETIME,
                1,
                1
        );

        try {
            // When
            final var verification = verifierManager.verificationRequest()
                    .withDCQL()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .jwtSecure()
                    .createManagementResponse();
            final String signedRequest = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
            final JsonNode payload = JwtSupport.decodePayloadToJsonNode(signedRequest);
            final List<String> embeddedIdTs = StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(statementEntry -> statementEntry.path("data").asString())
                    .filter(jwt -> {
                        final var type = JwtSupport.parse(jwt).getHeader().getType();
                        return type != null && IDENTITY_TRUST_STATEMENT_TYPE.equals(type.getType());
                    })
                    .toList();
            final List<String> embeddedPvaTs = StreamSupport.stream(payload.path("verifier_info").spliterator(), false)
                    .map(statementEntry -> statementEntry.path("data").asString())
                    .filter(jwt -> {
                        final var type = JwtSupport.parse(jwt).getHeader().getType();
                        return type != null && PROTECTED_VERIFICATION_AUTHORIZATION_TRUST_STATEMENT_TYPE.equals(type.getType());
                    })
                    .toList();

            // Then
            assertThat(embeddedIdTs)
                    .hasSize(1);
            assertThat(embeddedPvaTs)
                    .containsExactlyInAnyOrderElementsOf(issuedPvaTs);
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    private GenericContainer<?> createTp2Verifier() {
        final var imageConfig = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
        imageConfig.setSurname("trust_markers_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16));
        return VerifierContainerConfig.createVerifierContainer(
                verifierContainer.getNetwork(),
                dbTestContainer,
                verifierConfig,
                verifierContainer.getDockerImageName(),
                imageConfig,
                managementAuthConfig,
                null,
                containerLogConfig
        ).withEnv("SWIYU_TRUST_ISSUER_DID", trustConfig.getTrustDid());
    }
}
