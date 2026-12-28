package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.*;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.TrustConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustConfigFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementAlgorithm;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.IssuerTrustStatementTarget.IDENTITY;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.IssuerTrustStatementTarget.PROTECTED_ISSUANCE_AUTHORIZATION;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.PROTECTED_VCT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.tp2.Tp2TrustStatementRouteSupport.TP2_PROFILE_VERSION;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.trust.TrustStatusListAssert.assertResolvedTrustStatus;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.CACHED)
// This E2E scenario crosses issuer, registry and signed trust-statement boundaries.
@SuppressWarnings("PMD.CouplingBetweenObjects")
class IssuerTrustStatementTest extends BaseTest {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final Duration CACHED_TRUST_STATEMENT_LIFETIME = Duration.ofMinutes(4);
    private static final Duration SHORT_TRUST_STATEMENT_LIFETIME = Duration.ofSeconds(3);
    private static final Duration EXPIRY_WAIT_CUSHION = Duration.ofSeconds(6);
    private static final String PROTECTED_CREDENTIAL_CONFIGURATION_ID =
            CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;
    private static final String PROTECTED_ISSUANCE_AUTHORIZATION_TRUST_STATEMENT =
            "protected_issuance_authorization_trust_statement";
    private static final String IDENTITY_TRUST_STATEMENT_TYPE = "swiyu-identity-trust-statement+jwt";
    private static final String PROTECTED_ISSUANCE_AUTHORIZATION_TRUST_STATEMENT_TYPE =
            "swiyu-protected-issuance-authorization-trust-statement+jwt";
    private final Map<Tp2TrustStatementAlgorithm, TrustConfig> agileTrustConfigs =
            new EnumMap<>(Tp2TrustStatementAlgorithm.class);

    private enum InvalidSignatureScenario {
        TAMPERED_PAYLOAD,
        WRONG_KEY
    }

    @ParameterizedTest(name = "[{index}] Trust Statements signed with {0}")
    @EnumSource(
            value = Tp2TrustStatementAlgorithm.class,
            names = {"ES256", "ED25519"}
    )
    @XrayTest(
            key = "EIDOMNI-1237",
            summary = "Issuer accepts ES256 and Ed25519 Trust Statement signatures",
            description = """
                    Given the trusted TP2 registry publishes a P-256 or Ed25519 assertion key.
                    When it returns correctly signed idTS and piaTS values using either allowed algorithm.
                    Then the Generic Issuer validates and injects both Trust Statements into issuer metadata.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementsUseAllowedAlgorithm_thenAcceptsBothAlgorithms(
            Tp2TrustStatementAlgorithm algorithm) {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes(algorithm);

        // Given
        tp2Routes.isolateStatusList();
        tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME);

        try {
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

            // When
            final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String piaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertIdentityTrustStatement(
                    metadata.getCredentialIssuerIdentityTrustStatement(),
                    issuerOverride.getIssuerDid(),
                    algorithm
            );
            assertProtectedIssuanceAuthorizationTrustStatement(
                    piaTs,
                    issuerOverride.getIssuerDid(),
                    PROTECTED_VCT,
                    algorithm
            );
            assertResolvedTrustStatus(mockServerClient, metadata.getCredentialIssuerIdentityTrustStatement(),
                    trustConfigFor(algorithm), expectedTrustKeyId(algorithm));
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @ParameterizedTest(name = "[{index}] {0} / {1} / {2}")
    @MethodSource("invalidTrustStatementSignatures")
    @XrayTest(
            key = "EIDOMNI-1238",
            summary = "Issuer strictly rejects invalid ES256 and Ed25519 Trust Statement signatures",
            description = """
                    Given either an idTS or a piaTS whose payload was modified after signing or whose signature was made
                    with a private key not published under the trusted kid, while the other statement remains valid.
                    When the signature uses ES256 or Ed25519.
                    Then the Generic Issuer rejects the invalid statement and still injects the independently valid one.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementSignatureInvalid_thenRejectsForBothAlgorithms(
            Tp2TrustStatementAlgorithm algorithm,
            InvalidSignatureScenario invalidSignatureScenario,
            Tp2TrustStatementRouteSupport.IssuerTrustStatementTarget invalidTarget) {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes(algorithm);

        // Given
        switch (invalidSignatureScenario) {
            case TAMPERED_PAYLOAD ->
                    tp2Routes.registerIssuerTamperedPayload(CACHED_TRUST_STATEMENT_LIFETIME, invalidTarget);
            case WRONG_KEY -> tp2Routes.registerIssuerWrongKey(CACHED_TRUST_STATEMENT_LIFETIME, invalidTarget);
        }

        try {
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

            // When
            final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String idTs = metadata.getCredentialIssuerIdentityTrustStatement();
            final String piaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            if (invalidTarget == IDENTITY) {
                assertThat(idTs).as("Invalid idTS must never be injected").isNull();
                assertProtectedIssuanceAuthorizationTrustStatement(
                        piaTs,
                        issuerOverride.getIssuerDid(),
                        PROTECTED_VCT,
                        algorithm
                );
            } else {
                assertIdentityTrustStatement(idTs, issuerOverride.getIssuerDid(), algorithm);
                assertThat(piaTs).as("Invalid piaTS must never be injected").isNull();
            }
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1239",
            summary = "Issuer rejects algorithm confusion between Ed25519 and ES256",
            description = """
                    Given the trusted TP2 registry DID publishes an Ed25519 assertion key and returns idTS and piaTS
                    values whose protected alg header was changed to ES256 after signing.
                    When the Generic Issuer validates the statements.
                    Then it rejects them because the declared algorithm, key type and signature do not match.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementAlgorithmAndKeyTypeConflict_thenRejectsWithoutAlgorithmConfusion() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes(Tp2TrustStatementAlgorithm.ED25519);

        // Given
        tp2Routes.registerIssuerAlgorithmConfusion(CACHED_TRUST_STATEMENT_LIFETIME);

        try {
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

            // When
            final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);

            // Then
            assertThat(metadata.getCredentialIssuerIdentityTrustStatement())
                    .as("An Ed25519 signature declared as ES256 must be rejected")
                    .isNull();
            assertThat(protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw()))
                    .as("The algorithm-confusion check must also protect piaTS validation")
                    .isNull();
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1240",
            summary = "Issuer rejects unsecured alg none Trust Statements",
            description = """
                    Given the TP2 registry response contains idTS and piaTS values with alg=none and no signature.
                    When the Generic Issuer validates the statements.
                    Then it rejects them and does not inject their claims into issuer metadata.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementUsesAlgorithmNone_thenStrictlyRejects() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        tp2Routes.registerIssuerAlgorithmNone(CACHED_TRUST_STATEMENT_LIFETIME);

        try {
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

            // When
            final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);

            // Then
            assertThat(metadata.getCredentialIssuerIdentityTrustStatement()).isNull();
            assertThat(protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw())).isNull();
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    private static Stream<Arguments> invalidTrustStatementSignatures() {
        return Stream.of(Tp2TrustStatementAlgorithm.ES256, Tp2TrustStatementAlgorithm.ED25519)
                .flatMap(algorithm -> Stream.of(InvalidSignatureScenario.values())
                        .flatMap(scenario -> Stream.of(IDENTITY, PROTECTED_ISSUANCE_AUTHORIZATION)
                                .map(target -> Arguments.of(algorithm, scenario, target))));
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-965",
            summary = "Issuer metadata includes cached idTS and piaTS",
            description = """
                    Given a protected credential offer with an issuer DID override and valid TP2 registry responses.
                    When the wallet fetches OID4VCI issuer metadata twice.
                    Then metadata contains valid idTS and matching piaTS, and the second fetch reuses cached statements.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementsCached_thenInjectsStatementsAndReusesCache() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME);
        final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
        final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

        try {
            final int idTsCallsBefore = tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid());
            final int piaTsCallsBefore = tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid());

            // When
            final IssuerMetadata firstMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String firstIdTs = firstMetadata.getCredentialIssuerIdentityTrustStatement();
            final String firstPiaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertIdentityTrustStatement(firstIdTs, issuerOverride.getIssuerDid());
            assertProtectedIssuanceAuthorizationTrustStatement(firstPiaTs, issuerOverride.getIssuerDid(), PROTECTED_VCT);
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 1);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 1);

            // When
            final IssuerMetadata repeatedMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String repeatedPiaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertThat(repeatedMetadata.getCredentialIssuerIdentityTrustStatement()).isEqualTo(firstIdTs);
            assertThat(repeatedPiaTs).isEqualTo(firstPiaTs);
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 1);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 1);
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1808",
            summary = "Credential Issuer includes the validated idTS in signed metadata without a Status Registry token",
            description = """
                    Given a Credential Issuer without a Status Registry token in the database and a valid TP2 idTS
                    referencing a public status list.
                    When the Wallet requests the Issuer's signed metadata.
                    Then the Issuer fetches the public status list without an access token and includes the validated
                    idTS in the signed metadata.
                    Spec: Trust Protocol 2.0, Issuer Metadata; Swiss issuance profile 1.0 §12.2.3.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenNoStatusRegistryTokenInDatabase_thenInjectsValidatedIdTs() throws Exception {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();
        final String schema = currentIssuer.imageConfig().getDbSchema();
        final Map<String, Object> savedStatusRegistryToken = new HashMap<>();

        try {
            // Given a fresh idTS subject and trust status list so neither trust nor status cache can hide the scenario
            tp2Routes.isolateStatusList();
            tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME);
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithOffer(
                    issuerOverride,
                    CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT
            );

            try (var query = connection.prepareStatement("""
                    SELECT access_token, refresh_token, last_refresh, created_at, last_modified_at
                    FROM %s.token_set WHERE api_target = 'STATUS_REGISTRY'
                    """.formatted(schema));
                 var row = query.executeQuery()) {
                assertThat(row.next())
                        .as("the test environment must start with a Status Registry token row to remove")
                        .isTrue();
                savedStatusRegistryToken.put("access_token", row.getString("access_token"));
                savedStatusRegistryToken.put("refresh_token", row.getString("refresh_token"));
                savedStatusRegistryToken.put("last_refresh", row.getTimestamp("last_refresh"));
                savedStatusRegistryToken.put("created_at", row.getTimestamp("created_at"));
                savedStatusRegistryToken.put("last_modified_at", row.getTimestamp("last_modified_at"));
            }

            try {
                stmt.executeUpdate(
                        "DELETE FROM %s.token_set WHERE api_target = 'STATUS_REGISTRY'".formatted(schema));
                try (var query = connection.prepareStatement("""
                        SELECT COUNT(*) FROM %s.token_set WHERE api_target = 'STATUS_REGISTRY'
                        """.formatted(schema));
                     var row = query.executeQuery()) {
                    assertThat(row.next()).isTrue();
                    assertThat(row.getInt(1))
                            .as("no Status Registry token must remain in the database before the metadata request")
                            .isZero();
                }

                // When
                final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);

                // Then
                final String idTs = metadata.getCredentialIssuerIdentityTrustStatement();
                assertIdentityTrustStatement(idTs, issuerOverride.getIssuerDid());
                assertResolvedTrustStatus(mockServerClient, idTs, trustConfig, trustConfig.getTrustAssertKeyId());
                try (var query = connection.prepareStatement("""
                        SELECT COUNT(*) FROM %s.token_set WHERE api_target = 'STATUS_REGISTRY'
                        """.formatted(schema));
                     var row = query.executeQuery()) {
                    assertThat(row.next()).isTrue();
                    assertThat(row.getInt(1))
                            .as("the Issuer must read the public status list without creating a Status Registry token")
                            .isZero();
                }
            } finally {
                try (var restore = connection.prepareStatement("""
                        INSERT INTO %s.token_set
                            (api_target, access_token, refresh_token, last_refresh, created_at, last_modified_at)
                        VALUES ('STATUS_REGISTRY', ?, ?, ?, ?, ?)
                        ON CONFLICT (api_target) DO UPDATE SET
                            access_token = EXCLUDED.access_token,
                            refresh_token = EXCLUDED.refresh_token,
                            last_refresh = EXCLUDED.last_refresh,
                            created_at = EXCLUDED.created_at,
                            last_modified_at = EXCLUDED.last_modified_at
                        """.formatted(schema))) {
                    restore.setString(1, (String) savedStatusRegistryToken.get("access_token"));
                    restore.setString(2, (String) savedStatusRegistryToken.get("refresh_token"));
                    restore.setObject(3, savedStatusRegistryToken.get("last_refresh"));
                    restore.setObject(4, savedStatusRegistryToken.get("created_at"));
                    restore.setObject(5, savedStatusRegistryToken.get("last_modified_at"));
                    restore.executeUpdate();
                }
            }
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-972",
            summary = "Issuer metadata refreshes expired TP2 trust statements",
            description = """
                    Given short-lived issuer idTS and piaTS values.
                    When the wallet fetches metadata after the earliest statement expiration.
                    Then the issuer refetches TP2 statements and metadata contains fresh JWT values.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementExpReached_thenRefetchesTrustStatements() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        tp2Routes.registerIssuerSuccess(SHORT_TRUST_STATEMENT_LIFETIME);
        final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
        final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);

        try {
            final int idTsCallsBefore = tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid());
            final int piaTsCallsBefore = tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid());

            // When
            final IssuerMetadata firstMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String firstIdTs = firstMetadata.getCredentialIssuerIdentityTrustStatement();
            final String firstPiaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertIdentityTrustStatement(firstIdTs, issuerOverride.getIssuerDid());
            assertProtectedIssuanceAuthorizationTrustStatement(firstPiaTs, issuerOverride.getIssuerDid(), PROTECTED_VCT);

            // When
            awaitTrustStatementsExpired(firstIdTs, firstPiaTs);
            final IssuerMetadata refreshedMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String refreshedPiaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertThat(refreshedMetadata.getCredentialIssuerIdentityTrustStatement())
                    .as("Expired idTS must be refetched")
                    .isNotBlank()
                    .isNotEqualTo(firstIdTs);
            assertThat(refreshedPiaTs)
                    .as("Expired piaTS must be refetched")
                    .isNotBlank()
                    .isNotEqualTo(firstPiaTs);
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 2);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 2);
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-973",
            summary = "Issuer retries TP2 trust statements after a transient registry outage",
            description = """
                    Given issuer A previously received valid statements and the Trust Registry returns one transient
                    error for issuer B's idTS and piaTS before recovering.
                    When the wallet fetches issuer B's metadata three times in immediate succession.
                    Then the first response does not reuse issuer A's statements, the second retries and recovers, and
                    the third reuses issuer B's validated statements from cache.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenTrustStatementFetchFails_thenRetriesAndCachesRecovery() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME);
        try {
            final ConfigurationOverride previousIssuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry previousIssuerEntry = walletEntryWithOffer(
                    previousIssuerOverride,
                    CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT
            );
            final IssuerMetadata previousIssuerMetadata = wallet.getIssuerWellKnownMetadata(previousIssuerEntry);
            assertIdentityTrustStatement(
                    previousIssuerMetadata.getCredentialIssuerIdentityTrustStatement(),
                    previousIssuerOverride.getIssuerDid()
            );
            assertProtectedIssuanceAuthorizationTrustStatement(
                    protectedIssuanceAuthorizationTrustStatement(previousIssuerEntry.getIssuerMetadataRaw()),
                    previousIssuerOverride.getIssuerDid(),
                    PROTECTED_VCT
            );

            tp2Routes.registerIssuerTransientErrorThenSuccess(CACHED_TRUST_STATEMENT_LIFETIME);
            final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
            final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);
            final int idTsCallsBefore = tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid());
            final int piaTsCallsBefore = tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid());

            // When
            final IssuerMetadata firstMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String firstPiaTs = protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw());

            // Then
            assertThat(firstMetadata.getCredentialIssuerIdentityTrustStatement()).isNull();
            assertThat(firstPiaTs).isNull();
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 1);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 1);

            // When
            final IssuerMetadata recoveredMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String recoveredIdTs = recoveredMetadata.getCredentialIssuerIdentityTrustStatement();
            final String recoveredPiaTs = protectedIssuanceAuthorizationTrustStatement(
                    walletEntry.getIssuerMetadataRaw()
            );

            // Then
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 2);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 2);
            assertIdentityTrustStatement(recoveredIdTs, issuerOverride.getIssuerDid());
            assertProtectedIssuanceAuthorizationTrustStatement(
                    recoveredPiaTs,
                    issuerOverride.getIssuerDid(),
                    PROTECTED_VCT
            );

            // When
            final IssuerMetadata cachedMetadata = wallet.getIssuerWellKnownMetadata(walletEntry);
            final String cachedPiaTs = protectedIssuanceAuthorizationTrustStatement(
                    walletEntry.getIssuerMetadataRaw()
            );

            // Then
            assertThat(cachedMetadata.getCredentialIssuerIdentityTrustStatement()).isEqualTo(recoveredIdTs);
            assertThat(cachedPiaTs).isEqualTo(recoveredPiaTs);
            assertThat(tp2Routes.identityTrustStatementRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(idTsCallsBefore + 2);
            assertThat(tp2Routes.protectedIssuanceAuthorizationRequests(issuerOverride.getIssuerDid()))
                    .isEqualTo(piaTsCallsBefore + 2);
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1101",
            summary = "Issuer metadata cache is scoped by effective issuer DID",
            description = """
                    Given two protected credential offers using different issuer DID overrides.
                    When the wallet fetches metadata for both offers.
                    Then each metadata response contains statements whose subject matches its own issuer DID.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenIssuerDidChanges_thenTrustStatementCacheIsSubjectScoped() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME);
        final ConfigurationOverride firstIssuer = uniqueIssuerOverride();
        final ConfigurationOverride secondIssuer = uniqueIssuerOverride();
        final WalletBatchEntry firstWalletEntry = walletEntryWithProtectedOffer(firstIssuer);
        final WalletBatchEntry secondWalletEntry = walletEntryWithProtectedOffer(secondIssuer);

        try {
            // When
            final IssuerMetadata firstMetadata = wallet.getIssuerWellKnownMetadata(firstWalletEntry);
            final String firstIdTs = firstMetadata.getCredentialIssuerIdentityTrustStatement();
            final String firstPiaTs = protectedIssuanceAuthorizationTrustStatement(firstWalletEntry.getIssuerMetadataRaw());
            final IssuerMetadata secondMetadata = wallet.getIssuerWellKnownMetadata(secondWalletEntry);
            final String secondIdTs = secondMetadata.getCredentialIssuerIdentityTrustStatement();
            final String secondPiaTs = protectedIssuanceAuthorizationTrustStatement(secondWalletEntry.getIssuerMetadataRaw());

            // Then
            assertIdentityTrustStatement(firstIdTs, firstIssuer.getIssuerDid());
            assertProtectedIssuanceAuthorizationTrustStatement(firstPiaTs, firstIssuer.getIssuerDid(), PROTECTED_VCT);
            assertIdentityTrustStatement(secondIdTs, secondIssuer.getIssuerDid());
            assertProtectedIssuanceAuthorizationTrustStatement(secondPiaTs, secondIssuer.getIssuerDid(), PROTECTED_VCT);
            assertThat(secondIdTs).isNotEqualTo(firstIdTs);
            assertThat(secondPiaTs).isNotEqualTo(firstPiaTs);
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-995",
            summary = "Issuer metadata omits non-matching piaTS without invalidating idTS",
            description = """
                    Given the Trust Registry returns an idTS and a piaTS for a different VCT.
                    When the wallet fetches issuer metadata.
                    Then metadata should keep idTS, omit piaTS, and avoid repeated registry calls.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantIssuerMetadata_whenPiaTsVctDoesNotMatch_thenDoesNotInvalidateTrustStatementCache() {
        final Tp2TrustStatementRouteSupport tp2Routes = tp2Routes();

        // Given
        final ConfigurationOverride issuerOverride = uniqueIssuerOverride();
        final WalletBatchEntry walletEntry = walletEntryWithProtectedOffer(issuerOverride);
        tp2Routes.registerIssuerSuccess(CACHED_TRUST_STATEMENT_LIFETIME, PROTECTED_VCT + "/mismatch");

        try {
            // When
            final IssuerMetadata metadata = wallet.getIssuerWellKnownMetadata(walletEntry);

            // Then
            assertIdentityTrustStatement(metadata.getCredentialIssuerIdentityTrustStatement(), issuerOverride.getIssuerDid());
            assertThat(protectedIssuanceAuthorizationTrustStatement(walletEntry.getIssuerMetadataRaw())).isNull();
        } finally {
            tp2Routes.restoreDefaults(issuerConfig, verifierConfig, trustConfig, OBJECT_MAPPER);
        }
    }

    private Tp2TrustStatementRouteSupport tp2Routes() {
        return tp2Routes(Tp2TrustStatementAlgorithm.ES256);
    }

    private Tp2TrustStatementRouteSupport tp2Routes(Tp2TrustStatementAlgorithm signatureAlgorithm) {
        final TrustConfig algorithmTrustConfig = trustConfigFor(signatureAlgorithm);
        return new Tp2TrustStatementRouteSupport(
                mockServerClient,
                issuerConfig,
                verifierConfig,
                algorithmTrustConfig,
                OBJECT_MAPPER,
                signatureAlgorithm
        );
    }

    private TrustConfig trustConfigFor(Tp2TrustStatementAlgorithm algorithm) {
        if (algorithm == Tp2TrustStatementAlgorithm.ES256) {
            return trustConfig;
        }
        return agileTrustConfigs.computeIfAbsent(algorithm, ignored -> {
            final URI didRegistryEntry = URI.create(
                    "https://mockserver:1080/api/v1/did/" + UUID.randomUUID()
            );
            final TrustConfig agileTrustConfig =
                    Tp2TrustConfigFactory.createEd25519TrustConfig(didRegistryEntry);
            mockServices.replaceDidLog(
                    agileTrustConfig.getTrustDid(),
                    agileTrustConfig.getTrustDidLog()
            );
            return agileTrustConfig;
        });
    }

    private WalletBatchEntry walletEntryWithProtectedOffer(ConfigurationOverride configurationOverride) {
        return walletEntryWithOffer(configurationOverride, PROTECTED_CREDENTIAL_CONFIGURATION_ID);
    }

    private WalletBatchEntry walletEntryWithOffer(ConfigurationOverride configurationOverride,
                                                  String credentialConfigurationId) {
        final CredentialWithDeeplinkResponse offer = createCredentialOffer(
                configurationOverride,
                credentialConfigurationId
        );
        final WalletBatchEntry walletEntry = wallet.createWalletBatchEntry();
        walletEntry.receiveDeepLinkAndValidateIt(toUri(offer.getOfferDeeplink()));
        return walletEntry;
    }

    private ConfigurationOverride uniqueIssuerOverride() {
        final String issuerDid = swiyuDidVariant(issuerConfig.getIssuerDid());

        return new ConfigurationOverride()
                .issuerDid(issuerDid)
                .verificationMethod(issuerDid + "#assert-key-01");
    }

    private CredentialWithDeeplinkResponse createCredentialOffer(ConfigurationOverride configurationOverride,
                                                                 String credentialConfigurationId) {
        final StatusList statusList = createTenantStatusList(configurationOverride.getIssuerDid());
        final CreateCredentialOfferRequest offerRequest = new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(List.of(credentialConfigurationId))
                .credentialSubjectData(CredentialSubjectFixtures.completeEmployeeProfile())
                .credentialMetadata(new CredentialOfferMetadataDto().deferred(false))
                .offerValiditySeconds(86400)
                .statusLists(List.of(statusList.getStatusRegistryUrl()))
                .configurationOverride(configurationOverride);

        return issuerManager.createCredential(offerRequest);
    }

    private StatusList createTenantStatusList(String issuerDid) {
        final ConfigurationOverride statusListOverride = new ConfigurationOverride()
                .issuerDid(issuerDid)
                .verificationMethod(issuerConfig.getIssuerAuthKeyId());
        final StatusListCreate statusListCreate = new StatusListCreate()
                .maxLength(100000)
                .config(new StatusListCreateConfig().bits(2))
                .configurationOverride(statusListOverride);

        return issuerManager.getStatusListApi().createStatusList(statusListCreate);
    }

    private String protectedIssuanceAuthorizationTrustStatement(JsonNode metadata) {
        final JsonNode node = metadata.path("credential_configurations_supported")
                .path(PROTECTED_CREDENTIAL_CONFIGURATION_ID)
                .path(PROTECTED_ISSUANCE_AUTHORIZATION_TRUST_STATEMENT);

        return node.isMissingNode() || node.isNull() ? null : node.asText();
    }

    private void assertIdentityTrustStatement(String jwt, String expectedSubject) {
        assertIdentityTrustStatement(jwt, expectedSubject, Tp2TrustStatementAlgorithm.ES256);
    }

    private void assertIdentityTrustStatement(String jwt,
                                              String expectedSubject,
                                              Tp2TrustStatementAlgorithm algorithm) {
        try {
            assertThat(jwt).as("Metadata must include idTS").isNotBlank();
            final SignedJWT statement = SignedJWT.parse(jwt);
            final JWTClaimsSet claimsSet = statement.getJWTClaimsSet();

            assertTrustStatementHeader(statement, IDENTITY_TRUST_STATEMENT_TYPE, algorithm);
            assertThat(claimsSet.getSubject()).isEqualTo(expectedSubject);
            assertThat(claimsSet.getJWTID()).isNotBlank();
            assertThat(UUID.fromString(claimsSet.getJWTID()).version()).isEqualTo(4);
            assertThat(claimsSet.getIssueTime()).isNotNull();
            assertThat(claimsSet.getExpirationTime()).isNotNull();
            assertThat(claimsSet.getJSONObjectClaim("status")).containsKey("status_list");
            assertThat(claimsSet.getStringClaim("entity_name")).isNotBlank();
            assertThat(claimsSet.getBooleanClaim("is_state_actor")).isTrue();
            assertThat(claimsSet.getClaim("registry_ids")).isInstanceOf(List.class);
        } catch (ParseException e) {
            throw new IllegalStateException("Cannot parse idTS from issuer metadata", e);
        }
    }

    private void assertProtectedIssuanceAuthorizationTrustStatement(String jwt, String expectedSubject, String expectedVct) {
        assertProtectedIssuanceAuthorizationTrustStatement(
                jwt,
                expectedSubject,
                expectedVct,
                Tp2TrustStatementAlgorithm.ES256
        );
    }

    private void assertProtectedIssuanceAuthorizationTrustStatement(String jwt,
                                                                    String expectedSubject,
                                                                    String expectedVct,
                                                                    Tp2TrustStatementAlgorithm algorithm) {
        try {
            assertThat(jwt).as("Protected metadata must include piaTS").isNotBlank();
            final SignedJWT statement = SignedJWT.parse(jwt);
            final JWTClaimsSet claimsSet = statement.getJWTClaimsSet();

            assertTrustStatementHeader(
                    statement,
                    PROTECTED_ISSUANCE_AUTHORIZATION_TRUST_STATEMENT_TYPE,
                    algorithm
            );
            assertThat(claimsSet.getSubject()).isEqualTo(expectedSubject);
            assertThat(claimsSet.getJWTID()).isNotBlank();
            assertThat(claimsSet.getIssueTime()).isNotNull();
            assertThat(claimsSet.getExpirationTime()).isNotNull();
            assertThat(claimsSet.getJSONObjectClaim("status")).containsKey("status_list");

            @SuppressWarnings("unchecked")
            final Map<String, Object> canIssue = (Map<String, Object>) claimsSet.getClaim("can_issue");
            assertThat(canIssue).containsEntry("vct", expectedVct);
        } catch (ParseException e) {
            throw new IllegalStateException("Cannot parse piaTS from issuer metadata", e);
        }
    }

    private void assertTrustStatementHeader(SignedJWT statement,
                                            String expectedType,
                                            Tp2TrustStatementAlgorithm algorithm) {
        assertThat(statement.getHeader().getAlgorithm().getName()).isEqualTo(expectedJoseAlgorithm(algorithm));
        assertThat(statement.getHeader().getKeyID()).isEqualTo(expectedTrustKeyId(algorithm));
        assertThat(JdkSignature.verifies(statement, trustConfigFor(algorithm).assertionPublicKey())).isTrue();
        assertThat(statement.getHeader().getType().toString()).isEqualTo(expectedType);
        assertThat(statement.getHeader().getCustomParam("profile_version")).isEqualTo(TP2_PROFILE_VERSION);
    }

    private String expectedJoseAlgorithm(Tp2TrustStatementAlgorithm algorithm) {
        return switch (algorithm) {
            case ES256 -> "ES256";
            case ED25519 -> "Ed25519";
            case EDDSA_LEGACY -> "EdDSA";
        };
    }

    private String expectedTrustKeyId(Tp2TrustStatementAlgorithm algorithm) {
        return switch (algorithm) {
            case ES256 -> trustConfig.getTrustAssertKeyId();
            case ED25519, EDDSA_LEGACY -> trustConfigFor(algorithm).getTrustEd25519AssertKeyId();
        };
    }

    private void awaitTrustStatementsExpired(String idTs, String piaTs) {
        final Instant earliestExpiry = earliestExpiry(idTs, piaTs);
        await()
                .pollInterval(Duration.ofMillis(100))
                .atMost(SHORT_TRUST_STATEMENT_LIFETIME.plus(EXPIRY_WAIT_CUSHION))
                .until(() -> Instant.now().isAfter(earliestExpiry.plusSeconds(1)));
    }

    private Instant earliestExpiry(String... jwts) {
        return List.of(jwts).stream()
                .map(this::expiresAt)
                .min(Instant::compareTo)
                .orElseThrow(() -> new IllegalStateException("No JWT expiry found"));
    }

    private Instant expiresAt(String jwt) {
        try {
            return SignedJWT.parse(jwt).getJWTClaimsSet().getExpirationTime().toInstant();
        } catch (ParseException e) {
            throw new IllegalStateException("Cannot parse mock trust statement expiry", e);
        }
    }
}
